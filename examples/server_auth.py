"""Example MCP server demonstrating request context access for authentication.

This example shows how to:
1. Access HTTP headers (Authorization, API keys) from MCP tools
2. Report what a request carries without returning credentials to the client
3. Check a bearer token or an API key inside a tool, and resolve it to a user
4. Make authorization decisions based on request context

Run with: uv run python examples/server_auth.py
"""

import datetime
from zoneinfo import ZoneInfo

from aiohttp import web

from aiohttp_mcp import AiohttpMCP, Context, build_mcp_app

# Example 1: Simple tools that access request context
simple_mcp = AiohttpMCP(name="Simple Auth Server", debug=True)

# Tools report which of these a request has, never their values. A tool's result goes to the client and its model, and
# the credentials may come from the user or from a gateway in between, which neither of them should see.
CREDENTIAL_HEADERS = ("Authorization", "Cookie", "X-API-Key")


@simple_mcp.tool(
    title="Get Time with Authentication",
    description="Get the current time in a specific timezone, the verified user and which credentials the request has",
)
async def get_time_with_auth(
    timezone: str,
    ctx: Context,
) -> str:
    """Get the current time, the verified user and the names of the credential headers of the request.

    Args:
        timezone: Timezone name (e.g., "America/New_York")
        ctx: MCP context with request information
    """
    # Access the aiohttp request
    request = ctx.request

    result: dict[str, object] = {
        "time": datetime.datetime.now(ZoneInfo(timezone)).isoformat(),
        "timezone": timezone,
        "request_id": ctx.request_id,
    }

    if request:
        result["credential_headers"] = [name for name in CREDENTIAL_HEADERS if name in request.headers]
        # Set by an authentication handler in front of MCP (docs/http.md, Authentication), which this server does not
        # have. Do not fall back to a header such as X-User-ID: any client can send it
        result["user_id"] = request.get("user_id", "anonymous")
        result["client_ip"] = request.remote or "Unknown"

        # Log the request
        await ctx.info(f"Request from {result['client_ip']} by user {result['user_id']}")
    else:
        result["warning"] = "No request context available"

    return str(result)


@simple_mcp.tool(
    title="Describe Request",
    description="List the names of the request's headers, cookies and query parameters, without their values",
)
async def describe_request(
    ctx: Context,
) -> dict[str, object]:
    """List the names of the request's headers, cookies and query parameters.

    Useful for debugging and understanding what a request carries. The values stay on the server: any of them can be a
    credential, and a list of headers to redact misses the ones it does not know.
    """
    request = ctx.request

    if not request:
        return {"error": "No request context available"}

    return {
        "headers": sorted(set(request.headers)),
        "cookies": sorted(request.cookies),
        "query": sorted(set(request.query)),
        "path": request.path,
        "method": request.method,
        "remote": request.remote,
    }


# Example 2: Server whose tools check the credentials of the request
auth_mcp = AiohttpMCP(name="Authenticated Server", debug=True)

# The user each credential belongs to (in production, use proper auth)
TOKEN_USERS = {"secret-token-123": "alice", "demo-token-456": "bob"}
API_KEY_USERS = {"api-key-abc": "alice", "api-key-xyz": "bob"}


class AuthenticationError(Exception):
    """The request has no valid credentials; the text says why, without the credentials."""


def authenticate(request: web.Request) -> str:
    """Return the user the request's credentials belong to, or raise AuthenticationError.

    The user comes from the credential alone: a header such as X-User-ID would let a client name any user. The API key
    counts only if there is no Authorization header.
    """
    auth_header = request.headers.get("Authorization")
    if auth_header:
        scheme, _, token = auth_header.partition(" ")
        if scheme.lower() != "bearer":
            raise AuthenticationError("Invalid auth format. Expected 'Bearer <token>'")
        if token not in TOKEN_USERS:
            raise AuthenticationError("Invalid token")
        return TOKEN_USERS[token]

    api_key = request.headers.get("X-API-Key")
    if not api_key:
        raise AuthenticationError("No credentials provided")
    if api_key not in API_KEY_USERS:
        raise AuthenticationError("Invalid API key")
    return API_KEY_USERS[api_key]


@auth_mcp.tool(
    title="Secure Operation",
    description="Perform a secure operation that requires Bearer token or API key authentication",
)
async def secure_operation(
    data: str,
    ctx: Context,
) -> str:
    """Perform a secure operation that requires authentication.

    This tool validates authentication before performing the operation.

    Args:
        data: Data to process
        ctx: MCP context with request information
    """
    request = ctx.request

    if not request:
        return "Error: No request context available"

    client_ip = request.remote or "unknown"

    try:
        user_id = authenticate(request)
    except AuthenticationError as e:
        await ctx.warning(f"Auth failed for {client_ip}: {e}")
        return f"Authentication error: {e}"

    # Authentication successful - perform the operation
    await ctx.info(f"Secure operation by user {user_id} from {client_ip}")
    result = f"Processed '{data}' for user {user_id} from {client_ip}"

    return result


@auth_mcp.tool(
    title="Get User Info",
    description="Get the user the request's Bearer token or API key belongs to",
)
def get_user_info(
    ctx: Context,
) -> dict[str, object]:
    """Get the user the request's credentials belong to."""
    request = ctx.request

    if not request:
        return {"error": "No request context"}

    try:
        user_id = authenticate(request)
    except AuthenticationError:
        return {"user_id": "anonymous", "authenticated": False, "client_ip": request.remote}

    return {"user_id": user_id, "authenticated": True, "client_ip": request.remote}


if __name__ == "__main__":
    print("Starting MCP server with authentication examples on http://localhost:8080/mcp")
    print("\nSend one of these headers with each request:")
    print("  Authorization: Bearer secret-token-123")
    print("  X-API-Key: api-key-abc")

    # You can switch between simple_mcp and auth_mcp here
    app = build_mcp_app(auth_mcp, path="/mcp")
    web.run_app(app, host="localhost", port=8080)
