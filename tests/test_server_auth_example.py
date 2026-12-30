"""The tools of examples/server_auth.py, which people copy into real servers, over HTTP (#321)."""

import ast
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from aiohttp_mcp import AiohttpMCP, build_mcp_app
from examples.server_auth import auth_mcp, simple_mcp

from .utils import rpc_headers

# Every value has the marker, so that a response with any of them has it too
CREDENTIALS = {
    "Authorization": "Bearer SECRET-token",
    "X-API-Key": "SECRET-key",
    "Cookie": "session=SECRET-cookie",
    "X-Forwarded-Access-Token": "SECRET-gateway-token",
    "X-User-ID": "SECRET-user",
}


async def call_tool(
    mcp: AiohttpMCP, name: str, arguments: dict[str, Any], headers: dict[str, str], path: str = "/mcp"
) -> tuple[dict[str, Any], str]:
    """The result of a tool, and the whole body of the response."""
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": arguments}}
    async with TestClient(TestServer(build_mcp_app(mcp, path="/mcp", json_response=True))) as http:
        response = await http.post(path, json=call, headers={**rpc_headers("2025-11-25", call), **headers})
        return (await response.json())["result"], await response.text()


async def test_get_time_with_auth_names_credentials_without_their_values() -> None:
    result, body = await call_tool(simple_mcp, "get_time_with_auth", {"timezone": "UTC"}, CREDENTIALS)

    assert "SECRET" not in body
    shown = ast.literal_eval(result["content"][0]["text"])
    del shown["time"]
    assert shown == {
        "timezone": "UTC",
        "request_id": 1,
        "credential_headers": ["Authorization", "Cookie", "X-API-Key"],
        "user_id": "anonymous",
        "client_ip": "127.0.0.1",
    }


async def test_describe_request_names_what_the_request_has_without_the_values() -> None:
    result, body = await call_tool(simple_mcp, "describe_request", {}, CREDENTIALS, path="/mcp?token=SECRET-query")

    assert "SECRET" not in body
    shown = result["structuredContent"]
    # The HTTP client adds headers of its own
    assert CREDENTIALS.keys() <= set(shown.pop("headers"))
    assert shown == {
        "cookies": ["session"],
        "query": ["token"],
        "path": "/mcp",
        "method": "POST",
        "remote": "127.0.0.1",
    }


@pytest.mark.parametrize(
    ("credentials", "user"),
    [
        pytest.param({"Authorization": "Bearer secret-token-123"}, "alice", id="token"),
        pytest.param({"Authorization": "bearer secret-token-123"}, "alice", id="token-lowercase-scheme"),
        pytest.param({"X-API-Key": "api-key-xyz"}, "bob", id="api-key"),
    ],
)
async def test_authenticated_user_is_the_one_the_credential_belongs_to(credentials: dict[str, str], user: str) -> None:
    """Not the one X-User-ID names, which any client can send."""
    headers = {**credentials, "X-User-ID": "root"}
    info, _ = await call_tool(auth_mcp, "get_user_info", {}, headers)
    operation, _ = await call_tool(auth_mcp, "secure_operation", {"data": "x"}, headers)

    assert info["structuredContent"] == {"user_id": user, "authenticated": True, "client_ip": "127.0.0.1"}
    assert operation["content"] == [{"type": "text", "text": f"Processed 'x' for user {user} from 127.0.0.1"}]


@pytest.mark.parametrize(
    ("credentials", "reason"),
    [
        pytest.param({}, "No credentials provided", id="none"),
        pytest.param({"Authorization": "Bearer wrong"}, "Invalid token", id="wrong-token"),
        pytest.param(
            {"Authorization": "Basic abc"}, "Invalid auth format. Expected 'Bearer <token>'", id="other-scheme"
        ),
        pytest.param({"X-API-Key": "wrong"}, "Invalid API key", id="wrong-api-key"),
        pytest.param(
            {"Authorization": "Bearer wrong", "X-API-Key": "api-key-xyz"}, "Invalid token", id="wrong-token-valid-key"
        ),
    ],
)
async def test_request_without_valid_credentials_is_not_authenticated(credentials: dict[str, str], reason: str) -> None:
    headers = {**credentials, "X-User-ID": "root"}
    info, _ = await call_tool(auth_mcp, "get_user_info", {}, headers)
    operation, _ = await call_tool(auth_mcp, "secure_operation", {"data": "x"}, headers)

    assert info["structuredContent"] == {"user_id": "anonymous", "authenticated": False, "client_ip": "127.0.0.1"}
    assert operation["content"] == [{"type": "text", "text": f"Authentication error: {reason}"}]
