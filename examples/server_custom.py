import datetime
from zoneinfo import ZoneInfo

from aiohttp import web

from aiohttp_mcp import AiohttpMCP, AppBuilder

mcp = AiohttpMCP()
app_builder = AppBuilder(mcp=mcp, path="/mcp")


async def custom_handler(request: web.Request) -> web.StreamResponse:
    """Custom handler that wraps the streamable HTTP handler."""
    # Do something before processing the MCP request
    print(f"Received {request.method} request to {request.path}")
    response = await app_builder.streamable_http_handler(request)
    # Do something after processing the MCP request
    print(f"Sent response with status {response.status}")
    return response


@mcp.tool()
async def get_time(timezone: str) -> str:
    """Get the current time in the specified timezone."""
    tz = ZoneInfo(timezone)
    return datetime.datetime.now(tz).isoformat()


# Route the MCP path to the custom handler instead of calling app_builder.build()
app = web.Application()
app.router.add_route("*", app_builder.path, custom_handler)
# build() would do this: end subscriptions and cancel the requests still running at shutdown, before the app's own
# clean-up
app_builder.end_requests_on_shutdown(app)

web.run_app(app)
