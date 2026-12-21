import logging
from collections.abc import Sequence

from aiohttp import web

from .core import AiohttpMCP
from .origin import OriginCheck
from .streamable_http_manager import StreamableHTTPSessionManager
from .utils.discover import discover_modules

__all__ = ["AppBuilder", "build_mcp_app", "setup_mcp_subapp"]

logger = logging.getLogger(__name__)


class AppBuilder:
    """Aiohttp application builder for MCP server (Streamable HTTP transport)."""

    __slots__ = ("_mcp", "_origin_check", "_path", "_session_manager")

    def __init__(
        self,
        *,
        mcp: AiohttpMCP,
        path: str = "/mcp",
        json_response: bool = False,
        allowed_origins: Sequence[str] | None = None,
    ) -> None:
        self._mcp = mcp
        self._path = path
        self._origin_check = OriginCheck(allowed_origins)

        self._session_manager = StreamableHTTPSessionManager(server=self._mcp.server, json_response=json_response)

    @property
    def path(self) -> str:
        """Return the path for the MCP server."""
        return self._path

    def build(self, is_subapp: bool = False) -> web.Application:
        """Build the MCP server application."""
        app = web.Application()

        if is_subapp:
            self.setup_routes(app, path="")
        else:
            self.setup_routes(app, path=self._path)
        return app

    def setup_routes(self, app: web.Application, path: str) -> None:
        """Setup routes for the MCP server (Streamable HTTP), and end its subscriptions when ``app`` shuts down."""
        app.router.add_route("*", path, self.streamable_http_handler)
        app.on_shutdown.append(self.end_subscriptions)

    async def end_subscriptions(self, app: web.Application) -> None:
        """End the open subscriptions served through ``app`` with their completion results.

        ``setup_routes`` adds it to ``app.on_shutdown``. An application that routes to ``streamable_http_handler``
        from its own handler adds it itself: ``app.on_shutdown.append(app_builder.end_subscriptions)``.
        """
        await self._session_manager.end_subscriptions(app)

    async def streamable_http_handler(self, request: web.Request) -> web.StreamResponse:
        """Handle requests in streamable HTTP mode.

        The Origin check comes first, so it covers every HTTP method and protocol version, and custom
        handlers that call this method.
        """
        if not self._origin_check.allows(request):
            return OriginCheck.forbidden()
        return await self._session_manager.handle_request(request)


def build_mcp_app(
    mcp: AiohttpMCP,
    path: str = "/mcp",
    is_subapp: bool = False,
    json_response: bool = False,
    allowed_origins: Sequence[str] | None = None,
) -> web.Application:
    """Build the MCP server application."""
    return AppBuilder(mcp=mcp, path=path, json_response=json_response, allowed_origins=allowed_origins).build(
        is_subapp=is_subapp
    )


def setup_mcp_subapp(
    app: web.Application,
    mcp: AiohttpMCP,
    prefix: str = "/mcp",
    package_names: list[str] | None = None,
    json_response: bool = False,
    allowed_origins: Sequence[str] | None = None,
) -> None:
    """Set up the MCP server sub-application with the given prefix."""
    discover_modules(package_names)

    mcp_app = build_mcp_app(mcp, prefix, is_subapp=True, json_response=json_response, allowed_origins=allowed_origins)
    app.add_subapp(prefix, mcp_app)

    mcp.setup_app(app)
