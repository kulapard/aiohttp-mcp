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
        """Setup routes for the MCP server (Streamable HTTP), and cancel the requests still running at clean-up."""
        app.router.add_route("*", path, self.streamable_http_handler)
        self.cancel_requests_on_cleanup(app)

    def cancel_requests_on_cleanup(self, app: web.Application) -> None:
        """Cancel the requests still running when ``app`` cleans up, before its own clean-up runs.

        A legacy request whose client has gone runs on after its handler (#180), past aiohttp's shutdown: without
        this it could use a resource the application has closed, such as a database pool in ``cleanup_ctx``. It
        goes first in ``on_cleanup``, ahead of ``cleanup_ctx``, and not in ``on_shutdown``, which runs before
        aiohttp's shutdown has ended the handlers. ``setup_routes`` calls it; an application that routes to
        ``streamable_http_handler`` from its own handler calls it itself, and so does a parent application that
        adds the sub-application by hand, since a sub-application cleans up after its parent's ``cleanup_ctx``.
        Call it before ``app`` starts: aiohttp freezes ``on_cleanup`` then. Clean-up waits for every cancelled
        request to stop, without a time limit.
        """

        async def cancel_requests(app: web.Application) -> None:
            await self._session_manager.cancel_requests()

        app.on_cleanup.insert(0, cancel_requests)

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

    app_builder = AppBuilder(mcp=mcp, path=prefix, json_response=json_response, allowed_origins=allowed_origins)
    app.add_subapp(prefix, app_builder.build(is_subapp=True))
    # A sub-application cleans up after the application's own cleanup_ctx: cancel the requests before that
    app_builder.cancel_requests_on_cleanup(app)

    mcp.setup_app(app)
