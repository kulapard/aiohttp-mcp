import logging
from collections.abc import Sequence

from aiohttp import web

from .core import AiohttpMCP
from .origin import OriginCheck
from .streamable_http_endpoint import StreamableHTTPEndpoint
from .utils.discover import discover_modules

__all__ = ["AppBuilder", "build_mcp_app", "setup_mcp_subapp"]

logger = logging.getLogger(__name__)


class AppBuilder:
    """Aiohttp application builder for MCP server (Streamable HTTP transport)."""

    __slots__ = ("_endpoint", "_mcp", "_origin_check", "_path")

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

        self._endpoint = StreamableHTTPEndpoint(server=self._mcp.server, json_response=json_response)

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
        """Setup routes for the MCP server (Streamable HTTP), and end its requests when ``app`` shuts down."""
        app.router.add_route("*", path, self.streamable_http_handler)
        self.end_requests_on_shutdown(app)

    def end_requests_on_shutdown(self, app: web.Application) -> None:
        """End the requests routed through ``app`` when it shuts down, before its own clean-up runs.

        Two steps, each in the one signal that works for it:

        - ``on_shutdown``: each open subscription sends its completion result and its stream closes. It goes
          before aiohttp's shutdown, which waits for the handlers to end, and a subscription's ends only when it is
          ended.
        - ``on_cleanup``, first, ahead of ``cleanup_ctx``: every request still running is cancelled, and clean-up
          waits until each has stopped, without a time limit. A legacy request whose client has gone runs on after
          its handler (#180), past aiohttp's shutdown: without this it could use a resource the application has
          closed, such as a database pool in ``cleanup_ctx``. Not in ``on_shutdown``, which runs before aiohttp's
          shutdown has ended the handlers.

        ``setup_routes`` and ``setup_mcp_subapp`` call it. An application that routes to ``streamable_http_handler``
        from its own handler calls it itself, and so does a parent application that adds the sub-application by
        hand, since a sub-application cleans up after its parent's ``cleanup_ctx``. Call it before ``app`` starts:
        aiohttp freezes its signals then. It ends only the requests routed through ``app``: another application
        served by the same ``AppBuilder`` keeps its own.
        """

        async def end_subscriptions(app: web.Application) -> None:
            self._endpoint.end_subscriptions(app)

        async def cancel_requests(app: web.Application) -> None:
            await self._endpoint.cancel_requests(app)

        app.on_shutdown.append(end_subscriptions)
        app.on_cleanup.insert(0, cancel_requests)

    async def streamable_http_handler(self, request: web.Request) -> web.StreamResponse:
        """Handle requests in streamable HTTP mode.

        The Origin check comes first, so it covers every HTTP method and protocol version, and custom
        handlers that call this method.
        """
        if not self._origin_check.allows(request):
            return OriginCheck.forbidden()
        return await self._endpoint.handle_request(request)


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
    """Set up the MCP server sub-application with the given prefix.

    It first imports the packages and modules in ``package_names``, so that their decorators register. ``None``
    imports every package next to the main script (``sys.argv[0]``), an empty list nothing.
    """
    discover_modules(package_names)

    app_builder = AppBuilder(mcp=mcp, json_response=json_response, allowed_origins=allowed_origins)
    app.add_subapp(prefix, app_builder.build(is_subapp=True))
    # A sub-application cleans up after the application's own cleanup_ctx: cancel the requests before that
    app_builder.end_requests_on_shutdown(app)

    mcp.setup_app(app)
