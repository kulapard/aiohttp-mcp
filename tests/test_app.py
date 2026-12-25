import logging
from collections.abc import Callable
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

import aiohttp_mcp
from aiohttp_mcp import AiohttpMCP, AppBuilder, Context, build_mcp_app, setup_mcp_subapp

from .utils import rpc_headers

logger = logging.getLogger(__name__)

TEST_PATH = "/test-mcp"


@pytest.fixture
def standalone_app(mcp: AiohttpMCP) -> web.Application:
    return build_mcp_app(mcp, path=TEST_PATH)


@pytest.fixture
def subapp(mcp: AiohttpMCP) -> web.Application:
    app = web.Application()
    setup_mcp_subapp(app, mcp, prefix=TEST_PATH)
    return app


def has_route(app: web.Application, path: str) -> bool:
    """Check if the given path exists in the app."""
    return any(route.resource is not None and route.resource.canonical == path for route in app.router.routes())


@pytest.mark.parametrize("app_fixture", ["standalone_app", "subapp"])
async def test_app_initialization(mcp: AiohttpMCP, request: pytest.FixtureRequest, app_fixture: str) -> None:
    """Test MCP functionality with different types of apps."""
    app = request.getfixturevalue(app_fixture)
    assert isinstance(app, web.Application), type(app)
    assert has_route(app, TEST_PATH)


def test_default_path(mcp: AiohttpMCP) -> None:
    parent = web.Application()
    setup_mcp_subapp(parent, mcp)

    assert has_route(parent, "/mcp")
    assert has_route(build_mcp_app(mcp), "/mcp")
    assert has_route(AppBuilder(mcp=mcp).build(), "/mcp")


def test_subapp_gives_mcp_the_parent_application(mcp: AiohttpMCP, subapp: web.Application) -> None:
    assert mcp.app is subapp


@pytest.mark.parametrize(
    ("settings", "content_type"),
    [({}, "text/event-stream"), ({"json_response": True}, "application/json")],
    ids=["default", "json_response"],
)
async def test_subapp_response_format(mcp: AiohttpMCP, settings: dict[str, Any], content_type: str) -> None:
    @mcp.tool()
    async def notify(ctx: Context) -> str:
        await ctx.info("started")  # A notification opens the stream (ADR 0002)
        return "done"

    app = web.Application()
    setup_mcp_subapp(app, mcp, **settings)
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "notify"}}

    async with TestClient(TestServer(app)) as http:
        response = await http.post("/mcp", json=message, headers=rpc_headers("2025-11-25"))

        assert (response.status, response.content_type) == (200, content_type)


async def test_streamable_http_app_initialization() -> None:
    """Test that streamable HTTP transport mode initializes correctly."""
    mcp = AiohttpMCP()
    app = build_mcp_app(mcp, path=TEST_PATH)

    assert isinstance(app, web.Application)
    assert any(route.resource is not None and route.resource.canonical == TEST_PATH for route in app.router.routes())


async def test_streamable_http_app_with_json_response() -> None:
    """Test streamable HTTP transport with JSON response mode."""
    mcp = AiohttpMCP()
    app = build_mcp_app(mcp, path=TEST_PATH, json_response=True)
    assert isinstance(app, web.Application)


@pytest.mark.parametrize("argument", ["stateless", "session_idle_timeout"])
@pytest.mark.parametrize("entry_point", ["AppBuilder", "build_mcp_app", "setup_mcp_subapp"])
def test_session_arguments_are_removed(entry_point: str, argument: str) -> None:
    """1.0 serves without sessions (ADR 0003): the session settings are gone, not deprecated."""
    mcp = AiohttpMCP()
    removed: dict[str, Any] = {argument: None}
    calls: dict[str, Callable[[], object]] = {
        "AppBuilder": lambda: AppBuilder(mcp=mcp, **removed),
        "build_mcp_app": lambda: build_mcp_app(mcp, **removed),
        "setup_mcp_subapp": lambda: setup_mcp_subapp(web.Application(), mcp, **removed),
    }
    with pytest.raises(TypeError, match=argument):
        calls[entry_point]()


def test_event_store_is_removed() -> None:
    removed: dict[str, Any] = {"event_store": None}
    with pytest.raises(TypeError, match="event_store"):
        AiohttpMCP(**removed)
    for name in ("EventStore", "InMemoryEventStore"):
        assert not hasattr(aiohttp_mcp, name)


async def test_app_builder_path_property() -> None:
    """Test AppBuilder path property."""
    mcp = AiohttpMCP()
    app_builder = AppBuilder(mcp=mcp, path="/custom/path")
    assert app_builder.path == "/custom/path"


async def test_setup_routes_with_empty_path() -> None:
    """Test route setup with empty path (for subapps)."""
    mcp = AiohttpMCP()
    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH)

    app = web.Application()
    app_builder.setup_routes(app, path="")

    assert has_route(app, "")
