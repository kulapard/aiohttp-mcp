import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress
from typing import Any
from unittest.mock import MagicMock

import pytest
from aiohttp import TCPConnector, web
from aiohttp.test_utils import TestClient, TestServer
from mcp import ClientSession
from mcp.client.sse import sse_client
from pydantic import AnyUrl

from aiohttp_mcp import AiohttpMCP, AppBuilder, TransportMode, build_mcp_app, setup_mcp_subapp
from aiohttp_mcp.types import TextContent, TextResourceContents

from .utils import InMemoryEventStore, read_body_until, register_mcp_resources, running_tasks_once_settled

logger = logging.getLogger(__name__)

# Set the pytest marker for async tests/fixtures
pytestmark = pytest.mark.anyio


TEST_PATH = "/test-mcp"


@asynccontextmanager
async def aiohttp_server(app: web.Application) -> AsyncIterator[TestServer]:
    server = TestServer(app)
    await server.start_server()
    yield server
    await server.close()


@asynccontextmanager
async def aiohttp_client(app: web.Application) -> AsyncIterator[TestClient[web.Request, web.Application]]:
    client = TestClient(TestServer(app))
    await client.start_server()
    yield client
    await client.close()


def get_mcp_server_url(server: TestServer) -> str:
    return f"http://{server.host}:{server.port}{TEST_PATH}"


@asynccontextmanager
async def mcp_client_session(mcp_server_url: str) -> AsyncIterator[ClientSession]:
    async with sse_client(mcp_server_url) as (read_stream, write_stream):
        async with ClientSession(read_stream, write_stream) as session:
            await session.initialize()
            yield session


@pytest.fixture
def standalone_app(mcp: AiohttpMCP) -> web.Application:
    return build_mcp_app(mcp, path=TEST_PATH)


@pytest.fixture
def subapp(mcp: AiohttpMCP) -> web.Application:
    app = web.Application()
    setup_mcp_subapp(app, mcp, prefix=TEST_PATH)
    return app


@pytest.fixture
def custom_app(mcp: AiohttpMCP) -> web.Application:
    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH)

    async def custom_sse_handler(request: web.Request) -> web.StreamResponse:
        """Custom SSE handler."""
        logger.info("Do something before starting the SSE connection")
        response = await app_builder.sse_handler(request)
        logger.info("Do something after closing the SSE connection")
        return response

    async def custom_message_handler(request: web.Request) -> web.Response:
        """Custom message handler."""
        logger.info("Do something before sending the message")
        response = await app_builder.message_handler(request)
        logger.info("Do something after sending the message")
        return response

    app = web.Application()
    app.router.add_get(app_builder.path, custom_sse_handler)
    app.router.add_post(app_builder.path, custom_message_handler)
    return app


def has_route(app: web.Application, method: str, path: str) -> bool:
    """Check if the given path exists in the app."""
    return any(
        route.resource.canonical == path and route.method == method
        for route in app.router.routes()
        if isinstance(route.resource, web.Resource)
    )


@pytest.mark.parametrize("app_fixture", ["standalone_app", "subapp", "custom_app"])
async def test_app_initialization(mcp: AiohttpMCP, request: pytest.FixtureRequest, app_fixture: str) -> None:
    """Test MCP functionality with different types of apps."""
    app = request.getfixturevalue(app_fixture)

    assert isinstance(app, web.Application), type(app)
    assert has_route(app, "GET", TEST_PATH)
    assert has_route(app, "POST", TEST_PATH)


@pytest.mark.parametrize("app_fixture", ["standalone_app", "subapp", "custom_app"])
async def test_mcp_app(mcp: AiohttpMCP, request: pytest.FixtureRequest, app_fixture: str) -> None:
    """Test MCP functionality with different types of apps."""
    app = request.getfixturevalue(app_fixture)

    register_mcp_resources(mcp)

    async with aiohttp_server(app) as server:
        url = get_mcp_server_url(server)
        async with mcp_client_session(url) as session:
            # Tools
            tools_result = await session.list_tools()
            tools = tools_result.tools
            assert len(tools) == 1

            # Test call_tool
            tool_result = await session.call_tool("echo_tool", {"message": "test message"})
            assert len(tool_result.content) == 1
            assert isinstance(tool_result.content[0], TextContent)
            assert tool_result.content[0].text == "Tool echo: test message"

            # Resources
            resources_result = await session.list_resources()
            assert len(resources_result.resources) == 1
            assert resources_result.resources[0].uri == AnyUrl("config://my-config")

            # Test read_resource
            resource_result = await session.read_resource(AnyUrl("config://my-config"))
            contents = resource_result.contents
            assert len(contents) == 1
            assert isinstance(contents[0], TextResourceContents)
            assert contents[0].text == "This is a config resource"

            # Resource Templates
            templates_result = await session.list_resource_templates()
            assert len(templates_result.resourceTemplates) == 1
            assert templates_result.resourceTemplates[0].uriTemplate == "echo://{message}"

            # Prompts
            prompts_result = await session.list_prompts()
            assert len(prompts_result.prompts) == 1
            assert prompts_result.prompts[0].name == "echo_prompt"

            # Test get_prompt
            prompt_result = await session.get_prompt("echo_prompt", {"message": "test prompt"})
            messages = prompt_result.messages
            assert len(messages) == 1
            message = messages[0]
            assert message.role == "user"
            assert message.content.type == "text"
            assert message.content.text == "Please process this message: test prompt"


async def test_streamable_http_app_initialization() -> None:
    """Test that streamable HTTP transport mode initializes correctly."""
    mcp = AiohttpMCP()
    app = build_mcp_app(mcp, path=TEST_PATH, transport_mode=TransportMode.STREAMABLE_HTTP)

    assert isinstance(app, web.Application)
    # Streamable HTTP uses a wildcard route handler
    assert any(route.resource is not None and route.resource.canonical == TEST_PATH for route in app.router.routes())


async def test_streamable_http_app_with_json_response() -> None:
    """Test streamable HTTP transport with JSON response mode."""
    mcp = AiohttpMCP()
    app = build_mcp_app(
        mcp,
        path=TEST_PATH,
        transport_mode=TransportMode.STREAMABLE_HTTP,
        json_response=True,
    )

    assert isinstance(app, web.Application)


async def test_streamable_http_app_stateless_mode() -> None:
    """Test streamable HTTP transport in stateless mode."""
    mcp = AiohttpMCP()
    app = build_mcp_app(
        mcp,
        path=TEST_PATH,
        transport_mode=TransportMode.STREAMABLE_HTTP,
        stateless=True,
    )

    assert isinstance(app, web.Application)


async def test_app_builder_path_property() -> None:
    """Test AppBuilder path property."""
    mcp = AiohttpMCP()
    app_builder = AppBuilder(mcp=mcp, path="/custom/path")

    assert app_builder.path == "/custom/path"


async def test_transport_mode_enum() -> None:
    """Test TransportMode enum values."""
    assert TransportMode.SSE.value == "sse"
    assert TransportMode.STREAMABLE_HTTP.value == "streamable_http"
    assert str(TransportMode.SSE) == "sse"
    assert str(TransportMode.STREAMABLE_HTTP) == "streamable_http"


async def test_app_builder_with_invalid_transport_mode() -> None:
    """Test AppBuilder initialization with invalid transport mode."""
    mcp = AiohttpMCP()

    # Create an invalid transport mode by passing a string that's not in the enum
    with pytest.raises(ValueError, match="Unsupported transport mode"):
        AppBuilder(mcp=mcp, path=TEST_PATH, transport_mode="invalid")  # type: ignore[arg-type]


async def test_sse_handler_without_initialization() -> None:
    """Test SSE handler when SSE transport is not initialized."""
    mcp = AiohttpMCP()
    # Create app builder with STREAMABLE_HTTP mode, so _sse will be None
    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH, transport_mode=TransportMode.STREAMABLE_HTTP)

    # Manually set _sse to None and try to call sse_handler
    app_builder._sse = None

    # Create a mock request
    mock_request = MagicMock(spec=web.Request)

    with pytest.raises(RuntimeError, match="SSE transport not initialized"):
        await app_builder.sse_handler(mock_request)


async def test_message_handler_without_initialization() -> None:
    """Test message handler when SSE transport is not initialized."""
    mcp = AiohttpMCP()
    # Create app builder with STREAMABLE_HTTP mode, so _sse will be None
    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH, transport_mode=TransportMode.STREAMABLE_HTTP)

    # Create a mock request
    mock_request = MagicMock(spec=web.Request)

    with pytest.raises(RuntimeError, match="SSE transport not initialized"):
        await app_builder.message_handler(mock_request)


async def test_streamable_handler_without_initialization() -> None:
    """Test streamable HTTP handler when session manager is not initialized."""
    mcp = AiohttpMCP()
    # Create app builder with SSE mode, so _session_manager will be None
    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH, transport_mode=TransportMode.SSE)

    # Manually set _session_manager to None
    app_builder._session_manager = None

    # Create a mock request
    mock_request = MagicMock(spec=web.Request)

    with pytest.raises(RuntimeError, match="Session manager not initialized"):
        await app_builder.streamable_http_handler(mock_request)


async def test_setup_routes_with_empty_path() -> None:
    """Test route setup with empty path (for subapps)."""
    mcp = AiohttpMCP()
    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH)

    app = web.Application()
    app_builder.setup_routes(app, path="")

    # Verify routes are set up with empty path
    assert has_route(app, "GET", "")
    assert has_route(app, "POST", "")


POST_HEADERS = {"Accept": "application/json, text/event-stream", "MCP-Protocol-Version": "2025-06-18"}
TOOLS_LIST = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


@pytest.mark.parametrize(
    ("stateless", "method", "request_kwargs", "expected_status"),
    [
        pytest.param(True, "PUT", {}, 405, id="stateless-put"),
        pytest.param(True, "POST", {"json": TOOLS_LIST}, 200, id="stateless-post"),
        pytest.param(True, "DELETE", {}, 405, id="stateless-delete"),
        pytest.param(False, "PUT", {}, 405, id="stateful-put-without-session"),
        pytest.param(False, "POST", {"json": TOOLS_LIST}, 400, id="stateful-post-without-session"),
        pytest.param(False, "DELETE", {}, 400, id="stateful-delete-without-session"),
    ],
)
async def test_streamable_http_request_without_session_leaves_no_running_task(
    stateless: bool,
    method: str,
    request_kwargs: dict[str, Any],
    expected_status: int,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A Streamable HTTP request that establishes no session leaves no server task behind (GHSA-2xrh-jj4r-4wmm)."""
    mcp = AiohttpMCP()
    app = build_mcp_app(mcp, path=TEST_PATH, transport_mode=TransportMode.STREAMABLE_HTTP, stateless=stateless)
    # A connection per request: its handler task ends with it, so only leaked tasks remain afterwards
    async with TestClient(TestServer(app), connector=TCPConnector(force_close=True)) as client:
        tasks_before = len(asyncio.all_tasks())
        statuses = []
        for _ in range(3):
            async with client.request(method, TEST_PATH, headers=POST_HEADERS, **request_kwargs) as response:
                await response.read()
                statuses.append(response.status)
        tasks_after = await running_tasks_once_settled(tasks_before)

    errors = [record.getMessage() for record in caplog.records if record.levelno >= logging.ERROR]
    assert (statuses, tasks_after, errors) == ([expected_status] * 3, tasks_before, [])


@pytest.mark.parametrize("json_response", [False, True], ids=["sse", "json"])
async def test_stateless_server_keeps_serving_after_client_leaves_mid_call(json_response: bool) -> None:
    """Closing the transport of a request whose tool is still running does not stop the server."""
    mcp = AiohttpMCP()
    entered = asyncio.Event()
    release = asyncio.Event()

    @mcp.tool()
    async def slow() -> str:
        entered.set()
        await release.wait()
        await mcp.get_context().info("sent after the client left")
        return "done"

    app = build_mcp_app(
        mcp, path=TEST_PATH, transport_mode=TransportMode.STREAMABLE_HTTP, stateless=True, json_response=json_response
    )
    call_slow = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "slow", "arguments": {}}}

    async with TestClient(TestServer(app)) as client:
        tasks_before = len(asyncio.all_tasks())

        async def call() -> None:
            async with client.post(TEST_PATH, json=call_slow, headers=POST_HEADERS) as response:
                await response.read()

        call_task = asyncio.create_task(call())
        await asyncio.wait_for(entered.wait(), 5)
        call_task.cancel()
        with suppress(asyncio.CancelledError):
            await call_task
        release.set()
        tasks_after_call = await running_tasks_once_settled(tasks_before)

        async with client.post(TEST_PATH, json=TOOLS_LIST, headers=POST_HEADERS) as response:
            next_status = response.status
            await response.read()

    assert (tasks_after_call, next_status) == (tasks_before, 200)


async def test_stateful_server_keeps_serving_after_session_deleted_mid_call() -> None:
    """Deleting a session whose tool is still running does not stop the server."""
    mcp = AiohttpMCP()
    entered = asyncio.Event()
    release = asyncio.Event()

    @mcp.tool()
    async def slow() -> str:
        entered.set()
        await release.wait()
        await mcp.get_context().info("sent after the session ended")
        return "done"

    # JSON responses: in SSE mode the initialize response carries no session ID
    app = build_mcp_app(mcp, path=TEST_PATH, transport_mode=TransportMode.STREAMABLE_HTTP, json_response=True)
    initialize = {
        "jsonrpc": "2.0",
        "id": 0,
        "method": "initialize",
        "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
    }
    call_slow = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "slow", "arguments": {}}}

    async with TestClient(TestServer(app)) as client:
        async with client.post(TEST_PATH, json=initialize, headers=POST_HEADERS) as response:
            session_headers = {**POST_HEADERS, "mcp-session-id": response.headers["mcp-session-id"]}
        initialized = {"jsonrpc": "2.0", "method": "notifications/initialized"}
        async with client.post(TEST_PATH, json=initialized, headers=session_headers):
            pass
        tasks_before_call = len(asyncio.all_tasks())

        async def call() -> None:
            async with client.post(TEST_PATH, json=call_slow, headers=session_headers) as response:
                await response.read()

        call_task = asyncio.create_task(call())
        await asyncio.wait_for(entered.wait(), 5)
        async with client.delete(TEST_PATH, headers=session_headers) as response:
            delete_status = response.status
        release.set()
        with suppress(asyncio.CancelledError):
            await call_task
        await running_tasks_once_settled(tasks_before_call)

        async with client.post(TEST_PATH, json=initialize, headers=POST_HEADERS) as response:
            next_status = response.status

    assert (delete_status, next_status) == (200, 200)


INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 0,
    "method": "initialize",
    "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "0"}},
}


def build_resumable_app(event_store: InMemoryEventStore) -> web.Application:
    """Stateful app with JSON responses and an event store, whose `notify` tool writes to the standalone stream."""
    mcp = AiohttpMCP(event_store=event_store)

    @mcp.tool()
    async def notify(text: str) -> str:
        # A log message that belongs to no request goes to the session's standalone GET stream
        await mcp.get_context().session.send_log_message(level="info", data=text)
        return "sent"

    return build_mcp_app(
        mcp, path=TEST_PATH, transport_mode=TransportMode.STREAMABLE_HTTP, stateless=False, json_response=True
    )


async def open_session(client: TestClient[web.Request, web.Application]) -> dict[str, str]:
    async with client.post(TEST_PATH, json=INITIALIZE, headers=POST_HEADERS) as response:
        session_headers = {**POST_HEADERS, "mcp-session-id": response.headers["mcp-session-id"]}
    initialized = {"jsonrpc": "2.0", "method": "notifications/initialized"}
    async with client.post(TEST_PATH, json=initialized, headers=session_headers):
        pass
    return session_headers


async def notify(client: TestClient[web.Request, web.Application], session_headers: dict[str, str], text: str) -> None:
    # Every session uses request id 1, as clients commonly do
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "notify", "arguments": {"text": text}},
    }
    async with client.post(TEST_PATH, json=call, headers=session_headers) as response:
        await response.read()


def resume_headers(session_headers: dict[str, str], last_event_id: str) -> dict[str, str]:
    return {**session_headers, "Accept": "text/event-stream", "Last-Event-ID": last_event_id}


async def test_resumed_stream_replays_only_own_session_events() -> None:
    """A session resuming its stream does not receive other sessions' messages (GHSA-cfh4-cr8j-v48j)."""
    store = InMemoryEventStore()
    async with TestClient(TestServer(build_resumable_app(store))) as client:
        alice, bob = await open_session(client), await open_session(client)
        await notify(client, bob, "bob-1")
        await notify(client, alice, "alice-secret")
        await notify(client, bob, "bob-2")
        async with client.get(TEST_PATH, headers=resume_headers(bob, store.event_id_with("bob-1"))) as response:
            body = await read_body_until(response, "bob-2")

    assert ("alice-secret" in body, "bob-2" in body) == (False, True)


async def test_last_event_id_of_another_session_is_rejected() -> None:
    store = InMemoryEventStore()
    async with TestClient(TestServer(build_resumable_app(store))) as client:
        alice, bob = await open_session(client), await open_session(client)
        await notify(client, alice, "alice-1")
        await notify(client, alice, "alice-2")
        async with client.get(TEST_PATH, headers=resume_headers(bob, store.event_id_with("alice-1"))) as response:
            status = response.status
            body = await read_body_until(response, "alice-2", timeout=0.5)

    assert (status, "alice-2" in body) == (400, False)


async def test_unknown_last_event_id_is_rejected() -> None:
    store = InMemoryEventStore()
    async with TestClient(TestServer(build_resumable_app(store))) as client:
        bob = await open_session(client)
        async with client.get(TEST_PATH, headers=resume_headers(bob, "no-such-event")) as response:
            status = response.status

    assert status == 400


async def test_resumed_stream_replays_own_events_then_follows_live() -> None:
    store = InMemoryEventStore()
    async with TestClient(TestServer(build_resumable_app(store))) as client:
        bob = await open_session(client)
        await notify(client, bob, "bob-1")
        await notify(client, bob, "bob-2")
        async with client.get(TEST_PATH, headers=resume_headers(bob, store.event_id_with("bob-1"))) as response:
            body = await read_body_until(response, "bob-2")
            # The stream follows live once the replay is sent; messages sent before that are only stored
            for attempt in range(20):
                await notify(client, bob, f"bob-live-{attempt}")
                body += await read_body_until(response, "bob-live", timeout=0.1)
                if "bob-live" in body:
                    break

    assert ("bob-2" in body, "bob-live" in body) == (True, True)


async def test_event_store_streams_are_scoped_by_session() -> None:
    store = InMemoryEventStore()
    async with TestClient(TestServer(build_resumable_app(store))) as client:
        alice, bob = await open_session(client), await open_session(client)
        await notify(client, alice, "alice-1")
        await notify(client, bob, "bob-1")

    assert (store.stream_id_with("alice-1"), store.stream_id_with("bob-1")) == (
        f"{alice['mcp-session-id']}/_GET_stream",
        f"{bob['mcp-session-id']}/_GET_stream",
    )
