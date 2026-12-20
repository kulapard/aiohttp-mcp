"""
Integration Tests for StreamableHTTP Transport.

This module provides comprehensive integration tests for the StreamableHTTP transport
layer using real MCP servers, session managers, and end-to-end scenarios.
Unlike the unit tests (test_streamable_http_unit.py) which use mocked requests,
these tests exercise the full stack with real components.

The server keeps no state between requests (ADR 0003): the session manager serves
each POST on a fresh transport, answers every other HTTP method with 405, never
sends an Mcp-Session-Id and ignores one on a request.

Test Coverage:
- StreamableHTTPServerTransport: Integration with real MCP servers
  - Full request/response lifecycle with message handling
  - JSON response mode with request/response matching

- StreamableHTTPSessionManager:
  - A fresh transport per request
  - 405 with Allow: POST for every other HTTP method
  - Concurrent requests

- AppBuilder Integration:
  - Building apps with streamable transport mode
  - Sub-application setup

- Error Handling:
  - Connection cleanup on errors
  - Concurrent operation safety
  - Resource cleanup on termination

Testing Approach:
- Uses real MCP Server instances with registered tools
- Creates actual aiohttp applications and request handlers
- Tests end-to-end message flow from request to response
- Uses asyncio task groups for concurrent operation testing

When to Add Tests Here:
- Testing end-to-end scenarios with real MCP servers
- Testing SessionManager behavior
- Testing AppBuilder integration and app configuration
- Testing concurrent operations and race conditions
- Testing resource cleanup and error recovery

Related Test Files:
- test_admission.py: Admission rules (Accept, Content-Type, size, parse, protocol version, _meta)
- test_streamable_http_unit.py: Unit tests with mocked requests
- test_mcp_client_interop.py: Official mcp SDK client against the server over HTTP
"""

import asyncio
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from http import HTTPStatus
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import ClientSession, HttpVersion, web
from aiohttp.test_utils import TestClient, TestServer

from aiohttp_mcp import AiohttpMCP, AppBuilder, build_mcp_app
from aiohttp_mcp.admission import CONTENT_TYPE_JSON, CONTENT_TYPE_SSE
from aiohttp_mcp.protocol.messages import SessionMessage
from aiohttp_mcp.protocol.models import (
    MCP_PROTOCOL_VERSION_HEADER,
    JSONRPCMessage,
    JSONRPCNotification,
    JSONRPCRequest,
    JSONRPCResponse,
)
from aiohttp_mcp.protocol.server import MCPServer
from aiohttp_mcp.streamable_http import EventType, StreamableHTTPServerTransport
from aiohttp_mcp.streamable_http_manager import StreamableHTTPSessionManager

from .utils import register_mcp_resources, rpc_headers, rpc_params, run_on_default_runner

logger = logging.getLogger(__name__)

TEST_PATH = "/streamable-mcp"


def create_mock_request(
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body_text: str = "",
    query_params: dict[str, str] | None = None,
) -> MagicMock:
    """Create a mock aiohttp request with proper attributes."""
    request = MagicMock()
    request.method = method
    request.headers = headers or {}
    request.text = AsyncMock(return_value=body_text)
    request.query = query_params or {}

    # Add version attribute for aiohttp compatibility
    request.version = HttpVersion(1, 1)

    # Add transport and other required attributes
    request.transport = MagicMock()
    request.url = MagicMock()
    request.url.path = TEST_PATH
    request.remote = "127.0.0.1"
    request.content_type = headers.get("content-type", "") if headers else ""

    return request


@pytest.fixture
def mcp_server() -> MCPServer:
    """Create an AiohttpMCP server for testing."""
    mcp = AiohttpMCP("test-server")

    @mcp.tool()
    def echo_tool(message: str) -> str:
        """Echo a message back."""
        return f"Echo: {message}"

    return mcp.server


@pytest.fixture
def transport() -> StreamableHTTPServerTransport:
    """Create a StreamableHTTPServerTransport in SSE response mode."""
    return StreamableHTTPServerTransport()


@pytest.fixture
def transport_json_mode() -> StreamableHTTPServerTransport:
    """Create a transport with JSON response mode enabled."""
    return StreamableHTTPServerTransport(is_json_response_enabled=True)


@pytest.fixture
def session_manager(mcp_server: MCPServer) -> StreamableHTTPSessionManager:
    """Create a session manager."""
    return StreamableHTTPSessionManager(server=mcp_server, json_response=False)


@pytest.fixture
def valid_jsonrpc_request() -> JSONRPCRequest:
    """Create a valid JSON-RPC request."""
    return JSONRPCRequest(jsonrpc="2.0", id="test-request-1", method="echo_tool", params={"message": "test"})


@pytest.fixture
def valid_jsonrpc_notification() -> JSONRPCNotification:
    """Create a valid JSON-RPC notification."""
    return JSONRPCNotification(jsonrpc="2.0", method="test_notification", params={"data": "test"})


@pytest.fixture
def valid_jsonrpc_response() -> JSONRPCResponse:
    """Create a valid JSON-RPC response."""
    return JSONRPCResponse(jsonrpc="2.0", id="test-request-1", result={"message": "Echo: test"})


@asynccontextmanager
async def create_test_app(
    transport_or_manager: Any, is_session_manager: bool = False
) -> AsyncIterator[web.Application]:
    """Create a test app with the given transport or session manager."""
    app = web.Application()

    if is_session_manager:
        # Session manager setup
        async def setup_session_manager(_app: web.Application) -> AsyncIterator[None]:
            async with transport_or_manager.run():
                yield

        app.cleanup_ctx.append(setup_session_manager)
        app.router.add_route("*", TEST_PATH, transport_or_manager.handle_request)
    else:
        # Direct transport setup
        async def handler(request: web.Request) -> web.StreamResponse:
            async with transport_or_manager.connect() as (read_stream, write_stream):
                # Echo messages back for testing
                async def echo_handler() -> None:
                    async for msg in read_stream:
                        if isinstance(msg, SessionMessage):
                            await write_stream.send(msg)

                async with asyncio.TaskGroup() as tg:
                    tg.create_task(echo_handler())
                    result = await transport_or_manager.handle_request(request)
                return result  # type: ignore[no-any-return]

        app.router.add_route("*", TEST_PATH, handler)

    yield app


class TestStreamableHTTPServerTransport:
    """Test cases for StreamableHTTPServerTransport."""

    # JSON Response Mode Tests
    async def test_json_mode_post_request_with_response(
        self, transport_json_mode: StreamableHTTPServerTransport
    ) -> None:
        """Test POST request in JSON mode that expects a response."""
        request = create_mock_request(
            method="POST",
            headers={
                "accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}",
                "content-type": CONTENT_TYPE_JSON,
            },
            body_text='{"jsonrpc": "2.0", "method": "echo_tool", "id": "test-1", "params": {"message": "hello"}}',
        )

        async with transport_json_mode.connect() as (read_stream, write_stream):
            # Use a task group to run both the mock server and request handling concurrently
            async def mock_server() -> None:
                # Wait for the request to arrive
                session_msg = await read_stream.receive()
                assert isinstance(session_msg, SessionMessage)

                # Send back a response with matching ID
                response_msg = JSONRPCMessage(
                    root=JSONRPCResponse(
                        jsonrpc="2.0",
                        id="test-1",  # This ID must match the request ID
                        result={"message": "Echo: hello"},
                    )
                )
                await write_stream.send(SessionMessage(response_msg))

            async with asyncio.TaskGroup() as tg:
                # Start the mock server to handle incoming requests
                tg.create_task(mock_server())

                # Process the request - this should complete when the response arrives
                response = await transport_json_mode.handle_request(request)

            assert response.status == HTTPStatus.OK
            assert response.headers["Content-Type"] == CONTENT_TYPE_JSON

    async def test_json_mode_post_notification(self, transport_json_mode: StreamableHTTPServerTransport) -> None:
        """Test POST notification in JSON mode (should return 202 Accepted)."""
        request = create_mock_request(
            method="POST",
            headers={
                "accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}",
                "content-type": CONTENT_TYPE_JSON,
            },
            body_text='{"jsonrpc": "2.0", "method": "test_notification", "params": {"data": "test"}}',
        )

        async with transport_json_mode.connect() as (read_stream, _write_stream):
            # For notifications, we still need to consume the message from the read stream
            async def consume_message() -> None:
                session_msg = await read_stream.receive()
                assert isinstance(session_msg, SessionMessage)

            async with asyncio.TaskGroup() as tg:
                # Start the message consumer
                tg.create_task(consume_message())

                # Process the request
                response = await transport_json_mode.handle_request(request)

            assert response.status == HTTPStatus.ACCEPTED

    # Helper Method Tests
    def test_create_json_response_with_message(self, transport: StreamableHTTPServerTransport) -> None:
        """Test _create_json_response with actual message."""
        message = JSONRPCMessage(root=JSONRPCResponse(jsonrpc="2.0", id="test", result={"data": "test"}))
        response = transport._create_json_response(message)
        assert response.status == HTTPStatus.OK
        assert response.headers["Content-Type"] == CONTENT_TYPE_JSON

    def test_create_event_data(self, transport: StreamableHTTPServerTransport) -> None:
        """Test _create_event_data: an SSE message event carrying the message's JSON."""
        message = JSONRPCMessage(root=JSONRPCNotification(jsonrpc="2.0", method="test", params={}))

        event = transport._create_event_data(message)
        assert event.event_type == EventType.MESSAGE
        assert json.loads(event.data) == {"jsonrpc": "2.0", "method": "test", "params": {}}

    async def test_clean_up_memory_streams(self, transport: StreamableHTTPServerTransport) -> None:
        """Test _clean_up_memory_streams cleanup."""
        # Add a mock stream to clean up
        mock_writer = AsyncMock()
        mock_reader = AsyncMock()
        transport._request_streams["test-request"] = (mock_writer, mock_reader)

        await transport._clean_up_memory_streams("test-request")

        # Stream should be removed from mapping
        assert "test-request" not in transport._request_streams
        # Close methods should have been called
        mock_writer.aclose.assert_called_once()
        mock_reader.aclose.assert_called_once()


class TestStreamableHTTPSessionManager:
    """Test cases for StreamableHTTPSessionManager."""

    async def test_run_context_manager_single_use(self, session_manager: StreamableHTTPSessionManager) -> None:
        """Test that run() can only be called once per instance."""
        async with session_manager.run():
            pass

        # Second call should raise error
        with pytest.raises(RuntimeError, match="can only be called once"):
            async with session_manager.run():
                pass

    async def test_handle_request_without_run(self, session_manager: StreamableHTTPSessionManager) -> None:
        """Test that handle_request fails without calling run() first."""
        request = create_mock_request()

        with pytest.raises(RuntimeError, match="Task group is not initialized"):
            await session_manager.handle_request(request)

    async def test_request_handling(self, session_manager: StreamableHTTPSessionManager) -> None:
        """A request gets a fresh transport."""
        request = create_mock_request(
            method="POST",
            headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
            body_text='{"jsonrpc": "2.0", "method": "test", "id": 1}',
        )

        async with session_manager.run():
            # This should create a fresh transport for each request
            response = await session_manager.handle_request(request)
            assert isinstance(response, web.StreamResponse)


class TestAppBuilderIntegration:
    """Test integration with AppBuilder and streamable transport mode."""

    @pytest.fixture
    def mcp_instance(self) -> AiohttpMCP:
        """Create an MCP registry for testing."""
        mcp = AiohttpMCP()
        register_mcp_resources(mcp)
        return mcp

    async def test_app_builder_streamable_mode(self, mcp_instance: AiohttpMCP, mcp_server: MCPServer) -> None:
        """Test AppBuilder with streamable transport mode."""
        app_builder = AppBuilder(
            mcp=mcp_instance,
            path=TEST_PATH,
            json_response=False,
        )

        app = app_builder.build()
        assert isinstance(app, web.Application)

        # Check that the correct route is set up
        routes = list(app.router.routes())
        assert len(routes) == 1
        assert routes[0].method == "*"  # Streamable uses wildcard route

    async def test_build_mcp_app_streamable_mode(self, mcp_instance: AiohttpMCP) -> None:
        """Test build_mcp_app with streamable transport mode."""
        app = build_mcp_app(
            mcp_instance,
            path=TEST_PATH,
            json_response=True,
        )

        assert isinstance(app, web.Application)


class TestErrorHandling:
    """Test error handling and edge cases."""

    async def test_connection_cleanup_on_error(self, transport: StreamableHTTPServerTransport) -> None:
        """Test proper cleanup when connection encounters errors."""
        async with transport.connect() as (_read_stream, write_stream):
            # Simulate an error condition by closing the write stream
            await write_stream.aclose()

            # The test passes if we can successfully close the connection
            # without raising exceptions during cleanup
            pass

    async def test_concurrent_session_operations(self, session_manager: StreamableHTTPSessionManager) -> None:
        """Test concurrent operations on session manager."""

        async def make_request(request_id: str) -> web.StreamResponse:
            request = create_mock_request(
                method="POST",
                headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
                body_text=f'{{"jsonrpc": "2.0", "method": "initialize", "id": "{request_id}"}}',
            )
            return await session_manager.handle_request(request)

        async with session_manager.run():
            # Make multiple concurrent requests
            tasks = [make_request(f"req-{i}") for i in range(5)]
            responses = await asyncio.gather(*tasks, return_exceptions=True)

            # All requests should complete successfully
            for response in responses:
                assert not isinstance(response, Exception)
                assert isinstance(response, web.StreamResponse)

    async def test_resource_cleanup_on_termination(self, transport: StreamableHTTPServerTransport) -> None:
        """Test that resources are properly cleaned up on termination."""
        async with transport.connect():
            await transport.terminate()

            # All streams should be cleaned up
            assert len(transport._request_streams) == 0


class TestSessionManagerEdgeCases:
    """Test edge cases in StreamableHTTPSessionManager."""

    async def test_handle_request_not_running(self) -> None:
        """Calling handle_request before run() raises RuntimeError."""
        mcp = AiohttpMCP()
        register_mcp_resources(mcp)
        manager = StreamableHTTPSessionManager(server=mcp.server)
        request = create_mock_request(
            method="POST",
            headers={
                "accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}",
                "content-type": CONTENT_TYPE_JSON,
            },
            body_text='{"jsonrpc": "2.0", "method": "initialize", "id": "1"}',
        )
        with pytest.raises(RuntimeError, match="Task group is not initialized"):
            await manager.handle_request(request)

    async def test_failed_server_task_is_logged_and_forgotten(self, caplog: pytest.LogCaptureFixture) -> None:
        mcp = AiohttpMCP()
        manager = StreamableHTTPSessionManager(server=mcp.server, json_response=True)
        request = create_mock_request(
            method="POST",
            headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
            body_text='{"jsonrpc": "2.0", "method": "tools/list", "id": "1"}',
        )
        with patch.object(mcp.server, "run", AsyncMock(side_effect=RuntimeError("boom"))):
            async with manager.run():
                response = await asyncio.wait_for(manager.handle_request(request), 2)
                async with asyncio.timeout(2):
                    while manager._tasks:
                        await asyncio.sleep(0.01)

        assert response.status == HTTPStatus.INTERNAL_SERVER_ERROR
        [failure] = [
            r for r in caplog.records if r.name == "aiohttp_mcp.streamable_http_manager" and r.levelno >= logging.ERROR
        ]
        assert failure.getMessage().startswith("Server task failed")
        # The transport's task group wraps the server's error
        assert isinstance(failure.exc_info, tuple)
        error = failure.exc_info[1]
        assert isinstance(error, ExceptionGroup)
        assert error.subgroup(lambda e: str(e) == "boom") is not None


METHOD_NOT_ALLOWED_BODY = {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Method Not Allowed"}}


@pytest.mark.parametrize("protocol_version", [None, "2025-11-25", "2026-07-28"])
@pytest.mark.parametrize("http_method", ["GET", "DELETE", "PUT", "PATCH"])
async def test_methods_other_than_post_get_405(http_method: str, protocol_version: str | None) -> None:
    """No standalone GET stream and no session to DELETE at any version (ADR 0003)."""
    headers = {"Accept": CONTENT_TYPE_SSE, "mcp-session-id": "from-an-earlier-server"}
    if protocol_version is not None:
        headers[MCP_PROTOCOL_VERSION_HEADER] = protocol_version
    async with TestClient(TestServer(build_mcp_app(AiohttpMCP(), path=TEST_PATH))) as http:
        response = await http.request(http_method, TEST_PATH, headers=headers)
        body = await response.json()

    assert (response.status, response.headers.get("Allow"), body) == (
        HTTPStatus.METHOD_NOT_ALLOWED,
        "POST",
        METHOD_NOT_ALLOWED_BODY,
    )
    assert "mcp-session-id" not in response.headers


INITIALIZE_PARAMS = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}


@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize(
    ("protocol_version", "method", "params"),
    [
        pytest.param(None, "initialize", INITIALIZE_PARAMS, id="initialize"),
        pytest.param("2025-11-25", "tools/list", {}, id="2025-11-25"),
        pytest.param("2026-07-28", "tools/list", {}, id="2026-07-28"),
    ],
)
async def test_mcp_session_id_is_ignored_and_never_sent(
    json_response: bool, protocol_version: str | None, method: str, params: dict[str, Any]
) -> None:
    """A request with a session ID from an earlier server is served as any other, and no response mints one."""
    app = build_mcp_app(AiohttpMCP(), path=TEST_PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(
            TEST_PATH,
            json={"jsonrpc": "2.0", "id": 1, "method": method, "params": rpc_params(protocol_version, params)},
            headers={**rpc_headers(protocol_version), "mcp-session-id": "from-an-earlier-server"},
        )
        text = await response.text()

    assert (response.status, "mcp-session-id" in response.headers) == (HTTPStatus.OK, False)
    assert '"result"' in text


async def wait_for_disconnect(request: web.Request) -> None:
    while request.transport is not None:
        await asyncio.sleep(0.01)


def sse_messages(body: str) -> list[dict[str, Any]]:
    return [json.loads(line.removeprefix("data: ")) for line in body.splitlines() if line.startswith("data: ")]


def log_message(text: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": text}}


@pytest.mark.parametrize("protocol_version", ["2026-07-28", "2025-11-25"])
async def test_tool_runs_to_completion_after_client_closes_its_sse_stream(
    protocol_version: str, caplog: pytest.LogCaptureFixture
) -> None:
    """A 2026-07-28 client closes the response stream to cancel a request, e.g. on its read timeout."""
    entered = asyncio.Event()
    release = asyncio.Event()
    handled = asyncio.Event()
    finished = asyncio.Event()
    requests: list[web.Request] = []
    mcp = AiohttpMCP()

    @web.middleware
    async def mark_handled(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        try:
            return await handler(request)
        finally:
            handled.set()

    @mcp.tool()
    async def slow() -> str:
        """Notify and finish once released"""
        ctx = mcp.get_context()
        assert ctx.request is not None
        requests.append(ctx.request)
        entered.set()
        await release.wait()
        await ctx.info("still working")
        # Writing to the closed stream ends the handler; the tool goes on notifying after that
        await handled.wait()
        await ctx.info("almost done")
        finished.set()
        return "done"

    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH, json_response=False)
    params: dict[str, Any] = {"name": "slow", "arguments": {}}
    if protocol_version == "2026-07-28":
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": protocol_version,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    app = app_builder.build()
    app.middlewares.append(mark_handled)
    async with run_on_default_runner(app, TEST_PATH) as url, ClientSession() as session:
        response = await session.post(
            url,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params},
            headers={
                "Accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}",
                MCP_PROTOCOL_VERSION_HEADER: protocol_version,
            },
        )
        assert response.status == HTTPStatus.OK
        await entered.wait()
        response.close()

        async with asyncio.timeout(5.0):
            await wait_for_disconnect(requests[0])
            release.set()
            await finished.wait()
            while app_builder._session_manager._tasks:
                await asyncio.sleep(0.01)

    assert [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING] == []
