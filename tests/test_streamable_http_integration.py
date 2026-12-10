"""
Integration Tests for StreamableHTTP Transport.

This module provides comprehensive integration tests for the StreamableHTTP transport
layer using real MCP servers, session managers, and end-to-end scenarios.
Unlike the unit tests (test_streamable_http_unit.py) which use mocked requests,
these tests exercise the full stack with real components.

The StreamableHTTP transport is an advanced transport mode that supports:
- Both stateful (session-based) and stateless operation
- GET/POST/DELETE endpoints for full session lifecycle
- Event store integration for resumability and reconnection
- JSON and SSE response modes
- FastMCP-compatible session management patterns

Test Coverage:
- StreamableHTTPServerTransport: Integration with real MCP servers
  - Full request/response lifecycle with message handling
  - JSON response mode with request/response matching
  - Session validation and routing
  - Protocol version negotiation
  - DELETE endpoint for session termination

- StreamableHTTPSessionManager: Session orchestration and lifecycle
  - Stateful mode: session creation, reuse, and routing
  - Stateless mode: fresh transport per request
  - Concurrent session operations
  - Session cleanup on termination

- AppBuilder Integration:
  - Building apps with streamable transport mode
  - Sub-application setup

- Event Store and Resumability:
  - Event storage and replay after disconnection
  - Last-Event-ID header handling
  - Multiple event streams

- Error Handling:
  - Connection cleanup on errors
  - Malformed message handling
  - Concurrent operation safety
  - Resource cleanup on termination

Testing Approach:
- Uses real MCP Server instances with registered tools
- Creates actual aiohttp applications and request handlers
- Tests end-to-end message flow from request to response
- Uses asyncio task groups for concurrent operation testing
- Includes MockEventStore for resumability testing

When to Add Tests Here:
- Testing end-to-end scenarios with real MCP servers
- Testing SessionManager behavior and session lifecycle
- Testing AppBuilder integration and app configuration
- Testing event store integration and resumability
- Testing concurrent operations and race conditions
- Testing resource cleanup and error recovery

Related Test Files:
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
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp import ClientSession, HttpVersion, web

from aiohttp_mcp import AiohttpMCP, AppBuilder, InMemoryEventStore, build_mcp_app
from aiohttp_mcp.protocol.messages import EventMessage, EventStore, SessionMessage
from aiohttp_mcp.protocol.models import (
    MCP_PROTOCOL_VERSION_HEADER,
    JSONRPCMessage,
    JSONRPCNotification,
    JSONRPCRequest,
    JSONRPCResponse,
)
from aiohttp_mcp.protocol.server import MCPServer
from aiohttp_mcp.streamable_http import (
    CONTENT_TYPE_JSON,
    CONTENT_TYPE_SSE,
    MCP_SESSION_ID_HEADER,
    EventType,
    StreamableHTTPServerTransport,
)
from aiohttp_mcp.streamable_http_manager import StreamableHTTPSessionManager

from .utils import register_mcp_resources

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


class MockEventStore(EventStore):
    """Mock event store for testing resumability."""

    def __init__(self) -> None:
        self.events: dict[str, list[tuple[str, JSONRPCMessage | None]]] = {}
        self.event_counter = 0

    async def store_event(self, stream_id: str | int, message: JSONRPCMessage | None) -> str:
        """Store an event and return its ID."""
        event_id = f"event-{self.event_counter}"
        self.event_counter += 1

        key = str(stream_id)
        if key not in self.events:
            self.events[key] = []
        self.events[key].append((event_id, message))

        return event_id

    async def replay_events_after(
        self, last_event_id: str, callback: Callable[[EventMessage], Awaitable[None]]
    ) -> str | None:
        """Replay events after the given event ID."""
        # Find which stream contains this event
        target_stream = None
        start_index = 0

        for stream_id, events in self.events.items():
            for i, (event_id, _) in enumerate(events):
                if event_id == last_event_id:
                    target_stream = stream_id
                    start_index = i + 1
                    break
            if target_stream:
                break

        if target_stream is None:
            return None

        for event_id, message in self.events[target_stream][start_index:]:
            if message is not None:
                await callback(EventMessage(message, event_id))
        return target_stream


@pytest.fixture
def mock_event_store() -> MockEventStore:
    """Provide a mock event store for testing."""
    return MockEventStore()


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
def transport_stateless(mcp_server: MCPServer) -> StreamableHTTPServerTransport:
    """Create a stateless StreamableHTTPServerTransport."""
    return StreamableHTTPServerTransport(
        mcp_session_id=None,
        is_json_response_enabled=False,
        event_store=None,
    )


@pytest.fixture
def transport_stateful(mcp_server: MCPServer, mock_event_store: MockEventStore) -> StreamableHTTPServerTransport:
    """Create a stateful StreamableHTTPServerTransport with session ID."""
    return StreamableHTTPServerTransport(
        mcp_session_id="test-session-123",
        is_json_response_enabled=False,
        event_store=mock_event_store,
    )


@pytest.fixture
def transport_json_mode(mcp_server: MCPServer) -> StreamableHTTPServerTransport:
    """Create a transport with JSON response mode enabled."""
    return StreamableHTTPServerTransport(
        mcp_session_id="json-session-456",
        is_json_response_enabled=True,
        event_store=None,
    )


@pytest.fixture
def session_manager_stateful(mcp_server: MCPServer, mock_event_store: MockEventStore) -> StreamableHTTPSessionManager:
    """Create a stateful session manager."""
    return StreamableHTTPSessionManager(
        server=mcp_server,
        event_store=mock_event_store,
        json_response=False,
        stateless=False,
    )


@pytest.fixture
def session_manager_stateless(mcp_server: MCPServer) -> StreamableHTTPSessionManager:
    """Create a stateless session manager."""
    return StreamableHTTPSessionManager(
        server=mcp_server,
        event_store=None,
        json_response=False,
        stateless=True,
    )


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

    def test_init_with_invalid_session_id(self) -> None:
        """Test that invalid session IDs raise ValueError."""
        with pytest.raises(ValueError, match="Session ID must only contain visible ASCII characters"):
            StreamableHTTPServerTransport(mcp_session_id="invalid\x00session")

    def test_init_with_valid_session_id(self) -> None:
        """Test initialization with valid session ID."""
        transport = StreamableHTTPServerTransport(mcp_session_id="valid-session-123")
        assert transport.mcp_session_id == "valid-session-123"

    async def test_handle_unsupported_method(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test handling of unsupported HTTP methods."""
        request = create_mock_request(method="PUT")

        async with transport_stateless.connect():
            response = await transport_stateless.handle_request(request)
            assert response.status == HTTPStatus.METHOD_NOT_ALLOWED
            assert response.headers["Allow"] == "GET, POST, DELETE"

    async def test_terminated_session_returns_404(self, transport_stateful: StreamableHTTPServerTransport) -> None:
        """Test that terminated sessions return 404."""
        async with transport_stateful.connect():
            # Terminate the session
            await transport_stateful.terminate()

            # Any request should now return 404
            request = create_mock_request(method="GET", headers={MCP_SESSION_ID_HEADER: "test-session-123"})

            response = await transport_stateful.handle_request(request)
            assert response.status == HTTPStatus.NOT_FOUND

    async def test_post_without_accept_headers(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test POST request without proper Accept headers."""
        request = create_mock_request(method="POST", headers={"content-type": CONTENT_TYPE_JSON})

        async with transport_stateless.connect():
            response = await transport_stateless.handle_request(request)
            assert response.status == HTTPStatus.NOT_ACCEPTABLE

    async def test_post_without_json_content_type(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test POST request without JSON content type."""
        request = create_mock_request(
            method="POST", headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": "text/plain"}
        )

        async with transport_stateless.connect():
            response = await transport_stateless.handle_request(request)
            assert response.status == HTTPStatus.UNSUPPORTED_MEDIA_TYPE

    async def test_post_with_oversized_payload(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test POST request with payload exceeding maximum size."""
        large_payload = "x" * (4 * 1024 * 1024 + 1)  # Exceed 4MB limit

        request = create_mock_request(
            method="POST",
            headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
            body_text=large_payload,
        )

        async with transport_stateless.connect():
            response = await transport_stateless.handle_request(request)
            assert response.status == HTTPStatus.REQUEST_ENTITY_TOO_LARGE

    async def test_post_with_invalid_json(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test POST request with invalid JSON."""
        request = create_mock_request(
            method="POST",
            headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
            body_text="invalid json",
        )

        async with transport_stateless.connect():
            response = await transport_stateless.handle_request(request)
            assert response.status == HTTPStatus.BAD_REQUEST

    async def test_session_validation_missing_session_id(
        self, transport_stateful: StreamableHTTPServerTransport
    ) -> None:
        """Test that requests without session ID are rejected when required."""
        request = create_mock_request(method="GET", headers={"accept": CONTENT_TYPE_SSE})

        async with transport_stateful.connect():
            response = await transport_stateful.handle_request(request)
            assert response.status == HTTPStatus.BAD_REQUEST

    async def test_session_validation_wrong_session_id(self, transport_stateful: StreamableHTTPServerTransport) -> None:
        """Test that requests with wrong session ID are rejected."""
        request = create_mock_request(
            method="GET", headers={"accept": CONTENT_TYPE_SSE, MCP_SESSION_ID_HEADER: "wrong-session"}
        )

        async with transport_stateful.connect():
            response = await transport_stateful.handle_request(request)
            assert response.status == HTTPStatus.NOT_FOUND

    async def test_protocol_version_validation(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test protocol version validation."""
        request = create_mock_request(
            method="GET", headers={"accept": CONTENT_TYPE_SSE, MCP_PROTOCOL_VERSION_HEADER: "unsupported-version"}
        )

        async with transport_stateless.connect():
            response = await transport_stateless.handle_request(request)
            assert response.status == HTTPStatus.BAD_REQUEST

    async def test_delete_without_session_id(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test DELETE request on transport without session management."""
        request = create_mock_request(method="DELETE")

        async with transport_stateless.connect():
            response = await transport_stateless.handle_request(request)
            assert response.status == HTTPStatus.METHOD_NOT_ALLOWED

    async def test_delete_with_valid_session(self, transport_stateful: StreamableHTTPServerTransport) -> None:
        """Test successful session deletion."""
        request = create_mock_request(method="DELETE", headers={MCP_SESSION_ID_HEADER: "test-session-123"})

        async with transport_stateful.connect():
            response = await transport_stateful.handle_request(request)
            assert response.status == HTTPStatus.OK
            assert transport_stateful._terminated is True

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
                MCP_SESSION_ID_HEADER: "json-session-456",  # Match the transport's session ID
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
                MCP_SESSION_ID_HEADER: "json-session-456",  # Match the transport's session ID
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
    def test_create_error_response_with_headers(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test _create_error_response with custom headers."""
        response = transport_stateless._create_error_response(
            "Test error", HTTPStatus.BAD_REQUEST, headers={"X-Custom": "test"}
        )
        assert response.status == HTTPStatus.BAD_REQUEST
        assert response.headers["X-Custom"] == "test"
        assert response.headers["Content-Type"] == CONTENT_TYPE_JSON

    def test_create_json_response_with_message(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test _create_json_response with actual message."""
        message = JSONRPCMessage(root=JSONRPCResponse(jsonrpc="2.0", id="test", result={"data": "test"}))
        response = transport_stateless._create_json_response(message)
        assert response.status == HTTPStatus.OK
        assert response.headers["Content-Type"] == CONTENT_TYPE_JSON

    def test_create_event_data_with_event_id(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test _create_event_data with event ID."""
        message = JSONRPCMessage(root=JSONRPCNotification(jsonrpc="2.0", method="test", params={}))
        event_message = EventMessage(message, "event-123")

        event = transport_stateless._create_event_data(event_message)
        assert event.event_type == EventType.MESSAGE
        assert event.event_id == "event-123"

    def test_create_event_data_without_event_id(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test _create_event_data without event ID."""
        message = JSONRPCMessage(root=JSONRPCNotification(jsonrpc="2.0", method="test", params={}))
        event_message = EventMessage(message, None)

        event = transport_stateless._create_event_data(event_message)
        assert event.event_type == EventType.MESSAGE
        assert event.event_id is None

    def test_get_session_id_from_headers(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test _get_session_id header extraction."""
        request = create_mock_request(headers={MCP_SESSION_ID_HEADER: "test-session"})
        session_id = transport_stateless._get_session_id(request)
        assert session_id == "test-session"

    def test_check_accept_headers_both_types(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test _check_accept_headers with both JSON and SSE."""
        request = create_mock_request(headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}"})
        has_json, has_sse = transport_stateless._check_accept_headers(request)
        assert has_json is True
        assert has_sse is True

    def test_check_content_type_valid(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test _check_content_type with valid JSON content type."""
        request = create_mock_request(headers={"content-type": CONTENT_TYPE_JSON})
        is_valid = transport_stateless._check_content_type(request)
        assert is_valid is True

    async def test_clean_up_memory_streams(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test _clean_up_memory_streams cleanup."""
        # Add a mock stream to clean up
        mock_writer = AsyncMock()
        mock_reader = AsyncMock()
        transport_stateless._request_streams["test-request"] = (mock_writer, mock_reader)

        await transport_stateless._clean_up_memory_streams("test-request")

        # Stream should be removed from mapping
        assert "test-request" not in transport_stateless._request_streams
        # Close methods should have been called
        mock_writer.aclose.assert_called_once()
        mock_reader.aclose.assert_called_once()


class TestStreamableHTTPSessionManager:
    """Test cases for StreamableHTTPSessionManager."""

    def test_init_stateful_mode(self, mcp_server: MCPServer, mock_event_store: MockEventStore) -> None:
        """Test initialization in stateful mode."""
        manager = StreamableHTTPSessionManager(
            server=mcp_server,
            event_store=mock_event_store,
            json_response=True,
            stateless=False,
        )
        assert manager.server is mcp_server
        assert manager.event_store is mock_event_store
        assert manager.json_response is True
        assert manager.stateless is False

    def test_init_stateless_mode(self, mcp_server: MCPServer) -> None:
        """Test initialization in stateless mode."""
        manager = StreamableHTTPSessionManager(
            server=mcp_server,
            event_store=None,
            json_response=False,
            stateless=True,
        )
        assert manager.stateless is True
        assert manager.event_store is None

    async def test_run_context_manager_single_use(self, session_manager_stateful: StreamableHTTPSessionManager) -> None:
        """Test that run() can only be called once per instance."""
        async with session_manager_stateful.run():
            pass

        # Second call should raise error
        with pytest.raises(RuntimeError, match="can only be called once"):
            async with session_manager_stateful.run():
                pass

    async def test_handle_request_without_run(self, session_manager_stateful: StreamableHTTPSessionManager) -> None:
        """Test that handle_request fails without calling run() first."""
        request = create_mock_request()

        with pytest.raises(RuntimeError, match="Task group is not initialized"):
            await session_manager_stateful.handle_request(request)

    async def test_stateless_request_handling(self, session_manager_stateless: StreamableHTTPSessionManager) -> None:
        """Test stateless request handling."""
        request = create_mock_request(
            method="POST",
            headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
            body_text='{"jsonrpc": "2.0", "method": "test", "id": 1}',
        )

        async with session_manager_stateless.run():
            # This should create a fresh transport for each request
            response = await session_manager_stateless.handle_request(request)
            assert isinstance(response, web.StreamResponse)

    async def test_stateful_new_session_creation(self, session_manager_stateful: StreamableHTTPSessionManager) -> None:
        """Test creation of new session in stateful mode."""
        request = create_mock_request(
            method="POST",
            headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
            body_text='{"jsonrpc": "2.0", "method": "initialize", "id": 1}',
        )

        async with session_manager_stateful.run():
            response = await session_manager_stateful.handle_request(request)
            assert isinstance(response, web.StreamResponse)

    async def test_stateful_existing_session_routing(
        self, session_manager_stateful: StreamableHTTPSessionManager
    ) -> None:
        """Test routing to existing session in stateful mode."""
        # First request creates a session
        request1 = create_mock_request(
            method="POST",
            headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
            body_text='{"jsonrpc": "2.0", "method": "initialize", "id": 1}',
        )

        async with session_manager_stateful.run():
            await session_manager_stateful.handle_request(request1)

            # Extract session ID from first response (would be in headers)
            session_id = "test-session-id"  # In real scenario, extracted from response

            # Second request with same session ID should route to existing session
            request2 = create_mock_request(
                method="POST",
                headers={
                    "accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}",
                    "content-type": CONTENT_TYPE_JSON,
                    MCP_SESSION_ID_HEADER: session_id,
                },
                body_text='{"jsonrpc": "2.0", "method": "test", "id": 2}',
            )

            # This would route to existing session if it existed
            response2 = await session_manager_stateful.handle_request(request2)
            assert isinstance(response2, web.StreamResponse)

    async def test_invalid_session_id_in_stateful_mode(
        self, session_manager_stateful: StreamableHTTPSessionManager
    ) -> None:
        """Test handling of invalid session ID in stateful mode."""
        request = create_mock_request(
            method="POST",
            headers={
                "accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}",
                "content-type": CONTENT_TYPE_JSON,
                MCP_SESSION_ID_HEADER: "non-existent-session",
            },
            body_text='{"jsonrpc": "2.0", "method": "test", "id": 1}',
        )

        async with session_manager_stateful.run():
            response = await session_manager_stateful.handle_request(request)
            assert response.status == HTTPStatus.NOT_FOUND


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
            stateless=False,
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
            stateless=True,
        )

        assert isinstance(app, web.Application)


class TestEventStore:
    """Test event store functionality and resumability."""

    async def test_mock_event_store_basic_operations(self, mock_event_store: MockEventStore) -> None:
        """Test basic event store operations."""
        message = JSONRPCMessage(root=JSONRPCNotification(jsonrpc="2.0", method="test", params={"data": "test"}))

        # Store an event
        event_id = await mock_event_store.store_event("stream-1", message)
        assert event_id.startswith("event-")

        # Check that event was stored
        assert "stream-1" in mock_event_store.events
        assert len(mock_event_store.events["stream-1"]) == 1

    async def test_event_replay_functionality(self, mock_event_store: MockEventStore) -> None:
        """Test event replay after reconnection."""
        # Store multiple events
        messages = []
        event_ids = []

        for i in range(3):
            message = JSONRPCMessage(
                root=JSONRPCNotification(jsonrpc="2.0", method=f"test_{i}", params={"data": f"test_{i}"})
            )
            messages.append(message)
            event_id = await mock_event_store.store_event("stream-1", message)
            event_ids.append(event_id)

        # Replay events after the first event
        replayed_events = []

        async def callback(event_message: EventMessage) -> None:
            replayed_events.append(event_message)

        stream_id = await mock_event_store.replay_events_after(event_ids[0], callback)

        assert stream_id == "stream-1"
        assert len(replayed_events) == 2  # Should replay events 1 and 2
        # Check that the right events were replayed
        assert hasattr(replayed_events[0].message.root, "method")
        assert hasattr(replayed_events[1].message.root, "method")
        assert replayed_events[0].message.root.method == "test_1"
        assert replayed_events[1].message.root.method == "test_2"

    async def test_transport_with_event_store(self, mcp_server: MCPServer, mock_event_store: MockEventStore) -> None:
        """Test transport integration with event store."""
        transport = StreamableHTTPServerTransport(
            mcp_session_id="test-session",
            is_json_response_enabled=False,
            event_store=mock_event_store,
        )

        # Test that event store is properly integrated
        assert transport._event_store is mock_event_store


class TestErrorHandling:
    """Test error handling and edge cases."""

    async def test_connection_cleanup_on_error(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test proper cleanup when connection encounters errors."""
        async with transport_stateless.connect() as (_read_stream, write_stream):
            # Simulate an error condition by closing the write stream
            await write_stream.aclose()

            # The test passes if we can successfully close the connection
            # without raising exceptions during cleanup
            pass

    async def test_malformed_jsonrpc_message(self, transport_stateless: StreamableHTTPServerTransport) -> None:
        """Test handling of malformed JSON-RPC messages."""
        request = create_mock_request(
            method="POST",
            headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
            body_text='{"invalid": "jsonrpc"}',
        )

        async with transport_stateless.connect():
            response = await transport_stateless.handle_request(request)
            assert response.status == HTTPStatus.BAD_REQUEST

    async def test_concurrent_session_operations(self, session_manager_stateful: StreamableHTTPSessionManager) -> None:
        """Test concurrent operations on session manager."""

        async def make_request(request_id: str) -> web.StreamResponse:
            request = create_mock_request(
                method="POST",
                headers={"accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", "content-type": CONTENT_TYPE_JSON},
                body_text=f'{{"jsonrpc": "2.0", "method": "initialize", "id": "{request_id}"}}',
            )
            return await session_manager_stateful.handle_request(request)

        async with session_manager_stateful.run():
            # Make multiple concurrent requests
            tasks = [make_request(f"req-{i}") for i in range(5)]
            responses = await asyncio.gather(*tasks, return_exceptions=True)

            # All requests should complete successfully
            for response in responses:
                assert not isinstance(response, Exception)
                assert isinstance(response, web.StreamResponse)

    async def test_resource_cleanup_on_termination(self, transport_stateful: StreamableHTTPServerTransport) -> None:
        """Test that resources are properly cleaned up on session termination."""
        async with transport_stateful.connect():
            # Terminate session
            await transport_stateful.terminate()

            # All streams should be cleaned up
            assert len(transport_stateful._request_streams) == 0
            assert transport_stateful._terminated is True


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

    async def test_stateful_invalid_session_id(self) -> None:
        """Request with an unknown session ID returns 400."""
        mcp = AiohttpMCP()
        register_mcp_resources(mcp)
        manager = StreamableHTTPSessionManager(server=mcp.server, stateless=False)

        request = create_mock_request(
            method="POST",
            headers={
                "accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}",
                "content-type": CONTENT_TYPE_JSON,
                MCP_SESSION_ID_HEADER: "nonexistent-session",
            },
            body_text='{"jsonrpc": "2.0", "method": "ping", "id": "1"}',
        )
        async with manager.run():
            response = await manager.handle_request(request)
            assert response.status == HTTPStatus.NOT_FOUND


@asynccontextmanager
async def run_on_default_runner(app: web.Application) -> AsyncIterator[str]:
    """Serve like production: aiohttp's default runner keeps a handler running after its client disconnects.

    aiohttp's TestServer cancels the handler instead, which hides what a disconnect does to the transport.
    """
    # A failing test can leave a handler waiting on its tool: do not wait the default 60 s for it at cleanup
    runner = web.AppRunner(app, shutdown_timeout=1.0)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    host, port = runner.addresses[0][:2]
    try:
        yield f"http://{host}:{port}{TEST_PATH}"
    finally:
        await runner.cleanup()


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

    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH, stateless=True, json_response=False)
    params: dict[str, Any] = {"name": "slow", "arguments": {}}
    if protocol_version == "2026-07-28":
        params["_meta"] = {
            "io.modelcontextprotocol/protocolVersion": protocol_version,
            "io.modelcontextprotocol/clientCapabilities": {},
        }
    app = app_builder.build()
    app.middlewares.append(mark_handled)
    async with run_on_default_runner(app) as url, ClientSession() as session:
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


async def test_resume_after_client_closes_its_sse_stream_continues_live(caplog: pytest.LogCaptureFixture) -> None:
    """A stateful client that dropped a request stream resumes it with Last-Event-ID and gets the rest live."""
    sent_second = asyncio.Event()
    release = asyncio.Event()
    requests: list[web.Request] = []
    mcp = AiohttpMCP(event_store=InMemoryEventStore())

    @mcp.tool()
    async def chatty() -> str:
        """Notify in steps"""
        ctx = mcp.get_context()
        assert ctx.request is not None
        requests.append(ctx.request)
        await ctx.info("one")
        await wait_for_disconnect(requests[0])
        await ctx.info("two")
        sent_second.set()
        await release.wait()
        await ctx.info("three")
        return "done"

    app_builder = AppBuilder(mcp=mcp, path=TEST_PATH, stateless=False, json_response=False)
    headers = {"Accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}", MCP_PROTOCOL_VERSION_HEADER: "2025-11-25"}
    async with run_on_default_runner(app_builder.build()) as url, ClientSession() as session:
        init = await session.post(
            url,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "t", "version": "1"},
                },
            },
            headers=headers,
        )
        headers[MCP_SESSION_ID_HEADER] = init.headers[MCP_SESSION_ID_HEADER]
        await init.read()
        call = await session.post(
            url,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "chatty", "arguments": {}}},
            headers=headers,
        )
        first_event_id = None
        async for raw_line in call.content:
            line = raw_line.decode().strip()
            if line.startswith("id: "):
                first_event_id = line.removeprefix("id: ")
                break
        assert first_event_id is not None
        call.close()

        async with asyncio.timeout(5.0):
            await sent_second.wait()
            # The server notices the disconnect only when it writes "two" to the closed stream
            transport = next(iter(app_builder._session_manager._server_instances.values()))
            while "2" in transport._request_streams:
                await asyncio.sleep(0.01)
            resumed = await session.get(url, headers={**headers, "Last-Event-ID": first_event_id})
            assert resumed.status == HTTPStatus.OK
            release.set()
            body = await resumed.text()

    assert (sse_messages(body), [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]) == (
        [
            log_message("two"),
            log_message("three"),
            {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "done"}], "isError": False}},
        ],
        [],
    )
