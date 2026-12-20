"""
Unit Tests for StreamableHTTP Transport (Mocked).

This module provides unit-level tests for the StreamableHTTP transport layer
using mocked HTTP requests. These tests focus on low-level behavior, edge cases,
and error paths without requiring real MCP servers or HTTP clients.

The StreamableHTTP transport answers one POST request, as JSON or as an SSE
stream, and keeps no state between requests (ADR 0003). The session manager
answers every other HTTP method with 405 (test_streamable_http_integration.py).

Test Coverage:
- Event data serialization
- Connect lifecycle (stream creation, cleanup, multiple contexts)
- Memory stream management for concurrent requests
- POST request handling
- Protocol version negotiation
- JSON vs SSE response mode behavior
- The JSON-RPC id of each error the transport builds (issue #155)

Testing Approach:
- Uses unittest.mock to create mock aiohttp Request objects
- No real HTTP connections or MCP servers required
- Fast, isolated tests for specific code paths
- Focus on error conditions and edge cases

When to Add Tests Here:
- Testing low-level transport behavior with mocked requests
- Testing helper methods and internal utilities
- Testing edge cases that are hard to trigger in integration tests

Related Test Files:
- test_admission.py: Admission rules (Accept, Content-Type, size, parse, protocol version, _meta)
- test_streamable_http_integration.py: Integration tests with real MCP servers
- test_mcp_client_interop.py: Official mcp SDK client against the server over HTTP
"""

import asyncio
import json
from http import HTTPStatus
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import HttpVersion, web

from aiohttp_mcp.admission import CONTENT_TYPE_JSON, CONTENT_TYPE_SSE, MAXIMUM_MESSAGE_SIZE
from aiohttp_mcp.protocol.messages import ServerMessageMetadata, SessionMessage
from aiohttp_mcp.protocol.models import (
    INTERNAL_ERROR,
    INVALID_REQUEST,
    MCP_PROTOCOL_VERSION_HEADER,
    JSONRPCMessage,
    JSONRPCNotification,
    JSONRPCResponse,
)
from aiohttp_mcp.protocol.streams import create_memory_stream
from aiohttp_mcp.streamable_http import EventType, StreamableHTTPServerTransport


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
    request.version = HttpVersion(1, 1)
    request.transport = MagicMock()
    request.url = MagicMock()
    request.url.path = "/mcp"
    request.remote = "127.0.0.1"
    request.content_type = headers.get("content-type", "") if headers else ""
    return request


POST_HEADERS = {
    "accept": f"{CONTENT_TYPE_JSON}, {CONTENT_TYPE_SSE}",
    "content-type": CONTENT_TYPE_JSON,
    MCP_PROTOCOL_VERSION_HEADER: "2025-03-26",
}


def error_body(response: web.StreamResponse) -> Any:
    assert isinstance(response, web.Response) and response.text is not None
    return json.loads(response.text)


@pytest.fixture
def transport() -> StreamableHTTPServerTransport:
    """Create a transport in SSE response mode."""
    return StreamableHTTPServerTransport(is_json_response_enabled=False)


@pytest.fixture
def transport_json_mode() -> StreamableHTTPServerTransport:
    """Create a transport in JSON response mode."""
    return StreamableHTTPServerTransport(is_json_response_enabled=True)


class TestEventData:
    """Test event data creation and formatting."""

    async def test_create_event_data(self, transport: StreamableHTTPServerTransport) -> None:
        message = JSONRPCMessage(root=JSONRPCNotification(jsonrpc="2.0", method="test", params={"data": "value"}))

        event_data = transport._create_event_data(message)

        assert event_data.event_type == EventType.MESSAGE
        assert json.loads(event_data.data) == {"jsonrpc": "2.0", "method": "test", "params": {"data": "value"}}


class TestConnectLifecycle:
    """Test the connect() method lifecycle and stream management."""

    async def test_connect_creates_streams(self, transport: StreamableHTTPServerTransport) -> None:
        """Test that connect() creates read and write streams."""
        async with transport.connect() as (read_stream, write_stream):
            assert read_stream is not None
            assert write_stream is not None

    async def test_connect_cleanup(self, transport: StreamableHTTPServerTransport) -> None:
        """Test that connect() properly cleans up streams."""
        async with transport.connect() as (read_stream, write_stream):
            # Streams should exist inside context
            assert read_stream is not None
            assert write_stream is not None

        # After exiting context, cleanup should have occurred
        # Note: The actual stream closure happens in the background task

    async def test_multiple_connect_contexts(self, transport: StreamableHTTPServerTransport) -> None:
        """Test that multiple connect() contexts can be used."""
        # First connection
        async with transport.connect():
            pass

        # Second connection should work
        async with transport.connect():
            pass


class TestMemoryStreams:
    """Test memory stream management for concurrent requests."""

    async def test_request_stream_creation(self, transport: StreamableHTTPServerTransport) -> None:
        """Test that request streams are created and tracked."""
        async with transport.connect():
            # Initially no request streams
            assert len(transport._request_streams) == 0

    async def test_request_stream_cleanup(self, transport: StreamableHTTPServerTransport) -> None:
        """Test that request streams are cleaned up."""

        request = create_mock_request(
            method="POST",
            headers={
                "accept": CONTENT_TYPE_JSON,
                "content-type": CONTENT_TYPE_JSON,
                MCP_PROTOCOL_VERSION_HEADER: "2025-03-26",
            },
            body_text='{"jsonrpc": "2.0", "method": "initialize", "id": "test-1"}',
        )

        async with transport.connect():
            # Test that the request size is within limits
            assert len(request.text.return_value) < MAXIMUM_MESSAGE_SIZE

            # Handle request
            response = await transport.handle_request(request)

            # Response should be created
            assert response is not None


class TestMessageRouter:
    """Each server message goes to the stream of the request it answers or relates to, or nowhere."""

    async def test_message_without_a_request_stream_is_dropped(self, transport: StreamableHTTPServerTransport) -> None:
        def response(request_id: str) -> SessionMessage:
            return SessionMessage(JSONRPCMessage(root=JSONRPCResponse(id=request_id, result={})))

        notification = JSONRPCMessage(root=JSONRPCNotification(method="notifications/message", params={}))
        async with transport.connect() as (_, write_stream):
            # "_GET_stream" was the key of the standalone GET stream, which took every unscoped message
            transport._request_streams["_GET_stream"] = create_memory_stream(0)
            transport._request_streams["7"] = create_memory_stream(0)
            for message in [
                SessionMessage(notification),
                SessionMessage(notification, metadata=ServerMessageMetadata(related_request_id="9")),
                response("9"),
                response("_GET_stream"),
                response("7"),
            ]:
                await write_stream.send(message)

            # The router keeps order: a misrouted earlier message would arrive before each stream's own response
            async with asyncio.timeout(2):
                received = [await transport._request_streams[key][1].receive() for key in ("_GET_stream", "7")]

        assert received == [response("_GET_stream").message, response("7").message]

    async def test_closed_request_stream_is_unregistered(self, transport: StreamableHTTPServerTransport) -> None:
        async with transport.connect() as (_, write_stream):
            transport._request_streams["7"] = create_memory_stream(0)
            await transport._request_streams["7"][0].aclose()
            await write_stream.send(SessionMessage(JSONRPCMessage(root=JSONRPCResponse(id="7", result={}))))

            async with asyncio.timeout(2):
                while "7" in transport._request_streams:
                    await asyncio.sleep(0.01)


class TestPostRequestHandling:
    """Test POST request handling with various scenarios."""

    async def test_post_with_valid_request(self, transport: StreamableHTTPServerTransport) -> None:
        """Test POST request with all valid headers."""
        request = create_mock_request(
            method="POST",
            headers={
                "accept": CONTENT_TYPE_JSON,
                "content-type": CONTENT_TYPE_JSON,
                MCP_PROTOCOL_VERSION_HEADER: "2025-03-26",
            },
            body_text='{"jsonrpc": "2.0", "method": "initialize", "id": "1"}',
        )

        async with transport.connect():
            response = await transport.handle_request(request)
            # Should return a valid response
            assert response is not None


class TestProtocolNegotiation:
    """Test protocol version negotiation and validation."""

    async def test_protocol_negotiation(self, transport: StreamableHTTPServerTransport) -> None:
        """Test protocol version negotiation with valid request."""
        request = create_mock_request(
            method="POST",
            headers={
                "accept": CONTENT_TYPE_JSON,
                "content-type": CONTENT_TYPE_JSON,
                MCP_PROTOCOL_VERSION_HEADER: "2025-03-26",
            },
            body_text='{"jsonrpc": "2.0", "method": "initialize", "id": "1"}',
        )

        async with transport.connect():
            response = await transport.handle_request(request)
            # Should create a response
            assert response is not None


class TestJsonModeResponses:
    """Test JSON response mode behavior."""

    async def test_json_mode_enabled(self, transport_json_mode: StreamableHTTPServerTransport) -> None:
        """Test that JSON mode is properly enabled."""
        assert transport_json_mode.is_json_response_enabled is True

    async def test_json_mode_disabled(self, transport: StreamableHTTPServerTransport) -> None:
        """Test that JSON mode is disabled by default."""
        assert transport.is_json_response_enabled is False


class TestTerminate:
    """Test transport termination and stream cleanup."""

    async def test_terminate_cleans_request_streams(self, transport: StreamableHTTPServerTransport) -> None:
        """Termination cleans up all request streams."""
        async with transport.connect():
            # Add some request streams
            transport._request_streams["req-1"] = create_memory_stream(0)
            transport._request_streams["req-2"] = create_memory_stream(0)
            assert len(transport._request_streams) == 2

            await transport.terminate()
            assert len(transport._request_streams) == 0


class TestCleanUpMemoryStreams:
    """Test _clean_up_memory_streams edge cases."""

    async def test_cleanup_nonexistent_stream(self, transport: StreamableHTTPServerTransport) -> None:
        """Cleaning up a nonexistent stream is a no-op."""
        async with transport.connect():
            # Should not raise
            await transport._clean_up_memory_streams("nonexistent")

    async def test_cleanup_with_error_during_close(self, transport: StreamableHTTPServerTransport) -> None:
        """Errors during stream close are logged but not raised."""
        async with transport.connect():
            writer_mock = AsyncMock()
            reader_mock = AsyncMock()
            writer_mock.aclose.side_effect = RuntimeError("close failed")
            transport._request_streams["err"] = (writer_mock, reader_mock)

            # Should not raise
            await transport._clean_up_memory_streams("err")
            # Stream should be removed from the dict
            assert "err" not in transport._request_streams


class TestJsonResponseHelpers:
    """Test _create_json_response helper."""

    async def test_json_response_with_custom_headers(self, transport: StreamableHTTPServerTransport) -> None:
        msg = JSONRPCMessage(root=JSONRPCResponse(jsonrpc="2.0", id="1", result={}))
        response = transport._create_json_response(msg, headers={"X-Custom": "val"})
        assert response.headers["X-Custom"] == "val"

    async def test_json_response_none_body(self, transport: StreamableHTTPServerTransport) -> None:
        response = transport._create_json_response(None, HTTPStatus.ACCEPTED)
        assert response.status == HTTPStatus.ACCEPTED
        assert response.body is None


class TestErrorResponseIds:
    """An error carries the id of the request it answers, and no id when it answers none (issue #155)."""

    async def test_failure_after_parse_carries_the_request_id(
        self, transport_json_mode: StreamableHTTPServerTransport
    ) -> None:
        request = create_mock_request(
            method="POST", headers=POST_HEADERS, body_text='{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}'
        )
        async with transport_json_mode.connect():
            # The server no longer reads: handing it the parsed request fails
            assert transport_json_mode._read_stream_writer is not None
            await transport_json_mode._read_stream_writer.aclose()
            response = await transport_json_mode.handle_request(request)

        assert (response.status, error_body(response)) == (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "error": {"code": INTERNAL_ERROR, "message": "Error handling POST request: Stream writer is closed"},
            },
        )

    async def test_failure_after_the_response_arrived_carries_the_request_id(
        self, transport_json_mode: StreamableHTTPServerTransport
    ) -> None:
        request = create_mock_request(
            method="POST", headers=POST_HEADERS, body_text='{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}'
        )
        with patch.object(transport_json_mode, "_create_json_response", side_effect=RuntimeError("boom")):
            async with transport_json_mode.connect() as (_, write_stream):
                handling = asyncio.create_task(transport_json_mode.handle_request(request))
                async with asyncio.timeout(2):
                    while "7" not in transport_json_mode._request_streams:
                        await asyncio.sleep(0.01)
                await write_stream.send(SessionMessage(JSONRPCMessage(root=JSONRPCResponse(id=7, result={}))))
                response = await asyncio.wait_for(handling, 2)

        assert (response.status, error_body(response)) == (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "error": {"code": INTERNAL_ERROR, "message": "Error processing request: boom"},
            },
        )

    async def test_failure_before_parse_has_no_id(self, transport_json_mode: StreamableHTTPServerTransport) -> None:
        request = create_mock_request(method="POST", headers=POST_HEADERS)
        request.text = AsyncMock(side_effect=ConnectionResetError("reset"))
        async with transport_json_mode.connect():
            response = await transport_json_mode.handle_request(request)

        assert (response.status, error_body(response)) == (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {"jsonrpc": "2.0", "error": {"code": INTERNAL_ERROR, "message": "Error handling POST request: reset"}},
        )

    async def test_request_ended_without_a_response_carries_the_request_id(
        self, transport_json_mode: StreamableHTTPServerTransport
    ) -> None:
        request = create_mock_request(
            method="POST", headers=POST_HEADERS, body_text='{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}'
        )
        async with transport_json_mode.connect():
            handling = asyncio.create_task(transport_json_mode.handle_request(request))
            async with asyncio.timeout(2):
                while "7" not in transport_json_mode._request_streams:
                    await asyncio.sleep(0.01)
            # Terminating the transport closes the request's stream before any response arrives
            await transport_json_mode.terminate()
            response = await asyncio.wait_for(handling, 2)

        assert (response.status, error_body(response)) == (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "error": {"code": INVALID_REQUEST, "message": "Error processing request: No response received"},
            },
        )
