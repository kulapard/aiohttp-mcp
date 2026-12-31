"""
Unit tests for the Streamable HTTP endpoint (StreamableHTTPEndpoint) with mocked requests.

The endpoint serves each POST request, as JSON or as an SSE stream, and keeps no state between
requests (ADR 0003). These tests cover error paths that are hard to reach over real HTTP:
the JSON-RPC id of each error the endpoint builds itself (issue #155).

Related test files:
- test_admission.py: Admission rules (Accept, Content-Type, size, parse, protocol version, _meta)
- test_streamable_http_integration.py: The endpoint over HTTP
- test_mcp_client_interop.py: Official mcp SDK client against the server over HTTP
"""

import asyncio
import gc
import json
from http import HTTPStatus
from typing import Any
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from aiohttp import HttpVersion, web
from aiohttp_sse import EventSourceResponse
from multidict import CIMultiDict, CIMultiDictProxy

from aiohttp_mcp import AiohttpMCP
from aiohttp_mcp.admission import CONTENT_TYPE_JSON, CONTENT_TYPE_SSE
from aiohttp_mcp.protocol.models import (
    INTERNAL_ERROR,
    MCP_PROTOCOL_VERSION_HEADER,
    ErrorData,
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCResponse,
)
from aiohttp_mcp.streamable_http import respond, response_status
from aiohttp_mcp.streamable_http_endpoint import StreamableHTTPEndpoint


def create_mock_request(headers: dict[str, str], body_text: str = "") -> MagicMock:
    """A mock POST aiohttp request."""
    request = MagicMock()
    request.method = "POST"
    request.headers = CIMultiDictProxy(CIMultiDict(headers))
    request.read = AsyncMock(return_value=body_text.encode())
    request.version = HttpVersion(1, 1)
    request.content_type = headers.get("content-type", "")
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
def endpoint() -> StreamableHTTPEndpoint:
    return StreamableHTTPEndpoint(AiohttpMCP().server, json_response=True)


class TestErrorResponseIds:
    """An error carries the id of the request it answers, and no id when it answers none (issue #155)."""

    async def test_failure_after_parse_carries_the_request_id(self, endpoint: StreamableHTTPEndpoint) -> None:
        request = create_mock_request(POST_HEADERS, '{"jsonrpc": "2.0", "id": 7, "method": "tools/list"}')
        with patch.object(endpoint.server, "handle_request", side_effect=RuntimeError("boom")):
            response = await endpoint.handle_request(request)

        assert (response.status, error_body(response)) == (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {
                "jsonrpc": "2.0",
                "id": 7,
                "error": {"code": INTERNAL_ERROR, "message": "Internal error"},
            },
        )

    async def test_failure_before_parse_has_no_id(self, endpoint: StreamableHTTPEndpoint) -> None:
        request = create_mock_request(POST_HEADERS)
        request.read = AsyncMock(side_effect=ConnectionResetError("reset"))
        response = await endpoint.handle_request(request)

        assert (response.status, error_body(response)) == (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            {"jsonrpc": "2.0", "error": {"code": INTERNAL_ERROR, "message": "Internal error"}},
        )


@pytest.mark.parametrize(
    ("code", "version", "status"),
    [
        (-32601, "2026-07-28", HTTPStatus.NOT_FOUND),
        (-32021, "2026-07-28", HTTPStatus.BAD_REQUEST),
        (-32602, "2026-07-28", HTTPStatus.OK),
        (-32603, "2026-07-28", HTTPStatus.OK),
        (-32601, "2025-11-25", HTTPStatus.OK),
        (-32021, "2025-11-25", HTTPStatus.OK),
        (-32601, "2025-03-26", HTTPStatus.OK),
    ],
)
def test_error_status(code: int, version: str, status: HTTPStatus) -> None:
    """2026-07-28 ties 404 to -32601 (Streamable HTTP, Protocol Version Header) and 400 to -32021 (Basic, `_meta`);
    no other handler error, and no error at a legacy version, changes the status from 200 (ADR 0002)."""
    error = JSONRPCError(id=1, error=ErrorData(code=code, message="m"))

    assert response_status(error, version) == status


@pytest.mark.parametrize("version", ["2026-07-28", "2025-11-25"])
def test_result_status(version: str) -> None:
    assert response_status(JSONRPCResponse(id=1, result={}), version) == HTTPStatus.OK


async def test_failed_opening_of_a_cancelled_request_is_retrieved(monkeypatch: pytest.MonkeyPatch) -> None:
    """The timer opens the stream for a client that is gone, and aiohttp cancels the handler before the response:
    the failed opening must not be reported as "Task exception was never retrieved"."""
    loop = asyncio.get_running_loop()
    loop_errors: list[str | None] = []
    loop.set_exception_handler(lambda _, context: loop_errors.append(context.get("message")))
    monkeypatch.setattr(EventSourceResponse, "DEFAULT_PING_INTERVAL", 0.01)
    # The client is gone: aiohttp has dropped the request's transport
    request = MagicMock(spec=web.Request, transport=None)

    async def handle(send: Any, method_found: Any) -> JSONRPCResponse:
        method_found()
        await asyncio.sleep(0.05)
        raise asyncio.CancelledError

    cancelled = False
    try:
        try:
            await respond(request, handle, "2025-11-25")
        except asyncio.CancelledError:
            # Not pytest.raises: its traceback would keep the task alive past the collection below
            cancelled = True
        gc.collect()
    finally:
        loop.set_exception_handler(None)

    assert (cancelled, loop_errors) == (True, [])


async def test_handler_cancelled_while_the_stream_opens_stops_its_pings(monkeypatch: pytest.MonkeyPatch) -> None:
    """The handler is cancelled while a notification waits for the stream, and again while it closes: once the
    stream has opened, its pings stop all the same."""
    release = asyncio.Event()
    pings: list[asyncio.Task[None]] = []

    async def slow_prepare(self: EventSourceResponse, request: web.Request) -> None:
        await release.wait()
        # What aiohttp-sse's prepare starts, without a connection to write to
        self._ping_task = asyncio.create_task(asyncio.sleep(3600))
        pings.append(self._ping_task)

    monkeypatch.setattr(EventSourceResponse, "prepare", slow_prepare)
    request = MagicMock(spec=web.Request)
    notification = JSONRPCNotification(method="notifications/message", params={"level": "info", "data": "first"})

    async def handle(send: Any, method_found: Any) -> JSONRPCResponse:
        await send(notification)
        return JSONRPCResponse(id=1, result={})

    handler = asyncio.create_task(respond(request, handle, "2025-11-25"))
    for _ in range(3):
        # Cancelled while the notification waits for the stream, then while closing waits for it
        await asyncio.sleep(0)
        handler.cancel()
    await asyncio.wait({handler})
    release.set()
    for _ in range(3):
        await asyncio.sleep(0)

    assert (handler.cancelled(), [ping.cancelled() for ping in pings]) == (True, [True])


@pytest.mark.parametrize("error", [ConnectionResetError, ConnectionError])
async def test_response_is_not_written_after_a_failed_write(
    monkeypatch: pytest.MonkeyPatch, error: type[ConnectionError], caplog: pytest.LogCaptureFixture
) -> None:
    """A task's notification fails because the client is gone while the response waits behind it: the response is
    dropped with every later message, not written to the failed stream."""
    entered = asyncio.Event()
    release = asyncio.Event()
    writes: list[str] = []

    async def prepare(self: EventSourceResponse, request: web.Request) -> None:
        self._ping_task = asyncio.create_task(asyncio.sleep(3600))

    async def send(self: EventSourceResponse, data: str, event: str | None = None) -> None:
        writes.append(data)
        entered.set()
        await release.wait()
        raise error("Connection lost")

    monkeypatch.setattr(EventSourceResponse, "prepare", prepare)
    monkeypatch.setattr(EventSourceResponse, "send", send)
    notification = JSONRPCNotification(method="notifications/message", params={"level": "info", "data": "first"})
    tasks: list[asyncio.Task[None]] = []

    async def handle(notify: Any, method_found: Any) -> JSONRPCResponse:
        tasks.append(asyncio.create_task(notify(notification)))
        await entered.wait()
        # The response now waits for the write under way, which then fails
        asyncio.get_running_loop().call_soon(release.set)
        return JSONRPCResponse(id=1, result={})

    caplog.set_level("DEBUG", logger="aiohttp_mcp.streamable_http")
    await respond(MagicMock(spec=web.Request), handle, "2025-11-25")
    await asyncio.gather(*tasks)

    assert caplog.messages.count("Client is gone: dropping the messages of this request from now on") == 1

    assert [json.loads(data).get("method", "response") for data in writes] == ["notifications/message"]


async def test_nothing_is_written_after_a_failed_write(monkeypatch: pytest.MonkeyPatch) -> None:
    """The request runs on after a notification found its client gone: its later notifications and its response are
    dropped, not written to the failed stream."""
    writes: list[str] = []

    async def prepare(self: EventSourceResponse, request: web.Request) -> None:
        self._ping_task = asyncio.create_task(asyncio.sleep(3600))

    async def send(self: EventSourceResponse, data: str, event: str | None = None) -> None:
        writes.append(json.loads(data)["params"]["data"])
        raise ConnectionResetError

    monkeypatch.setattr(EventSourceResponse, "prepare", prepare)
    monkeypatch.setattr(EventSourceResponse, "send", send)

    async def handle(notify: Any, method_found: Any) -> JSONRPCResponse:
        for text in ("first", "second"):
            await notify(JSONRPCNotification(method="notifications/message", params={"level": "info", "data": text}))
        return JSONRPCResponse(id=1, result={})

    await respond(MagicMock(spec=web.Request), handle, "2025-11-25")

    assert writes == ["first"]


async def test_notification_after_a_failed_request_opens_no_stream(monkeypatch: pytest.MonkeyPatch) -> None:
    """The transport's own guard, without MCPServer's: ``handle`` raises, which the endpoint answers with 500, and a
    task it left running notifies afterwards."""
    prepared: list[EventSourceResponse] = []
    sinks: list[Any] = []

    async def prepare(self: EventSourceResponse, request: web.Request) -> None:
        prepared.append(self)
        raise ConnectionResetError

    monkeypatch.setattr(EventSourceResponse, "prepare", prepare)

    async def handle(notify: Any, method_found: Any) -> JSONRPCResponse:
        sinks.append(notify)
        raise RuntimeError("boom")

    with pytest.raises(RuntimeError, match="boom"):
        await respond(MagicMock(spec=web.Request), handle, "2025-11-25")
    await sinks[0](JSONRPCNotification(method="notifications/message", params={"level": "info", "data": "late"}))

    assert prepared == []


async def test_cancelled_opening_logs_nothing(monkeypatch: pytest.MonkeyPatch) -> None:
    """The event loop shuts down while the stream opens, which cancels every task, the opening too: asyncio has no
    failed callback to report."""
    loop = asyncio.get_running_loop()
    loop_errors: list[str | None] = []
    loop.set_exception_handler(lambda _, context: loop_errors.append(context.get("message")))
    openings: list[asyncio.Task[Any] | None] = []
    opening_started = asyncio.Event()

    async def prepare(self: EventSourceResponse, request: web.Request) -> None:
        openings.append(asyncio.current_task())
        opening_started.set()
        await asyncio.Event().wait()

    monkeypatch.setattr(EventSourceResponse, "prepare", prepare)

    async def handle(notify: Any, method_found: Any) -> JSONRPCResponse:
        await notify(JSONRPCNotification(method="notifications/message", params={"level": "info", "data": "first"}))
        return JSONRPCResponse(id=1, result={})

    handler = asyncio.create_task(respond(MagicMock(spec=web.Request), handle, "2025-11-25"))
    try:
        async with asyncio.timeout(5.0):
            await opening_started.wait()
            for task in (openings[0], handler):
                assert task is not None
                task.cancel()
            await asyncio.wait({handler})
    finally:
        loop.set_exception_handler(None)

    assert (handler.cancelled(), loop_errors) == (True, [])
