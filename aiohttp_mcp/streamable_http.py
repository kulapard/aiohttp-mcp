"""Streamable HTTP responses: one JSON-RPC response as JSON, or an SSE stream of a request's messages."""

import logging
from collections.abc import Awaitable, Callable
from http import HTTPStatus
from typing import Any

from aiohttp import web
from aiohttp_sse import sse_response

from .admission import CONTENT_TYPE_JSON
from .protocol.models import (
    INVALID_REQUEST,
    ErrorData,
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCResponse,
)
from .protocol.server import NotificationSink
from .protocol.typedefs import RequestId

logger = logging.getLogger(__name__)

SSE_HEADERS = {"Cache-Control": "no-cache, no-transform", "Connection": "keep-alive"}


def error_response(
    error_message: str,
    status_code: HTTPStatus,
    error_code: int = INVALID_REQUEST,
    headers: dict[str, str] | None = None,
    request_id: RequestId | None = None,
    data: Any = None,
) -> web.Response:
    """An HTTP error response whose body is a JSON-RPC error; without ``request_id`` the error has no id."""
    response_headers = {"Content-Type": CONTENT_TYPE_JSON}
    if headers:
        response_headers.update(headers)
    error = ErrorData(code=error_code, message=error_message, data=data)
    jsonrpc_error = JSONRPCError(error=error) if request_id is None else JSONRPCError(id=request_id, error=error)
    return web.Response(
        body=jsonrpc_error.model_dump_json(by_alias=True, exclude_none=True),
        status=status_code,
        headers=response_headers,
    )


def json_response(message: JSONRPCResponse | JSONRPCError | None, status: HTTPStatus = HTTPStatus.OK) -> web.Response:
    """The request's response as one JSON object, or no body for 202 Accepted."""
    return web.Response(
        body=message.model_dump_json(by_alias=True, exclude_none=True) if message is not None else None,
        status=status,
        headers={"Content-Type": CONTENT_TYPE_JSON},
    )


async def sse_stream(
    request: web.Request, handle: Callable[[NotificationSink], Awaitable[JSONRPCResponse | JSONRPCError]]
) -> web.StreamResponse:
    """Open an SSE stream, then send the notifications ``handle`` produces and its response, each as an event.

    The response ends the stream: a message sent after it, such as one from a task the tool left running, is
    dropped. A client that closes the stream gets nothing more for the request: a write that fails drops that
    message and every later one. Whether the request runs on is the handler's decision (#180). Neither case
    raises into the tool; a notification that cannot be serialized does, such as a log message with a lone
    surrogate, so the tool fails with it instead of leaving the client without a response.
    """
    async with sse_response(request, headers=SSE_HEADERS, allow_all_methods=True) as sse:
        open_ = True

        async def write(message: JSONRPCNotification | JSONRPCResponse | JSONRPCError) -> None:
            nonlocal open_
            data = message.model_dump_json(by_alias=True, exclude_none=True)
            try:
                await sse.send(data=data, event="message")
            except (ConnectionResetError, TimeoutError):
                # ConnectionResetError: the client closed the stream. TimeoutError: aiohttp-sse found the client
                # stalled past its send timeout and aborted the connection
                logger.debug("Client is gone: dropping the messages of this request from now on")
                open_ = False

        async def send(notification: JSONRPCNotification) -> None:
            if open_:
                await write(notification)

        response = await handle(send)
        if open_:
            # Closed before the write, so that nothing a still running task sends can follow the response
            open_ = False
            await write(response)
    return sse
