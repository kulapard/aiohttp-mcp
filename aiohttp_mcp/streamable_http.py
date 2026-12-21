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

    A client that closes the stream gets nothing more for the request, but the request runs to completion:
    a write that fails drops it and every later message, and never raises into the tool.
    """
    async with sse_response(request, headers=SSE_HEADERS, allow_all_methods=True) as sse:
        connected = True

        async def send(message: JSONRPCNotification | JSONRPCResponse | JSONRPCError) -> None:
            nonlocal connected
            if not connected:
                return
            try:
                await sse.send(data=message.model_dump_json(by_alias=True, exclude_none=True), event="message")
            except (ConnectionResetError, TimeoutError):
                # ConnectionResetError: the client closed the stream. TimeoutError: aiohttp-sse found the client
                # stalled past its send timeout and aborted the connection
                logger.debug("Client is gone: dropping the messages of this request from now on")
                connected = False

        await send(await handle(send))
    return sse
