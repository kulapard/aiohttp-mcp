"""Streamable HTTP responses: one JSON-RPC response as JSON, or an SSE stream of a request's messages."""

import logging
from collections.abc import Awaitable, Callable
from http import HTTPStatus
from typing import Any

from aiohttp import web
from aiohttp_sse import EventSourceResponse, sse_response

from .admission import CONTENT_TYPE_JSON
from .protocol.models import (
    INVALID_REQUEST,
    ErrorData,
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCResponse,
)
from .protocol.server import NotificationSink, Subscription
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
    dropped. A client that closes the stream gets nothing more for the request, but the request runs to
    completion: a write that fails drops that message and every later one. Neither case raises into the tool;
    a notification that cannot be serialized does, such as a log message with a lone surrogate, so the tool
    fails with it instead of leaving the client without a response.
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


class SubscriptionStreams:
    """The SSE streams of the subscriptions open now, so that application shutdown can end them.

    Not session state (ADR 0003): a stream is here only while its subscription lasts.
    """

    def __init__(self) -> None:
        # Each open stream, with the applications its request was routed through (``request.match_info.apps``):
        # a stream leaves when its subscription ends, and one ``end`` took out was ended by the server
        self._open: dict[EventSourceResponse, tuple[web.Application, ...]] = {}

    async def serve(self, request: web.Request, subscription: Subscription) -> web.StreamResponse:
        """Open the subscription's SSE stream, send its acknowledgement, and keep the stream open until it ends.

        The client ends the subscription by closing the stream (Subscriptions, Cancellation): aiohttp-sse's pings,
        which keep the connection alive meanwhile, find that out at the next ping, and nothing more is sent. The
        server ends it with ``end``, and the stream then gets the completion result.
        """
        async with sse_response(request, headers=SSE_HEADERS, allow_all_methods=True) as sse:
            self._open[sse] = tuple(request.match_info.apps)
            try:
                if await _send(sse, subscription.acknowledgement):
                    await sse.wait()
            finally:
                ended_by_server = sse not in self._open
                self._open.pop(sse, None)
            if ended_by_server:
                await _send(sse, subscription.completion)
        return sse

    def end(self, app: web.Application) -> None:
        """End every open subscription routed through ``app``: each stream sends its completion result and closes.

        Only ``app``'s: another application built from the same ``AppBuilder`` keeps its subscriptions.

        Subscriptions, Graceful Closure: "When the server ends a subscription on its own initiative (for example,
        during shutdown), it **SHOULD** respond to the original ``subscriptions/listen`` request with a completion
        result before closing the stream."
        """
        for sse, apps in list(self._open.items()):
            if app in apps:
                # Stopping its pings ends the stream's wait
                del self._open[sse]
                sse.stop_streaming()


async def _send(sse: EventSourceResponse, message: JSONRPCNotification | JSONRPCResponse) -> bool:
    """Send ``message`` as an SSE event; False if the client is gone, as in ``sse_stream``."""
    try:
        await sse.send(data=message.model_dump_json(by_alias=True, exclude_none=True), event="message")
    except (ConnectionResetError, TimeoutError):
        logger.debug("Client is gone: ending its subscription")
        return False
    return True
