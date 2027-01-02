"""Streamable HTTP responses: one JSON-RPC response as JSON, or an SSE stream of a request's messages."""

import asyncio
import contextlib
import contextvars
import logging
from collections.abc import Awaitable, Callable, Iterable
from http import HTTPStatus
from typing import Any, TypeVar

from aiohttp import hdrs, web
from aiohttp_sse import EventSourceResponse
from pydantic_core import PydanticSerializationError

from .admission import CONTENT_TYPE_JSON
from .protocol.models import (
    INTERNAL_ERROR,
    INTERNAL_ERROR_MESSAGE,
    INVALID_REQUEST,
    VERSION_RULES,
    ErrorData,
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCResponse,
)
from .protocol.server import NotificationSink
from .protocol.typedefs import RequestId

logger = logging.getLogger(__name__)

_T = TypeVar("_T")


def error_response(
    error_message: str,
    status_code: HTTPStatus,
    error_code: int = INVALID_REQUEST,
    headers: dict[str, str] | None = None,
    request_id: RequestId | None = None,
    data: Any = None,
) -> web.Response:
    """An HTTP error response whose body is a JSON-RPC error; without ``request_id`` the error has no id."""
    response_headers: dict[str, str] = {hdrs.CONTENT_TYPE: CONTENT_TYPE_JSON}
    if headers:
        response_headers.update(headers)
    error = ErrorData(code=error_code, message=error_message, data=data)
    jsonrpc_error = JSONRPCError(error=error) if request_id is None else JSONRPCError(id=request_id, error=error)
    return web.Response(
        body=jsonrpc_error.model_dump_json(exclude_none=True),
        status=status_code,
        headers=response_headers,
    )


def json_response(message: JSONRPCResponse | JSONRPCError | None, status: HTTPStatus = HTTPStatus.OK) -> web.Response:
    """The request's response as one JSON object, or no body for 202 Accepted."""
    return web.Response(
        body=message.model_dump_json(exclude_none=True) if message is not None else None,
        status=status,
        headers={hdrs.CONTENT_TYPE: CONTENT_TYPE_JSON},
    )


def json_batch_response(messages: list[JSONRPCResponse | JSONRPCError]) -> web.Response:
    """The responses of a batch as one JSON array, in request order, with 200: 2025-03-26, the only version that
    serves batches, ties no status to an error code. A response that cannot be serialized is replaced by
    ``-32603`` with its id, so that the others still reach the client."""
    return web.Response(
        body=f"[{','.join(_dump(message) for message in messages)}]",
        headers={hdrs.CONTENT_TYPE: CONTENT_TYPE_JSON},
    )


def response_status(message: JSONRPCResponse | JSONRPCError, served_version: str) -> HTTPStatus:
    """The HTTP status of a request's response: 200, unless the served version ties one to its error code."""
    if isinstance(message, JSONRPCError):
        return VERSION_RULES[served_version].error_statuses.get(message.error.code, HTTPStatus.OK)
    return HTTPStatus.OK


# Handles one request: sends its notifications to the sink, calls the second argument once the dispatcher has found
# the method, and returns its response
RequestHandler = Callable[[NotificationSink, Callable[[], None]], Awaitable[JSONRPCResponse | JSONRPCError]]


async def respond(request: web.Request, handle: RequestHandler, served_version: str) -> web.StreamResponse:
    """Answer with ``handle``'s response as JSON, or with an SSE stream once it sends a notification or runs long.

    The response waits for the request's first message (ADR 0002). The result or an error goes out as JSON with
    its status (``response_status``). A notification opens an SSE stream with 200, and so does a request that sends
    nothing within aiohttp-sse's ping interval once the dispatcher has found its method: the stream then carries
    the notifications and the response, each as a ``message`` event, and aiohttp-sse's pings keep it alive.

    The response ends the request: a message sent after it, such as one from a task the tool left running, is
    dropped. A client that closes the stream gets nothing more for the request: a write that fails drops that
    message and every later one. Whether the request runs on is the handler's decision (#180); if it cancels the
    request, ``handle`` raises ``asyncio.CancelledError`` and nothing more is sent. Neither case raises into the tool;
    a notification that cannot be serialized does, such as a log message with a lone surrogate, so the tool
    fails with it instead of leaving the client without a response. A response that cannot be serialized gets
    ``-32603`` with the request id: as JSON with 500 (raised to the caller), or as the stream's last event.
    """
    held = _HeldResponse(request)
    try:
        return await held.finish(await handle(held.send, held.start_timer), served_version)
    finally:
        await held.close()


async def run_all(awaitables: Iterable[Awaitable[_T]]) -> list[_T]:
    """Run ``awaitables`` concurrently and return their results in order, once every one has ended.

    One that fails does not cancel the others, unlike in a ``TaskGroup``: its exception is raised once they have
    ended. If the caller is cancelled, every one is cancelled and awaited first, unlike with a plain ``gather``,
    which returns once the first has stopped.
    """
    outcomes = await asyncio.gather(*awaitables, return_exceptions=True)
    results: list[_T] = []
    for outcome in outcomes:
        if isinstance(outcome, BaseException):
            raise outcome
        results.append(outcome)
    return results


async def respond_batch(request: web.Request, handles: list[RequestHandler]) -> web.StreamResponse:
    """Answer the requests of a batch, handled concurrently, on one SSE stream.

    As ``respond`` does for one request, the response waits for the first message of any request, or for
    aiohttp-sse's ping interval once a dispatcher has found its method; then the stream opens with 200. Each
    response is its own ``message`` event, not batched, and nothing a request sends follows its response
    (2025-03-26, Streamable HTTP, Sending Messages to the Server, item 6). The stream ends after the last response.
    A client that closes the stream gets nothing more, but the requests run to completion; so do they when the
    stream fails for another reason, which is raised once they have.
    """
    held = _HeldResponse(request)
    try:
        await run_all([held.answer(handle) for handle in handles])
        return held.streamed()
    finally:
        await held.close()


# The held response whose stream the current task is opening, if any
_preparing: contextvars.ContextVar["_HeldResponse | None"] = contextvars.ContextVar("_preparing", default=None)


class _HeldResponse:
    """The response to one request, or the stream of a batch's, held until a request produces its first message."""

    def __init__(self, request: web.Request) -> None:
        self._request = request
        # The handler's task: once it is being cancelled, as by a middleware's deadline, nothing opens the stream, so
        # that the response the cancellation leads to is the only one, however long the requests take to stop
        handler = asyncio.current_task()
        assert handler is not None  # A coroutine always runs in a task
        self._handler = handler
        # The handler's cancel count before this response: a cancel a middleware took and did not uncancel(), as a
        # TaskGroup that handled a child's failure leaves on Python 3.11, is not the handler's
        self._cancels_before = handler.cancelling()
        # The stream, once its headers went out: it then has pings to stop, and the handler returns it
        self._sse: EventSourceResponse | None = None
        # Prepares the SSE stream: started once, by the first notification or by the timer, awaited by every write
        self._opening: asyncio.Task[EventSourceResponse] | None = None
        # Held by a write from before it waits for the opening until it has sent: a notification already waiting
        # for the stream goes out before the response, and none follows it
        self._writing = asyncio.Lock()
        self._timer: asyncio.TimerHandle | None = None
        # Set once the response is decided or the handler ends: no notification is sent after
        self._ended = asyncio.Event()
        # Set once a write failed: the client is gone, and neither a notification nor the response is sent after
        self._gone = asyncio.Event()

    def start_timer(self) -> None:
        """Open the stream if the request sends nothing within aiohttp-sse's ping interval from now.

        In a batch, the first request whose method is found starts it: ``close`` cancels the one timer.
        """
        if self._timer is not None:
            return
        # Read at call time, so that tests can shorten it
        interval = EventSourceResponse.DEFAULT_PING_INTERVAL
        self._timer = asyncio.get_running_loop().call_later(interval, self._open_stream)

    async def send(self, notification: JSONRPCNotification, answered: asyncio.Event | None = None) -> None:
        """Send a notification of the request; once ``answered`` is set, that request of a batch sends nothing."""
        # Sent while the stream opens, from a response-prepare hook or a task it started, say: the stream it would go
        # on is not open, and waiting for it would wait for itself
        if not self._accepts(answered) or _preparing.get() is self:
            return
        data = notification.model_dump_json()
        async with self._writing:
            # Checked again: the response may have been decided while this waited
            if self._accepts(answered):
                await self._write(data)

    async def answer(self, handle: RequestHandler) -> None:
        """Handle one request of a batch and send its response as an event of the stream, which it opens."""
        # Set once this request's response is decided
        answered = asyncio.Event()

        async def send(notification: JSONRPCNotification) -> None:
            await self.send(notification, answered)

        response = await handle(send, self.start_timer)
        # Set before the write, so that nothing a still running task of this request sends follows the response
        answered.set()
        await self._write_response(_dump(response))

    def streamed(self) -> web.StreamResponse:
        """What the handler returns once every message is sent: the stream, unless the client left before it opened."""
        if self._sse is None:
            # aiohttp drops this response unsent
            return web.Response()
        return self._sse

    def _accepts(self, answered: asyncio.Event | None) -> bool:
        if self._ended.is_set() or self._gone.is_set():
            return False
        return answered is None or not answered.is_set()

    async def _write_response(self, data: str) -> None:
        async with self._writing:
            # Checked under the lock: a write the response waited for may have failed
            if not self._gone.is_set():
                await self._write(data)

    async def finish(self, response: JSONRPCResponse | JSONRPCError, served_version: str) -> web.StreamResponse:
        """Send the response: as JSON if nothing has opened the stream, else as the stream's last event."""
        if self._timer is not None:
            self._timer.cancel()
        # Set before the write, so that nothing a still running task sends can follow the response
        self._ended.set()
        if self._opening is None:
            return json_response(response, response_status(response, served_version))
        # The stream has started: an error goes out on it, since the client gets no second response
        await self._write_response(_dump(response))
        return self.streamed()

    async def close(self) -> None:
        """Stop sending, the timer, and the stream's pings if it opened.

        Runs on every exit of the handler, a cancelled one included, which skips ``finish``: a task the tool left
        running must not open a stream after it.
        """
        self._ended.set()
        if self._timer is not None:
            self._timer.cancel()
        if self._opening is None:
            return
        # Only an opened stream has pings to stop. Stopped from the opening itself, so that they stop even if the
        # handler is cancelled while it waits here
        self._opening.add_done_callback(self._stop_pings)
        await asyncio.wait({self._opening})
        if self._sse is not None:
            try:
                await self._sse.wait()
            except asyncio.CancelledError:
                # aiohttp-sse re-raises its pings' cancel whenever the task's cancel count is above 0, even for a
                # cancel that is not the handler's: the stream would end cut short
                if self._handler_cancelling():
                    raise

    def _stop_pings(self, opening: asyncio.Task[EventSourceResponse]) -> None:
        if self._sse is not None:
            self._sse.stop_streaming()

    def _open_stream(self) -> None:
        if self._opening is None and not self._handler_cancelling():
            self._opening = asyncio.ensure_future(self._prepare())
            # A failed opening that no write awaited, as when the handler was cancelled, would be logged as never
            # retrieved
            self._opening.add_done_callback(_retrieve_exception)

    async def _prepare(self) -> EventSourceResponse:
        if self._request.transport is None:
            # aiohttp-sse asserts a transport on Linux, where it sets TCP_USER_TIMEOUT: a gone client must not reach it
            raise ConnectionResetError
        # Marks the opening and the tasks it starts, which copy its context, even before it is self._opening, as
        # under an eager task factory. Set in the opening's own context, which ends with it
        _preparing.set(self)
        sse = EventSourceResponse(allow_all_methods=True)
        await sse.prepare(self._request)
        self._sse = sse
        return sse

    def _handler_cancelling(self) -> bool:
        return self._handler.cancelling() > self._cancels_before

    async def _write(self, data: str) -> None:
        self._open_stream()
        if self._opening is None:
            # The handler is being cancelled: the stream never opens, and the message is dropped
            return
        try:
            # Not cancelled with a sender cancelled meanwhile: the opening is shared. asyncio.wait rather than
            # asyncio.shield, which logs an opening that fails after its awaiter was cancelled at ERROR (Python 3.14)
            await asyncio.wait({self._opening})
            sse = self._opening.result()
            try:
                await sse.send(data=data, event="message")
            except ConnectionError as error:
                # aiohttp raises a plain ConnectionError for a write that was waiting for the client to read. Only
                # here: from the opening, it is an error of the application's response-prepare hook
                raise ConnectionResetError from error
        except (ConnectionResetError, TimeoutError):
            # ConnectionResetError: the client closed the stream. TimeoutError: aiohttp-sse found the client
            # stalled past its send timeout and aborted the connection
            logger.debug("Client is gone: dropping the messages of this request from now on")
            self._gone.set()


def _dump(response: JSONRPCResponse | JSONRPCError) -> str:
    """``response`` as JSON, or a ``-32603`` error with its id if it cannot be serialized."""
    try:
        return response.model_dump_json(exclude_none=True)
    except PydanticSerializationError:
        logger.exception("Cannot serialize the response")
        error = ErrorData(code=INTERNAL_ERROR, message=INTERNAL_ERROR_MESSAGE)
        return JSONRPCError(id=response.id, error=error).model_dump_json(exclude_none=True)


def _retrieve_exception(task: asyncio.Task[Any]) -> None:
    # exception() raises CancelledError for a cancelled task, which has nothing to retrieve
    with contextlib.suppress(asyncio.CancelledError):
        task.exception()
