"""The MCP endpoint of the Streamable HTTP transport.

Serves each POST request in one handler and keeps no state between requests (ADR 0003).
"""

import asyncio
import functools
import logging
from collections.abc import Callable, Coroutine
from http import HTTPStatus
from typing import Any

from aiohttp import web

from .admission import AdmittedBatch, Refused, admit
from .protocol.models import (
    INTERNAL_ERROR,
    INTERNAL_ERROR_MESSAGE,
    VERSION_RULES,
    ErrorData,
    JSONRPCError,
    JSONRPCRequest,
    JSONRPCResponse,
)
from .protocol.server import MCPServer, NotificationSink, Subscription
from .protocol.typedefs import RequestId
from .streamable_http import (
    error_response,
    json_batch_response,
    json_response,
    respond,
    respond_batch,
    response_status,
    run_all,
)

logger = logging.getLogger(__name__)

# How often a request whose client cancels it by disconnecting checks that the client is still there: aiohttp
# signals a disconnect by no event, only by request.transport
CONNECTION_CHECK_INTERVAL = 1.0


def _client_gone(request: web.Request) -> bool:
    transport = request.transport
    return transport is None or transport.is_closing()


def _cancelled_on_disconnect(request: web.Request) -> bool:
    """Whether the client's connection is lost, as opposed to closed by the server on shutdown.

    Either way aiohttp has closed the transport, but it has put a different exception on the request's body
    first: the connection's error (``ConnectionResetError`` for a client that closed it) on a disconnect,
    ``asyncio.CancelledError`` on shutdown (``RequestHandler.connection_lost`` and ``shutdown`` in aiohttp's
    web_protocol.py, read in 3.11.0 and 3.14.5).
    """
    exception = request.content.exception()
    return exception is not None and not isinstance(exception, asyncio.CancelledError)


class StreamableHTTPEndpoint:
    """The MCP endpoint (Streamable HTTP): serves each POST request in one handler, which runs admission, then
    ``MCPServer``, then a JSON or SSE response.

    It keeps no sessions (ADR 0003), only the requests and subscriptions that are running. Every other HTTP method
    gets 405: without sessions there is no standalone GET stream and nothing for DELETE to end.
    """

    def __init__(self, server: MCPServer, json_response: bool = False) -> None:
        self.server = server
        self.json_response = json_response
        # The task of every request that runs, with the applications its request was routed through
        # (request.match_info.apps): cancel_requests(app) ends them, and a legacy request that runs on after aiohttp
        # cancelled its handler has no other reference (asyncio keeps only weak ones)
        self._running: dict[asyncio.Task[JSONRPCResponse | JSONRPCError], tuple[web.Application, ...]] = {}
        # The tasks of _running this endpoint has cancelled: a second cancel from it would interrupt the tool's own
        # clean-up, as when aiohttp has cancelled the handler at shutdown and the application's clean-up follows
        self._cancelled: set[asyncio.Task[JSONRPCResponse | JSONRPCError]] = set()
        # The open subscriptions, each by the event that ends it, with the applications its request was routed
        # through: not session state (ADR 0003), since a subscription is here only while its request runs
        self._subscriptions: dict[asyncio.Event, tuple[web.Application, ...]] = {}

    def end_subscriptions(self, app: web.Application) -> None:
        """End every open subscription routed through ``app``: each sends its completion result, and its stream
        closes.

        Subscriptions, Graceful Closure: "When the server ends a subscription on its own initiative (for example,
        during shutdown), it **SHOULD** respond to the original ``subscriptions/listen`` request with a completion
        result before closing the stream."
        """
        for ended, apps in self._subscriptions.items():
            if app in apps:
                ended.set()

    async def cancel_requests(self, app: web.Application) -> None:
        """Cancel every request routed through ``app`` that still runs, and wait until each has stopped.

        A legacy request whose client is gone runs on after its handler, where aiohttp's shutdown neither waits
        for it nor cancels it; this ends it, and any other still running.
        """
        tasks = [task for task, apps in self._running.items() if app in apps]
        if not tasks:
            return
        for task in tasks:
            self._cancel(task)
        await asyncio.wait(tasks)

    def _cancel(self, task: asyncio.Task[JSONRPCResponse | JSONRPCError]) -> None:
        """Cancel ``task`` once. Not ``task.cancelling()``: that counts the tool's own cancels too, such as one of
        its ``asyncio.timeout``, and a cancel skipped while the tool unwinds one would be lost."""
        # A finished task's done callbacks have run: one added to _cancelled now would stay there, with its result
        if task not in self._cancelled and not task.done():
            self._cancelled.add(task)
            task.cancel()

    def _forget(self, task: asyncio.Task[JSONRPCResponse | JSONRPCError]) -> None:
        del self._running[task]
        self._cancelled.discard(task)

    async def _listen(
        self, request: web.Request, subscription: Subscription, send_notification: NotificationSink
    ) -> JSONRPCResponse:
        """Serve a subscription: send its acknowledgement, then wait until ``end_subscriptions`` ends it, and return
        its completion result.

        The client ends it by closing the stream (Subscriptions, Cancellation), which cancels this request as any
        other at 2026-07-28 (``_handle_until_disconnect``).

        The server ends it with only the completion result, without ``notifications/cancelled``. The Cancellation
        page says "A server **MUST** send ``notifications/cancelled`` referencing a ``subscriptions/listen`` request
        ID when it tears down that subscription stream", but the schema confines that to stdio, on
        ``CancelledNotification``: "On stdio, the server also sends this notification, solely to terminate a
        {@link SubscriptionsListenRequest | subscriptions/listen} stream: it references the ID of the
        ``subscriptions/listen`` request that opened the stream. Servers MUST NOT use this notification to cancel
        any other request." (2026-07-28, ``basic/patterns/cancellation`` and ``schema.ts``). On Streamable HTTP the
        completion result and the end of the stream end the subscription.
        """
        ended = asyncio.Event()
        self._subscriptions[ended] = tuple(request.match_info.apps)
        try:
            await send_notification(subscription.acknowledgement)
            await ended.wait()
        finally:
            del self._subscriptions[ended]
        return subscription.completion

    async def _handle_until_disconnect(
        self,
        request: web.Request,
        handling: Coroutine[Any, Any, JSONRPCResponse | JSONRPCError],
        *,
        disconnect_cancels: bool,
    ) -> JSONRPCResponse | JSONRPCError:
        """Await ``handling`` in its own task, checking every ``CONNECTION_CHECK_INTERVAL`` whether the client is
        still there.

        With ``disconnect_cancels`` a client that is gone cancels the request: this raises
        ``asyncio.CancelledError`` into the handler, as aiohttp does when it cancels the handler on a disconnect
        (``handler_cancellation=True``), and the request sends nothing more. Without it the request runs on: when
        aiohttp cancels the handler on the disconnect, the request goes on in its own task. Any other cancel of the
        handler, such as shutdown or the application's timeout, cancels the request at every version. A cancel
        less than ``CONNECTION_CHECK_INTERVAL`` after the client has gone is taken for the disconnect.
        """
        task = asyncio.create_task(handling)
        self._running[task] = tuple(request.match_info.apps)
        task.add_done_callback(self._forget)
        # The client was seen gone before any cancel: from then on a cancel of the handler is not the disconnect's
        seen_gone = False
        try:
            while True:
                done, _ = await asyncio.wait({task}, timeout=None if seen_gone else CONNECTION_CHECK_INTERVAL)
                if done:
                    return task.result()
                if _client_gone(request):
                    if disconnect_cancels:
                        logger.debug("Client is gone: cancelling its request")
                        raise asyncio.CancelledError
                    seen_gone = True
        except asyncio.CancelledError:
            if not disconnect_cancels and not seen_gone and _cancelled_on_disconnect(request):
                # aiohttp cancelled the handler because the client left: the request runs on
                raise
            self._cancel(task)
            # The handler ends once the request has stopped, so that nothing of it runs on
            await asyncio.wait({task})
            raise

    async def handle_request(self, request: web.Request) -> web.StreamResponse:
        if request.method != "POST":
            # 2025-11-25 allows 405 for GET and DELETE (Streamable HTTP, Listening for Messages from the Server and
            # Session Management); 2026-07-28 has no GET stream and no sessions. RFC 9110 requires Allow on a 405
            return error_response("Method Not Allowed", HTTPStatus.METHOD_NOT_ALLOWED, headers={"Allow": "POST"})

        # The id of the JSON-RPC request this POST carries, once admission has read it: every later error carries it
        rpc_request_id: RequestId | None = None
        try:
            # Inside the try: reading the body can raise, and that gets the 500 below
            decision = await admit(request, self.server.supported_versions)
            if isinstance(decision, Refused):
                return error_response(
                    decision.error.message,
                    decision.status,
                    decision.error.code,
                    request_id=decision.request_id,
                    data=decision.error.data,
                )
            if isinstance(decision, AdmittedBatch):
                return await self._handle_batch(request, decision)
            rpc_request = decision.message.root
            if not isinstance(rpc_request, JSONRPCRequest):
                # A notification or a response answers nothing. A legacy notifications/cancelled is ignored too:
                # without sessions its request id does not identify a request, since the ids of different clients
                # collide (2025-11-25, Cancellation, item 5: receivers MAY ignore it if "The request cannot be
                # cancelled")
                logger.debug("Ignoring a posted %s", type(rpc_request).__name__)
                return json_response(None, HTTPStatus.ACCEPTED)
            rpc_request_id = rpc_request.id
            return await self._handle_single(request, rpc_request, decision.served_version)
        except Exception:
            logger.exception("Error handling POST request")
            return error_response(
                INTERNAL_ERROR_MESSAGE,
                HTTPStatus.INTERNAL_SERVER_ERROR,
                INTERNAL_ERROR,
                request_id=rpc_request_id,
            )

    async def _handle_single(
        self, request: web.Request, rpc_request: JSONRPCRequest, served_version: str
    ) -> web.StreamResponse:
        """Handle a request that is not in a batch: a subscription, or a request answered as JSON or by ``respond``.

        ``handle_request`` answers what this raises with 500.
        """
        disconnect_cancels = VERSION_RULES[served_version].disconnect_cancels
        subscription = self.server.open_subscription(rpc_request, served_version)
        if isinstance(subscription, JSONRPCError):
            return json_response(subscription, response_status(subscription, served_version))
        if subscription is not None:
            # Always SSE, also in JSON mode: its acknowledgement opens the stream, which carries the completion
            # result when the subscription ends
            return await respond(
                request,
                lambda send, method_found: self._handle_until_disconnect(
                    request, self._listen(request, subscription, send), disconnect_cancels=disconnect_cancels
                ),
                served_version,
            )
        if self.json_response:
            # A JSON response carries only the response: the request's notifications are dropped
            response = await self._handle_until_disconnect(
                request,
                self.server.handle_request(rpc_request, served_version, http_request=request),
                disconnect_cancels=disconnect_cancels,
            )
            return json_response(response, response_status(response, served_version))
        return await respond(
            request,
            lambda send, method_found: self._handle_until_disconnect(
                request,
                self.server.handle_request(
                    rpc_request,
                    served_version,
                    http_request=request,
                    send_notification=send,
                    method_found=method_found,
                ),
                disconnect_cancels=disconnect_cancels,
            ),
            served_version,
        )

    async def _handle_batch(self, request: web.Request, batch: AdmittedBatch) -> web.StreamResponse:
        """Handle the requests of a batch concurrently, and answer each.

        JSON-RPC 2.0, Batch: the server "MAY process a batch rpc call as a set of concurrent tasks". Each request
        goes through ``_handle_until_disconnect``, as a single one does: shutdown and an application's cancel of the
        handler cancel it, and a disconnect does not, since ``disconnect_cancels`` is false at 2025-03-26
        (Streamable HTTP, Sending Messages to the Server, item 6: "Disconnection **SHOULD NOT** be interpreted as the
        client cancelling its request").
        """
        if not batch.elements:
            # Sending Messages to the Server, item 4: only notifications or responses get 202 with no body
            return json_response(None, HTTPStatus.ACCEPTED)
        if self.json_response:
            # Each response in its request's place; the requests' notifications are dropped
            responses = await run_all(
                [self._answer_element(request, element, batch.served_version) for element in batch.elements]
            )
            return json_batch_response(responses)
        return await respond_batch(
            request,
            [
                functools.partial(self._answer_element, request, element, batch.served_version)
                for element in batch.elements
            ],
        )

    async def _answer_element(
        self,
        request: web.Request,
        element: JSONRPCRequest | JSONRPCError,
        served_version: str,
        send_notification: NotificationSink | None = None,
        method_found: Callable[[], None] | None = None,
    ) -> JSONRPCResponse | JSONRPCError:
        """The response to one element of a batch: the error admission answered it with, or its request's."""
        if isinstance(element, JSONRPCError):
            return element
        return await self._handle_until_disconnect(
            request,
            self._handle_element(request, element, served_version, send_notification, method_found),
            disconnect_cancels=VERSION_RULES[served_version].disconnect_cancels,
        )

    async def _handle_element(
        self,
        request: web.Request,
        element: JSONRPCRequest,
        served_version: str,
        send_notification: NotificationSink | None,
        method_found: Callable[[], None] | None,
    ) -> JSONRPCResponse | JSONRPCError:
        """Handle one request of a batch, in the task ``_handle_until_disconnect`` runs it in.

        A request that ends with ``CancelledError`` though this endpoint did not cancel its task, as a tool awaiting a
        future someone else cancelled or cancelling its own task does, gets ``-32603``: the batch's other responses
        still go out. Shutdown or a cancelled handler cancels this task through ``_cancel``, and that cancellation
        propagates.
        """
        try:
            return await self.server.handle_request(
                element,
                served_version,
                http_request=request,
                send_notification=send_notification,
                method_found=method_found,
            )
        except asyncio.CancelledError:
            # Not task.cancelling(): that counts the tool's own cancels too, as of its own task
            if asyncio.current_task() in self._cancelled:
                raise
            logger.warning("Request %r of a batch was cancelled on its own", element.id)
            return JSONRPCError(id=element.id, error=ErrorData(code=INTERNAL_ERROR, message="Request cancelled"))
