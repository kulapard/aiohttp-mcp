"""Streamable HTTP handler for MCP servers.

Serves each POST request in one handler and keeps no state between requests (ADR 0003).
"""

import asyncio
import logging
from collections.abc import Coroutine
from http import HTTPStatus
from typing import Any

from aiohttp import web

from .admission import Refused, admit
from .protocol.models import INTERNAL_ERROR, VERSION_RULES, JSONRPCError, JSONRPCRequest, JSONRPCResponse
from .protocol.server import MCPServer
from .protocol.typedefs import RequestId
from .streamable_http import error_response, json_response, respond, response_status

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
    web_protocol.py, read in 3.9.0 and 3.14.5).
    """
    exception = request.content.exception()
    return exception is not None and not isinstance(exception, asyncio.CancelledError)


class StreamableHTTPSessionManager:
    """Serves each POST request in one handler: admission, then ``MCPServer``, then a JSON or SSE response.

    Every other HTTP method gets 405: without sessions there is no standalone GET stream
    and nothing for DELETE to end (ADR 0003).
    """

    def __init__(self, server: MCPServer, json_response: bool = False) -> None:
        self.server = server
        self.json_response = json_response
        # The task of every request that runs: cancel_requests() ends them, and a legacy request that runs on after
        # aiohttp cancelled its handler has no other reference (asyncio keeps only weak ones)
        self._running: set[asyncio.Task[JSONRPCResponse | JSONRPCError]] = set()
        # The tasks of _running this manager has cancelled: a second cancel from it would interrupt the tool's own
        # clean-up, as when aiohttp has cancelled the handler at shutdown and the application's clean-up follows
        self._cancelled: set[asyncio.Task[JSONRPCResponse | JSONRPCError]] = set()

    async def cancel_requests(self) -> None:
        """Cancel every request that still runs, and wait until each has stopped.

        A legacy request whose client is gone runs on after its handler, where aiohttp's shutdown neither waits
        for it nor cancels it; this ends it, and any other still running.
        """
        if not self._running:
            return
        for task in self._running:
            self._cancel(task)
        await asyncio.wait(self._running)

    def _cancel(self, task: asyncio.Task[JSONRPCResponse | JSONRPCError]) -> None:
        """Cancel ``task`` once. Not ``task.cancelling()``: that counts the tool's own cancels too, such as one of
        its ``asyncio.timeout``, and a cancel skipped while the tool unwinds one would be lost."""
        if task not in self._cancelled:
            self._cancelled.add(task)
            task.cancel()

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
        self._running.add(task)
        task.add_done_callback(self._running.discard)
        task.add_done_callback(self._cancelled.discard)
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
            rpc_request = decision.message.root
            if not isinstance(rpc_request, JSONRPCRequest):
                # A notification or a response answers nothing. A legacy notifications/cancelled is ignored too:
                # without sessions its request id does not identify a request, since the ids of different clients
                # collide (2025-11-25, Cancellation, item 5: receivers MAY ignore it if "The request cannot be
                # cancelled")
                logger.debug("Ignoring a posted %s", type(rpc_request).__name__)
                return json_response(None, HTTPStatus.ACCEPTED)
            rpc_request_id = rpc_request.id

            served_version = decision.served_version
            disconnect_cancels = VERSION_RULES[served_version].disconnect_cancels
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
        except Exception as err:
            logger.exception("Error handling POST request")
            return error_response(
                f"Error handling POST request: {err}",
                HTTPStatus.INTERNAL_SERVER_ERROR,
                INTERNAL_ERROR,
                request_id=rpc_request_id,
            )
