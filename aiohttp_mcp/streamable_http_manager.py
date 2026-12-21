"""Streamable HTTP handler for MCP servers.

Serves each POST request in one handler and keeps no state between requests (ADR 0003).
"""

import asyncio
import logging
from collections.abc import Coroutine
from http import HTTPStatus
from typing import Any, TypeVar

from aiohttp import web

from .admission import Refused, admit
from .protocol.models import INTERNAL_ERROR, VERSION_RULES, JSONRPCRequest
from .protocol.server import MCPServer
from .protocol.typedefs import RequestId
from .streamable_http import error_response, json_response, sse_stream

logger = logging.getLogger(__name__)

# How often a request whose client cancels it by disconnecting checks that the client is still there: aiohttp
# signals a disconnect by no event, only by request.transport
CONNECTION_CHECK_INTERVAL = 1.0

_R = TypeVar("_R")

# Requests that run on after aiohttp cancelled their handler on a disconnect: asyncio holds only weak references
# to tasks, so one nothing else refers to could be garbage collected while it runs
_running_on: set[asyncio.Task[Any]] = set()


def _client_gone(request: web.Request) -> bool:
    transport = request.transport
    return transport is None or transport.is_closing()


def _cancelled_on_disconnect(request: web.Request) -> bool:
    """Whether aiohttp cancelled the handler because the client disconnected, not because the server shuts down.

    Either way aiohttp has closed the transport by then, but it has put a different exception on the request's
    body first: the connection's error (``ConnectionResetError`` for a client that closed it) on a disconnect,
    ``asyncio.CancelledError`` on shutdown (``RequestHandler.connection_lost`` and ``shutdown`` in aiohttp's
    web_protocol.py).
    """
    exception = request.content.exception()
    return exception is not None and not isinstance(exception, asyncio.CancelledError)


async def _handle_until_disconnect(
    request: web.Request, handling: Coroutine[Any, Any, _R], *, disconnect_cancels: bool
) -> _R:
    """Await ``handling`` in its own task; with ``disconnect_cancels``, cancel it once the client is gone.

    A cancelled request sends nothing more: this raises ``asyncio.CancelledError`` into the handler, as aiohttp
    does when it cancels the handler on a disconnect (``handler_cancellation=True``). Without
    ``disconnect_cancels`` the request runs on after that, in its own task, once its client is gone; a handler
    cancelled while the client is still connected, as on shutdown, cancels the request at every version.
    """
    task = asyncio.create_task(handling)
    try:
        while True:
            done, _ = await asyncio.wait({task}, timeout=CONNECTION_CHECK_INTERVAL if disconnect_cancels else None)
            if done:
                return task.result()
            if _client_gone(request):
                logger.debug("Client is gone: cancelling its request")
                raise asyncio.CancelledError
    except asyncio.CancelledError:
        if not disconnect_cancels and _cancelled_on_disconnect(request):
            _running_on.add(task)
            task.add_done_callback(_running_on.discard)
            raise
        task.cancel()
        # The handler ends once the request has stopped, so that nothing of it runs on
        await asyncio.wait({task})
        raise


class StreamableHTTPSessionManager:
    """Serves each POST request in one handler: admission, then ``MCPServer``, then a JSON or SSE response.

    Every other HTTP method gets 405: without sessions there is no standalone GET stream
    and nothing for DELETE to end (ADR 0003).
    """

    def __init__(self, server: MCPServer, json_response: bool = False) -> None:
        self.server = server
        self.json_response = json_response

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
                return json_response(
                    await _handle_until_disconnect(
                        request,
                        self.server.handle_request(rpc_request, served_version, http_request=request),
                        disconnect_cancels=disconnect_cancels,
                    )
                )
            return await sse_stream(
                request,
                lambda send: _handle_until_disconnect(
                    request,
                    self.server.handle_request(
                        rpc_request, served_version, http_request=request, send_notification=send
                    ),
                    disconnect_cancels=disconnect_cancels,
                ),
            )
        except Exception as err:
            logger.exception("Error handling POST request")
            return error_response(
                f"Error handling POST request: {err}",
                HTTPStatus.INTERNAL_SERVER_ERROR,
                INTERNAL_ERROR,
                request_id=rpc_request_id,
            )
