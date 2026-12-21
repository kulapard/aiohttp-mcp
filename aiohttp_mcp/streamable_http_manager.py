"""Streamable HTTP handler for MCP servers.

Serves each POST request in one handler and keeps no state between requests (ADR 0003).
"""

import asyncio
import functools
import logging
from collections.abc import Callable
from http import HTTPStatus

from aiohttp import web

from .admission import AdmittedBatch, Refused, admit
from .protocol.models import INTERNAL_ERROR, ErrorData, JSONRPCError, JSONRPCRequest, JSONRPCResponse
from .protocol.server import MCPServer, NotificationSink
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

            served_version = decision.served_version
            if self.json_response:
                # A JSON response carries only the response: the request's notifications are dropped
                response = await self.server.handle_request(rpc_request, served_version, http_request=request)
                return json_response(response, response_status(response, served_version))
            return await respond(
                request,
                lambda send, method_found: self.server.handle_request(
                    rpc_request,
                    served_version,
                    http_request=request,
                    send_notification=send,
                    method_found=method_found,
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

    async def _handle_batch(self, request: web.Request, batch: AdmittedBatch) -> web.StreamResponse:
        """Handle the requests of a batch concurrently, and answer each.

        JSON-RPC 2.0, Batch: the server "MAY process a batch rpc call as a set of concurrent tasks". A disconnect
        does not cancel them: 2025-03-26, Streamable HTTP, Sending Messages to the Server, item 6, "Disconnection
        **SHOULD NOT** be interpreted as the client cancelling its request".
        """
        if not batch.elements:
            # Sending Messages to the Server, item 4: only notifications or responses get 202 with no body
            return json_response(None, HTTPStatus.ACCEPTED)
        if self.json_response:
            # Each response in its request's place; the requests' notifications are dropped
            responses = await run_all(
                [self._handle_element(request, element, batch.served_version) for element in batch.elements]
            )
            return json_batch_response(responses)
        return await respond_batch(
            request,
            [
                functools.partial(self._handle_element, request, element, batch.served_version)
                for element in batch.elements
            ],
        )

    async def _handle_element(
        self,
        request: web.Request,
        element: JSONRPCRequest | JSONRPCError,
        served_version: str,
        send_notification: NotificationSink | None = None,
        method_found: Callable[[], None] | None = None,
    ) -> JSONRPCResponse | JSONRPCError:
        """The response to one element of a batch: its request's, or the error admission answered it with.

        A request that ends with ``CancelledError`` though nothing cancelled its task, as a tool awaiting a future
        someone else cancelled does, gets ``-32603``: the batch's other responses still go out. A cancelled handler
        cancels this task, and that cancellation propagates.
        """
        if isinstance(element, JSONRPCError):
            return element
        try:
            return await self.server.handle_request(
                element,
                served_version,
                http_request=request,
                send_notification=send_notification,
                method_found=method_found,
            )
        except asyncio.CancelledError:
            task = asyncio.current_task()
            if task is not None and task.cancelling():
                raise
            logger.warning("Request %r of a batch was cancelled on its own", element.id)
            return JSONRPCError(id=element.id, error=ErrorData(code=INTERNAL_ERROR, message="Request cancelled"))
