"""Streamable HTTP handler for MCP servers.

Serves each POST request in one handler and keeps no state between requests (ADR 0003).
"""

import logging
from http import HTTPStatus

from aiohttp import web

from .admission import Refused, admit
from .protocol.models import INTERNAL_ERROR, JSONRPCRequest
from .protocol.server import MCPServer
from .protocol.typedefs import RequestId
from .streamable_http import error_response, json_response, respond, response_status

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
