"""StreamableHTTP Server Transport Module.

Implements the StreamableHTTP transport layer for MCP servers using
native asyncio instead of anyio.
"""

import asyncio
import logging
from collections.abc import AsyncGenerator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from enum import StrEnum
from http import HTTPStatus
from typing import Any

from aiohttp import web
from aiohttp_sse import sse_response

from .admission import CONTENT_TYPE_JSON, Refused, admit
from .protocol.messages import ServerMessageMetadata, SessionMessage
from .protocol.models import (
    INTERNAL_ERROR,
    INVALID_REQUEST,
    SUPPORTED_PROTOCOL_VERSIONS,
    ErrorData,
    JSONRPCError,
    JSONRPCMessage,
    JSONRPCRequest,
    JSONRPCResponse,
)
from .protocol.streams import ClosedStreamError, StreamReader, StreamWriter, create_memory_stream
from .protocol.typedefs import RequestId

logger = logging.getLogger(__name__)


class EventType(StrEnum):
    ENDPOINT = "endpoint"
    MESSAGE = "message"


@dataclass
class Event:
    event_type: EventType
    data: str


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


class StreamableHTTPServerTransport:
    """HTTP server transport for one POST request, answered as JSON or as an SSE stream.

    It keeps no state between requests: the session manager builds one per POST and answers
    other HTTP methods itself (ADR 0003).
    """

    _read_stream_writer: StreamWriter[SessionMessage | Exception] | None = None
    _read_stream: StreamReader[SessionMessage | Exception] | None = None
    _write_stream: StreamWriter[SessionMessage] | None = None
    _write_stream_reader: StreamReader[SessionMessage] | None = None

    def __init__(self, is_json_response_enabled: bool = False) -> None:
        self.is_json_response_enabled = is_json_response_enabled
        self._request_streams: dict[
            RequestId,
            tuple[StreamWriter[JSONRPCMessage], StreamReader[JSONRPCMessage]],
        ] = {}

    def _refusal_response(self, refused: Refused) -> web.Response:
        return error_response(
            refused.error.message,
            refused.status,
            refused.error.code,
            request_id=refused.request_id,
            data=refused.error.data,
        )

    def _create_json_response(
        self,
        response_message: JSONRPCMessage | None,
        status_code: HTTPStatus = HTTPStatus.OK,
        headers: dict[str, str] | None = None,
    ) -> web.Response:
        response_headers = {"Content-Type": CONTENT_TYPE_JSON}
        if headers:
            response_headers.update(headers)

        return web.Response(
            body=response_message.model_dump_json(by_alias=True, exclude_none=True) if response_message else None,
            status=status_code,
            headers=response_headers,
        )

    def _create_event_data(self, message: JSONRPCMessage) -> Event:
        return Event(data=message.model_dump_json(by_alias=True, exclude_none=True), event_type=EventType.MESSAGE)

    async def _clean_up_memory_streams(self, request_id: RequestId) -> None:
        if request_id in self._request_streams:
            try:
                await self._request_streams[request_id][0].aclose()
                await self._request_streams[request_id][1].aclose()
            except Exception as e:
                logger.warning("Error closing memory streams for request %s: %s", request_id, e)
            finally:
                self._request_streams.pop(request_id, None)

    async def handle_request(self, request: web.Request) -> web.StreamResponse:
        """Handle a POST request; the session manager answers every other HTTP method with 405."""
        return await self._handle_post_request(request)

    async def _handle_post_request(self, request: web.Request) -> web.StreamResponse:  # noqa: C901
        writer = self._read_stream_writer
        if writer is None:
            raise ValueError("No read stream writer available. Ensure connect() is called first.")
        # The id of the JSON-RPC request this POST carries, once admission has read it: every later error carries it
        rpc_request_id: RequestId | None = None
        try:
            # Inside the try: reading the body can raise, and that gets the 500 below
            decision = await admit(request, SUPPORTED_PROTOCOL_VERSIONS)
            if isinstance(decision, Refused):
                return self._refusal_response(decision)
            message = decision.message
            if isinstance(message.root, JSONRPCRequest):
                rpc_request_id = message.root.id

            metadata = ServerMessageMetadata(request=request, served_version=decision.served_version)

            # For notifications and responses only, return 202 Accepted
            if not isinstance(message.root, JSONRPCRequest):
                response = self._create_json_response(None, HTTPStatus.ACCEPTED)
                session_message = SessionMessage(message, metadata=metadata)
                await writer.send(session_message)
                return response

            request_id = str(message.root.id)
            self._request_streams[request_id] = create_memory_stream(0)
            request_stream_reader = self._request_streams[request_id][1]

            if self.is_json_response_enabled:
                session_message = SessionMessage(message, metadata=metadata)
                await writer.send(session_message)
                try:
                    response_message = None
                    async for stream_message in request_stream_reader:
                        if isinstance(stream_message.root, JSONRPCResponse | JSONRPCError):
                            response_message = stream_message
                            break
                        else:
                            logger.debug("received: %s", stream_message.root.method)

                    if response_message:
                        return self._create_json_response(response_message)
                    else:
                        logger.error("No response message received before stream closed")
                        return error_response(
                            "Error processing request: No response received",
                            HTTPStatus.INTERNAL_SERVER_ERROR,
                            request_id=rpc_request_id,
                        )
                except Exception as e:
                    logger.exception("Error processing JSON response: %s", e)
                    return error_response(
                        f"Error processing request: {e!s}",
                        HTTPStatus.INTERNAL_SERVER_ERROR,
                        INTERNAL_ERROR,
                        request_id=rpc_request_id,
                    )
                finally:
                    await self._clean_up_memory_streams(request_id)
            else:
                sse_stream_writer, sse_stream_reader = create_memory_stream(0)  # type: ignore[var-annotated]

                async def _sse_writer() -> None:
                    try:
                        async for stream_message in request_stream_reader:
                            event_data = self._create_event_data(stream_message)
                            await sse_stream_writer.send(event_data)
                            if isinstance(stream_message.root, JSONRPCResponse | JSONRPCError):
                                break
                    finally:
                        logger.debug("Closing SSE writer")
                        await sse_stream_writer.aclose()
                        await request_stream_reader.aclose()
                        await self._clean_up_memory_streams(request_id)

                try:
                    headers = {
                        "Cache-Control": "no-cache, no-transform",
                        "Connection": "keep-alive",
                    }
                    async with sse_response(request, headers=headers, allow_all_methods=True) as sse_resp:
                        async with asyncio.TaskGroup() as tg:

                            async def _process_response_inner() -> None:
                                logger.debug("Starting SSE stream processor")
                                async for event in sse_stream_reader:
                                    logger.debug("Sending event via SSE: %s", event)
                                    try:
                                        await sse_resp.send(data=event.data, event=event.event_type)
                                    except ConnectionResetError:
                                        # A closed stream ends the handler, not the request: the tool runs on, and
                                        # with the stream unregistered its later messages are dropped
                                        logger.debug("Client closed the SSE stream for request id=%s", request_id)
                                        await self._clean_up_memory_streams(request_id)
                                        return
                                    logger.debug("Sent event via SSE: %s", event)

                            tg.create_task(_process_response_inner())
                            tg.create_task(_sse_writer())

                            session_message = SessionMessage(message, metadata=metadata)
                            await writer.send(session_message)

                        return sse_resp
                except Exception:
                    logger.exception("SSE response error")
                    await sse_stream_writer.aclose()
                    await sse_stream_reader.aclose()
                    await self._clean_up_memory_streams(request_id)
                    raise

        except Exception as err:
            logger.exception("Error handling POST request")
            return error_response(
                f"Error handling POST request: {err}",
                HTTPStatus.INTERNAL_SERVER_ERROR,
                INTERNAL_ERROR,
                request_id=rpc_request_id,
            )

    async def terminate(self) -> None:
        """Close the request and connection streams: a message sent after it is dropped."""
        logger.debug("Terminating transport")

        request_stream_keys = list(self._request_streams.keys())
        for key in request_stream_keys:
            try:
                await self._clean_up_memory_streams(key)
            except Exception as e:
                logger.warning("Error closing stream %s during termination: %s", key, e)

        self._request_streams.clear()
        try:
            if self._read_stream_writer is not None:
                await self._read_stream_writer.aclose()
            if self._read_stream is not None:
                await self._read_stream.aclose()
            if self._write_stream_reader is not None:
                await self._write_stream_reader.aclose()
            if self._write_stream is not None:
                await self._write_stream.aclose()
        except Exception as e:
            logger.warning("Error closing streams: %s", e)

    @asynccontextmanager
    async def connect(
        self,
    ) -> AsyncGenerator[
        tuple[
            StreamReader[SessionMessage | Exception],
            StreamWriter[SessionMessage],
        ],
        None,
    ]:
        """Context manager providing read and write streams for a connection."""
        read_stream_writer, read_stream = create_memory_stream(0)  # type: ignore[var-annotated]
        write_stream, write_stream_reader = create_memory_stream(0)  # type: ignore[var-annotated]

        self._read_stream_writer = read_stream_writer
        self._read_stream = read_stream
        self._write_stream_reader = write_stream_reader
        self._write_stream = write_stream

        async with asyncio.TaskGroup() as tg:

            async def message_router() -> None:
                async for session_message in write_stream_reader:
                    message = session_message.message
                    target_request_id = None

                    if isinstance(message.root, JSONRPCResponse | JSONRPCError):
                        target_request_id = str(message.root.id)
                    else:
                        if (
                            session_message.metadata is not None
                            and isinstance(session_message.metadata, ServerMessageMetadata)
                            and session_message.metadata.related_request_id is not None
                        ):
                            target_request_id = str(session_message.metadata.related_request_id)

                    # A message for no request, or for a request whose stream is gone, has nowhere to go
                    if target_request_id is None or target_request_id not in self._request_streams:
                        logger.debug("No request stream for message to request %s: dropped", target_request_id)
                        continue
                    try:
                        await self._request_streams[target_request_id][0].send(message)
                    except ClosedStreamError:
                        self._request_streams.pop(target_request_id, None)

            tg.create_task(message_router())

            try:
                yield read_stream, write_stream
            finally:
                for stream_id in list(self._request_streams.keys()):
                    try:
                        await self._clean_up_memory_streams(stream_id)
                    except Exception as e:
                        logger.debug("Error closing request stream: %s", e)
                self._request_streams.clear()

                try:
                    await read_stream_writer.aclose()
                    await read_stream.aclose()
                    await write_stream_reader.aclose()
                    await write_stream.aclose()
                except Exception as e:
                    logger.warning("Error closing streams: %s", e)
