"""StreamableHTTP Session Manager for MCP Servers.

Manages multiple client sessions and routes requests to appropriate transport
instances. Supports both stateful and stateless operation modes.
Uses native asyncio instead of anyio.
"""

import asyncio
import contextlib
import logging
import threading
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from http import HTTPStatus
from uuid import uuid4

from aiohttp import web

from .protocol.messages import EventStore
from .protocol.server import MCPServer
from .streamable_http import MCP_SESSION_ID_HEADER, StreamableHTTPServerTransport

logger = logging.getLogger(__name__)


class StreamableHTTPSessionManager:
    """Session orchestrator for StreamableHTTP transports.

    Manages multiple client sessions and routes requests to appropriate transport
    instances. Supports both stateful and stateless operation modes.
    """

    def __init__(
        self,
        server: MCPServer,
        event_store: EventStore | None = None,
        json_response: bool = False,
        stateless: bool = True,
    ) -> None:
        self.server = server
        self.event_store = event_store
        self.json_response = json_response
        self.stateless = stateless

        self._server_instances: dict[str, StreamableHTTPServerTransport] = {}
        self._tasks: set[asyncio.Task[None]] = set()

        self._run_lock = threading.Lock()
        self._has_started = False
        self._running = False

    @contextlib.asynccontextmanager
    async def run(self) -> AsyncGenerator[None, None]:
        with self._run_lock:
            if self._has_started:
                raise RuntimeError(
                    "StreamableHTTPSessionManager .run() can only be called "
                    "once per instance. Create a new instance if you need to run again."
                )
            self._has_started = True

        self._running = True
        logger.info("StreamableHTTP session manager started")
        try:
            yield
        finally:
            logger.info("StreamableHTTP session manager shutting down")
            self._running = False
            # Cancel all running tasks
            for task in self._tasks:
                task.cancel()
            if self._tasks:
                await asyncio.gather(*self._tasks, return_exceptions=True)
            self._tasks.clear()
            self._server_instances.clear()

    def _on_task_done(self, task: asyncio.Task[None], session_id: str | None) -> None:
        """Handle completed server tasks — log errors, clean up zombie sessions."""
        self._tasks.discard(task)
        if session_id:
            self._server_instances.pop(session_id, None)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.error("Server task for session %s failed: %s", session_id, exc, exc_info=exc)

    async def handle_request(self, request: web.Request) -> web.StreamResponse:
        if not self._running:
            raise RuntimeError("Task group is not initialized. Make sure to use run().")

        if self.stateless:
            return await self._handle_stateless_request(request)
        else:
            return await self._handle_stateful_request(request)

    async def _handle_stateless_request(self, request: web.Request) -> web.StreamResponse:
        if request.method == "GET":
            # No session exists that could ever deliver an event to a standalone stream
            return web.Response(
                text="Method Not Allowed: standalone SSE stream requires stateful mode",
                status=HTTPStatus.METHOD_NOT_ALLOWED,
                headers={"Allow": "POST"},
            )

        logger.debug("Stateless mode: Creating new transport for this request")
        http_transport = StreamableHTTPServerTransport(
            mcp_session_id=None,
            is_json_response_enabled=self.json_response,
            event_store=None,
        )
        task = self._start_server(http_transport, None)

        try:
            await task.ready.wait()
            return await http_transport.handle_request(request)
        finally:
            await self._discard(http_transport, task)

    async def _handle_stateful_request(self, request: web.Request) -> web.StreamResponse:
        request_mcp_session_id = request.headers.get(MCP_SESSION_ID_HEADER)

        # Existing session
        if request_mcp_session_id is not None and request_mcp_session_id in self._server_instances:
            transport = self._server_instances[request_mcp_session_id]
            logger.debug("Session already exists, handling request directly")
            response = await transport.handle_request(request)
            if transport.is_terminated:
                self._server_instances.pop(request_mcp_session_id, None)
            return response

        if request_mcp_session_id is not None:
            return web.Response(
                text="Not Found: Invalid or expired session ID",
                status=HTTPStatus.NOT_FOUND,
            )

        logger.debug("Creating new transport")
        new_session_id = uuid4().hex
        http_transport = StreamableHTTPServerTransport(
            mcp_session_id=new_session_id,
            is_json_response_enabled=self.json_response,
            event_store=self.event_store,
        )
        self._server_instances[new_session_id] = http_transport
        task = self._start_server(http_transport, new_session_id)
        logger.info("Created new transport with session ID: %s", new_session_id)

        try:
            await task.ready.wait()
            response = await http_transport.handle_request(request)
        except BaseException:
            await self._discard(http_transport, task)
            raise

        if response.status >= HTTPStatus.BAD_REQUEST or http_transport.is_terminated:
            await self._discard(http_transport, task)
        return response

    def _start_server(self, transport: StreamableHTTPServerTransport, session_id: str | None) -> "_ServerTask":
        ready = asyncio.Event()

        async def run_server() -> None:
            async with transport.connect() as streams:
                read_stream, write_stream = streams
                ready.set()
                await self.server.run(read_stream, write_stream)

        task = asyncio.create_task(run_server())
        self._tasks.add(task)
        task.add_done_callback(lambda t: self._on_task_done(t, session_id))
        return _ServerTask(task=task, ready=ready)

    async def _discard(self, transport: StreamableHTTPServerTransport, server_task: "_ServerTask") -> None:
        if transport.mcp_session_id is not None:
            self._server_instances.pop(transport.mcp_session_id, None)
        if not server_task.ready.is_set():
            server_task.task.cancel()
        await transport.terminate()


@dataclass(frozen=True, slots=True, kw_only=True)
class _ServerTask:
    task: asyncio.Task[None]
    ready: asyncio.Event
