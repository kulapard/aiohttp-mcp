"""StreamableHTTP Session Manager for MCP Servers.

Manages multiple client sessions and routes requests to appropriate transport
instances. Supports both stateful and stateless operation modes.
Uses native asyncio instead of anyio.
"""

import asyncio
import contextlib
import logging
import math
import threading
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from http import HTTPStatus
from uuid import uuid4

from aiohttp import web

from .protocol.messages import EventStore
from .protocol.models import HANDSHAKE_PROTOCOL_VERSIONS, SUPPORTED_PROTOCOL_VERSIONS
from .protocol.server import MCPServer
from .streamable_http import MCP_SESSION_ID_HEADER, StreamableHTTPServerTransport

logger = logging.getLogger(__name__)

DEFAULT_SESSION_IDLE_TIMEOUT = 1800.0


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
        session_idle_timeout: float | None = DEFAULT_SESSION_IDLE_TIMEOUT,
    ) -> None:
        if session_idle_timeout is not None and not (math.isfinite(session_idle_timeout) and session_idle_timeout > 0):
            raise ValueError("session_idle_timeout must be a positive, finite number of seconds")
        self.server = server
        self.event_store = event_store
        self.json_response = json_response
        self.stateless = stateless
        self.session_idle_timeout = session_idle_timeout
        # Modern versions have no sessions, so stateful mode serves legacy ones only (ADR 0003, Considered Options)
        self._supported_versions = SUPPORTED_PROTOCOL_VERSIONS if stateless else HANDSHAKE_PROTOCOL_VERSIONS

        self._server_instances: dict[str, StreamableHTTPServerTransport] = {}
        self._tasks: set[asyncio.Task[None]] = set()
        self._requests_in_flight: dict[str, int] = {}
        self._idle_timers: dict[str, asyncio.TimerHandle] = {}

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
            for timer in self._idle_timers.values():
                timer.cancel()
            self._idle_timers.clear()
            self._requests_in_flight.clear()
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
            self._forget_session(session_id)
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
            supported_versions=self._supported_versions,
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
            self._request_started(request_mcp_session_id)
            try:
                response = await transport.handle_request(request)
            finally:
                self._request_finished(request_mcp_session_id)
            if transport.is_terminated:
                self._server_instances.pop(request_mcp_session_id, None)
                self._forget_session(request_mcp_session_id)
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
            supported_versions=self._supported_versions,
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
        else:
            self._arm_idle_timer(new_session_id)
        return response

    def _request_started(self, session_id: str) -> None:
        if self.session_idle_timeout is None:
            return
        self._requests_in_flight[session_id] = self._requests_in_flight.get(session_id, 0) + 1
        if timer := self._idle_timers.pop(session_id, None):
            timer.cancel()

    def _request_finished(self, session_id: str) -> None:
        if self.session_idle_timeout is None:
            return
        remaining = self._requests_in_flight.get(session_id, 1) - 1
        if remaining > 0:
            self._requests_in_flight[session_id] = remaining
            return
        self._requests_in_flight.pop(session_id, None)
        if session_id in self._server_instances:
            self._arm_idle_timer(session_id)

    def _arm_idle_timer(self, session_id: str) -> None:
        if self.session_idle_timeout is None:
            return
        if timer := self._idle_timers.pop(session_id, None):
            timer.cancel()
        loop = asyncio.get_running_loop()
        self._idle_timers[session_id] = loop.call_later(self.session_idle_timeout, self._expire_session, session_id)

    def _expire_session(self, session_id: str) -> None:
        self._idle_timers.pop(session_id, None)
        if self._requests_in_flight.get(session_id):
            return
        transport = self._server_instances.pop(session_id, None)
        if transport is None:
            return
        logger.info("Session %s idle timeout", session_id)
        task = asyncio.create_task(transport.terminate())
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _forget_session(self, session_id: str) -> None:
        self._requests_in_flight.pop(session_id, None)
        if timer := self._idle_timers.pop(session_id, None):
            timer.cancel()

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
