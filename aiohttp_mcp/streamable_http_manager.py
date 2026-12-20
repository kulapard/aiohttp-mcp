"""StreamableHTTP Session Manager for MCP Servers.

Serves each POST request on a fresh transport and keeps no state between
requests (ADR 0003). Uses native asyncio instead of anyio.
"""

import asyncio
import contextlib
import logging
import threading
from collections.abc import AsyncGenerator
from dataclasses import dataclass
from http import HTTPStatus

from aiohttp import web

from .protocol.server import MCPServer
from .streamable_http import StreamableHTTPServerTransport, error_response

logger = logging.getLogger(__name__)


class StreamableHTTPSessionManager:
    """Runs each POST request on its own StreamableHTTP transport and server task.

    Every other HTTP method gets 405: without sessions there is no standalone GET stream
    and nothing for DELETE to end (ADR 0003).
    """

    def __init__(self, server: MCPServer, json_response: bool = False) -> None:
        self.server = server
        self.json_response = json_response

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

    def _on_task_done(self, task: asyncio.Task[None]) -> None:
        """Forget a finished server task and log its error."""
        self._tasks.discard(task)
        if task.cancelled():
            return
        exc = task.exception()
        if exc is not None:
            logger.error("Server task failed: %s", exc, exc_info=exc)

    async def handle_request(self, request: web.Request) -> web.StreamResponse:
        if not self._running:
            raise RuntimeError("Task group is not initialized. Make sure to use run().")

        if request.method != "POST":
            # 2025-11-25 allows 405 for GET and DELETE (Streamable HTTP, Listening for Messages from the Server and
            # Session Management); 2026-07-28 asks for it (Earlier Streamable HTTP Revisions). RFC 9110 requires Allow
            return error_response("Method Not Allowed", HTTPStatus.METHOD_NOT_ALLOWED, headers={"Allow": "POST"})

        http_transport = StreamableHTTPServerTransport(is_json_response_enabled=self.json_response)
        task = self._start_server(http_transport)

        try:
            await task.ready.wait()
            return await http_transport.handle_request(request)
        finally:
            await self._discard(http_transport, task)

    def _start_server(self, transport: StreamableHTTPServerTransport) -> "_ServerTask":
        ready = asyncio.Event()

        async def run_server() -> None:
            async with transport.connect() as streams:
                read_stream, write_stream = streams
                ready.set()
                await self.server.run(read_stream, write_stream)

        task = asyncio.create_task(run_server())
        self._tasks.add(task)
        task.add_done_callback(self._on_task_done)
        return _ServerTask(task=task, ready=ready)

    async def _discard(self, transport: StreamableHTTPServerTransport, server_task: "_ServerTask") -> None:
        if not server_task.ready.is_set():
            server_task.task.cancel()
        await transport.terminate()


@dataclass(frozen=True, slots=True, kw_only=True)
class _ServerTask:
    task: asyncio.Task[None]
    ready: asyncio.Event
