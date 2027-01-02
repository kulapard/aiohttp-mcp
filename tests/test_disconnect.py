"""What a client that disconnects in the middle of a request does to the request.

2026-07-28, Streamable HTTP, Cancellation: "Closing the SSE response stream **MUST** be treated by the server as
cancellation of that request. [...] The server **SHOULD** stop work on the cancelled request as soon as practical
and **MUST NOT** send any further messages for it." The rule covers a JSON response too (2026-07-28, Cancellation,
Transport-Specific Cancellation: "The server **MUST** treat a client disconnect as cancellation of that request").

2025-11-25, Streamable HTTP, Sending Messages to the Server, item 6: "Disconnection **SHOULD NOT** be interpreted
as the client cancelling its request."

The server runs on aiohttp's default runner, as in production: TestServer cancels the handler on a disconnect,
which is the other case, ``handler_cancellation=True``.
"""

import asyncio
import contextlib
import gc
import json
import logging
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Any

import pytest
from aiohttp import ClientError, ClientResponse, ClientSession, web
from aiohttp.test_utils import TestClient, TestServer
from yarl import URL

from aiohttp_mcp import AiohttpMCP, AppBuilder, Context, build_mcp_app, setup_mcp_subapp, streamable_http_endpoint
from aiohttp_mcp.protocol.models import LOG_LEVEL_META_KEY

from .utils import no_task_left, rpc_headers, rpc_params, run_on_default_runner

TEST_PATH = "/mcp"
MODERN = "2026-07-28"
LEGACY = "2025-11-25"


class Tool:
    """A tool that waits until released, recording what happens to it."""

    def __init__(self, *, notify_first: bool = False) -> None:
        # Notify before waiting: in SSE mode the notification opens the stream, which the response holds until then
        self.notify_first = notify_first
        self.entered = asyncio.Event()
        self.release = asyncio.Event()
        self.cancelled = asyncio.Event()
        self.finished = asyncio.Event()


def waiting_mcp(tool: Tool) -> AiohttpMCP:
    mcp = AiohttpMCP()

    @mcp.tool()
    async def waiting(ctx: Context) -> str:
        """Wait until released, then notify and finish"""
        try:
            if tool.notify_first:
                await ctx.info("working")
            tool.entered.set()
            await tool.release.wait()
        except asyncio.CancelledError:
            await asyncio.sleep(0)  # Clean-up that awaits: the handler must not end before it
            tool.cancelled.set()
            raise
        await ctx.info("after the disconnect")
        tool.finished.set()
        return "done"

    return mcp


def build_app(tool: Tool, handled: asyncio.Event, *, json_response: bool) -> web.Application:
    @web.middleware
    async def mark_handled(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        try:
            return await handler(request)
        finally:
            handled.set()

    app = AppBuilder(mcp=waiting_mcp(tool), path=TEST_PATH, json_response=json_response).build()
    app.middlewares.append(mark_handled)
    return app


@asynccontextmanager
async def posting(url: str, headers: dict[str, str], message: Any) -> AsyncGenerator[None]:
    """A client that posts a message on a connection of its own, and closes it on exit.

    Its own socket, so that the close does not depend on how the aiohttp client treats a cancelled request.
    """
    body = json.dumps(message).encode()
    target = URL(url)
    headers = {**headers, "Host": f"{target.host}:{target.port}", "Content-Length": str(len(body))}
    head = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
    _, writer = await asyncio.open_connection(target.host, target.port)
    writer.write(f"POST {target.path} HTTP/1.1\r\n{head}\r\n".encode() + body)
    try:
        yield
    finally:
        writer.close()
        await writer.wait_closed()


@asynccontextmanager
async def calling_the_tool(url: str, protocol_version: str) -> AsyncGenerator[None]:
    """A client that calls the tool, and closes its connection on exit."""
    params = rpc_params(protocol_version, {"name": "waiting", "arguments": {}})
    if "_meta" in params:
        # A 2026-07-28 request gets log messages only when it names a level
        params["_meta"][LOG_LEVEL_META_KEY] = "info"
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    async with posting(url, rpc_headers(protocol_version, call), call):
        yield


async def wait_until_entered(tool: Tool) -> None:
    """A request refused before the tool runs fails the test instead of hanging it."""
    async with asyncio.timeout(5.0):
        await tool.entered.wait()


@pytest.fixture(autouse=True)
def check_often(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(streamable_http_endpoint, "CONNECTION_CHECK_INTERVAL", 0.05)


async def disconnect_during_tool(url: str, protocol_version: str, tool: Tool) -> None:
    """Call the tool, and close the connection once it runs: mid-stream if the tool has opened an SSE stream by
    notifying, else before the response starts."""
    async with calling_the_tool(url, protocol_version):
        await wait_until_entered(tool)


def warnings_logged(caplog: pytest.LogCaptureFixture) -> list[str]:
    gc.collect()  # So that "Task exception was never retrieved" is logged now
    return [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING]


@pytest.mark.parametrize(
    ("json_response", "handler_cancellation", "notify_first"),
    [
        (False, False, False),
        (False, False, True),
        (False, True, False),
        (False, True, True),
        # JSON mode drops the notification, and waits for the request in the same method
        (True, False, False),
    ],
)
async def test_modern_request_is_cancelled_when_the_client_disconnects(
    json_response: bool, handler_cancellation: bool, notify_first: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """Whether or not the client got anything yet: in SSE mode a notification has opened the stream."""
    tool, handled = Tool(notify_first=notify_first), asyncio.Event()
    app = build_app(tool, handled, json_response=json_response)

    async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
        before = asyncio.all_tasks()
        await disconnect_during_tool(url, MODERN, tool)
        async with asyncio.timeout(5.0):
            await handled.wait()
        # The handler ends only once the tool has stopped, so nothing of the request runs on
        assert tool.cancelled.is_set()
        assert await no_task_left(before)

    assert warnings_logged(caplog) == []


async def test_modern_request_runs_while_its_client_is_connected() -> None:
    tool, handled = Tool(), asyncio.Event()
    app = build_app(tool, handled, json_response=False)
    call = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": rpc_params(MODERN, {"name": "waiting", "arguments": {}}),
    }

    async with run_on_default_runner(app, TEST_PATH) as url, ClientSession() as session:
        post = asyncio.create_task(session.post(url, json=call, headers=rpc_headers(MODERN, call)))
        await wait_until_entered(tool)
        await asyncio.sleep(0.2)  # Several connection checks
        tool.release.set()
        async with asyncio.timeout(5.0):
            body = await (await post).text()

    assert (tool.cancelled.is_set(), '"done"' in body) == (False, True)


@pytest.mark.parametrize(("json_response", "handler_cancellation"), [(False, False), (False, True), (True, False)])
async def test_legacy_request_runs_on_after_the_client_disconnects(
    json_response: bool, handler_cancellation: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """The tool finishes, and its notification after the disconnect is dropped without a warning."""
    tool, handled = Tool(), asyncio.Event()
    app = build_app(tool, handled, json_response=json_response)

    async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
        before = asyncio.all_tasks()
        await disconnect_during_tool(url, LEGACY, tool)
        await asyncio.sleep(0.2)  # Several connection checks
        tool.release.set()
        async with asyncio.timeout(5.0):
            await tool.finished.wait()
            await handled.wait()
        # Including the task of a request that ran on after aiohttp cancelled its handler
        assert await no_task_left(before)

    assert not tool.cancelled.is_set()
    assert warnings_logged(caplog) == []


@pytest.mark.parametrize("batch", [False, True])
@pytest.mark.parametrize("handler_cancellation", [False, True])
async def test_connection_lost_during_a_paused_write_is_a_disconnect(
    batch: bool, handler_cancellation: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """The client stops reading a large result and leaves while the server waits to write the rest (issue #350): one
    DEBUG line, also when another request of the batch sends after it, and no 500 in the access log, which has no
    line for a stream whose client left."""
    caplog.set_level(logging.DEBUG, logger="aiohttp.access")
    caplog.set_level(logging.DEBUG, logger="aiohttp_mcp.streamable_http")
    tool = Tool()
    mcp = waiting_mcp(tool)
    called = asyncio.Future[web.Request]()

    @mcp.tool()
    async def big(ctx: Context) -> str:
        """Open the stream, then return more than the socket buffers hold"""
        called.set_result(ctx.request)
        await ctx.info("started")
        return "x" * 20_000_000

    calls = [
        {"jsonrpc": "2.0", "id": name, "method": "tools/call", "params": {"name": name, "arguments": {}}}
        for name in ("big", "waiting")
    ]
    app = build_mcp_app(mcp, path=TEST_PATH)
    async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
        before = asyncio.all_tasks()
        # Without a version header: 2025-03-26, the only version that serves a batch
        async with posting(url, rpc_headers(None), calls if batch else calls[0]), asyncio.timeout(5.0):
            request = await called
            assert request.transport is not None
            # Far above the transport's high-water mark: the write is paused, and the client reads no further
            while request.transport.get_write_buffer_size() < 1_000_000:
                await asyncio.sleep(0.01)
        async with asyncio.timeout(5.0):
            while request.transport is not None:
                await asyncio.sleep(0.01)
        tool.release.set()
        if batch:
            async with asyncio.timeout(5.0):
                await tool.finished.wait()
        assert await no_task_left(before)

    gone = "Client is gone: dropping the messages of this request from now on"
    logged = [record.getMessage() for record in caplog.records]
    # With handler_cancellation=True aiohttp cancels the paused write, which then logs nothing; the other request of
    # the batch logs the line if it sends before the cancelled handler has ended
    assert logged == [gone] or (handler_cancellation and logged == [])


@pytest.mark.parametrize(
    ("protocol_version", "handler_cancellation"), [(MODERN, False), (LEGACY, False), (LEGACY, True)]
)
async def test_shutdown_cancels_a_request_whose_client_is_connected(
    protocol_version: str, handler_cancellation: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """A server that shuts down cancels a request at every version, as aiohttp cancels the handler after the
    runner's shutdown_timeout: only a disconnect lets a legacy request run on."""
    tool, handled = Tool(), asyncio.Event()
    app = build_app(tool, handled, json_response=False)

    async with AsyncExitStack() as client:
        async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
            await client.enter_async_context(calling_the_tool(url, protocol_version))
            await wait_until_entered(tool)
        # The client is still connected. aiohttp cancels the handler without waiting for it
        async with asyncio.timeout(5.0):
            await tool.cancelled.wait()
            await handled.wait()

    assert warnings_logged(caplog) == []


async def test_shielded_work_of_a_cancelled_request_finishes(caplog: pytest.LogCaptureFixture) -> None:
    """The pattern of docs/protocol.md for work that must finish: the tool is cancelled, the shielded work is not."""
    tool, saved = Tool(), asyncio.Event()
    mcp = AiohttpMCP()
    background_tasks: set[asyncio.Task[str]] = set()

    async def save_order(item: str) -> str:
        await tool.release.wait()
        saved.set()
        return "1"

    @mcp.tool()
    async def waiting() -> str:
        """Save, even if the client goes away"""
        tool.entered.set()
        try:
            # docs/protocol.md, Cancellation
            save = asyncio.create_task(save_order("book"))
            background_tasks.add(save)
            save.add_done_callback(background_tasks.discard)
            order_id = await asyncio.shield(save)
        except asyncio.CancelledError:
            tool.cancelled.set()
            raise
        return f"Order {order_id} placed"

    app = build_mcp_app(mcp, path=TEST_PATH)
    async with run_on_default_runner(app, TEST_PATH) as url:
        await disconnect_during_tool(url, MODERN, tool)
        async with asyncio.timeout(5.0):
            await tool.cancelled.wait()
        tool.release.set()
        async with asyncio.timeout(5.0):
            await saved.wait()
        await asyncio.sleep(0)  # The done callback
        assert background_tasks == set()

    assert warnings_logged(caplog) == []


@pytest.mark.parametrize("client_gone", [False, True])
async def test_application_cancels_a_legacy_request(client_gone: bool) -> None:
    """A cancel from the application, such as a middleware's timeout, reaches the tool, whether its client is
    connected or gone: on the default runner a disconnect cancels no handler, so a later cancel is not the
    disconnect's."""
    tool, handled = Tool(), asyncio.Event()
    app = build_app(tool, handled, json_response=False)
    deadlines: list[asyncio.Timeout] = []

    @web.middleware
    async def deadline(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        async with asyncio.timeout(None) as timeout:
            deadlines.append(timeout)
            return await handler(request)

    app.middlewares.append(deadline)

    async with run_on_default_runner(app, TEST_PATH) as url, AsyncExitStack() as client:
        await client.enter_async_context(calling_the_tool(url, LEGACY))
        await wait_until_entered(tool)
        if client_gone:
            await client.aclose()
        await asyncio.sleep(0.2)  # Several connection checks: the server has seen the client go, if it went
        deadlines[0].reschedule(asyncio.get_running_loop().time())
        async with asyncio.timeout(5.0):
            await tool.cancelled.wait()
            await handled.wait()


async def next_message(response: ClientResponse) -> dict[str, Any]:
    """The next message of an SSE stream, skipping comments such as pings."""
    while True:
        line = await response.content.readline()
        assert line, "the stream ended"
        if line.startswith(b"data: "):
            return json.loads(line.removeprefix(b"data: "))


@pytest.mark.parametrize(("subapp", "handler_cancellation"), [(False, False), (False, True), (True, False)])
async def test_shutdown_ends_a_subscription_then_cancels_a_request_left_running_before_the_application_cleans_up(
    subapp: bool, handler_cancellation: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """Shutdown with a subscription open and a legacy request running on after its client has gone: the
    subscription gets its completion result first, then the request is cancelled before cleanup_ctx, and no task
    is left."""
    tool = Tool()
    mcp = waiting_mcp(tool)
    events: list[str] = []

    @web.middleware
    async def record_returned(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        response = await handler(request)
        # Only the subscription's: the tool's handler ends cancelled
        events.append(f"subscription ended, tool cancelled: {tool.cancelled.is_set()}")
        return response

    async def resource(app: web.Application) -> AsyncIterator[None]:
        yield
        events.append(f"cleanup, tool cancelled: {tool.cancelled.is_set()}")

    if subapp:
        app = web.Application(middlewares=[record_returned])
        setup_mcp_subapp(app, mcp, prefix=TEST_PATH)
    else:
        app = build_mcp_app(mcp, path=TEST_PATH)
        app.middlewares.append(record_returned)
    app.cleanup_ctx.append(resource)
    params = rpc_params(MODERN, {"notifications": {}})
    listen = {"jsonrpc": "2.0", "id": "sub", "method": "subscriptions/listen", "params": params}
    before = asyncio.all_tasks()

    async with ClientSession() as session:
        async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
            subscription = await session.post(url, json=listen, headers=rpc_headers(MODERN, listen))
            assert (await next_message(subscription))["method"] == "notifications/subscriptions/acknowledged"
            await disconnect_during_tool(url, LEGACY, tool)
            await asyncio.sleep(0.2)  # Several connection checks
            assert not tool.cancelled.is_set()
        async with asyncio.timeout(5.0):
            completion = await next_message(subscription)

    assert completion["id"] == "sub"
    assert completion["result"]["resultType"] == "complete"
    assert events == ["subscription ended, tool cancelled: False", "cleanup, tool cancelled: True"]
    assert await no_task_left(before)
    assert warnings_logged(caplog) == []


async def test_shutdown_cancels_a_legacy_request_left_running_in_a_sub_application_mounted_by_hand(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A sub-application mounted by hand has its hooks on itself only, the second application of the request's
    ``match_info.apps``: its clean-up still cancels a legacy request that ran on after its client left. With
    ``handler_cancellation=True``, since aiohttp's shutdown then neither waits for that request nor cancels it."""
    tool = Tool()
    app = web.Application()
    app.add_subapp(TEST_PATH, build_mcp_app(waiting_mcp(tool), is_subapp=True))
    before = asyncio.all_tasks()

    async with run_on_default_runner(app, TEST_PATH, handler_cancellation=True) as url:
        await disconnect_during_tool(url, LEGACY, tool)
        await asyncio.sleep(0.2)  # Several connection checks
        assert not tool.cancelled.is_set()

    assert tool.cancelled.is_set()
    assert await no_task_left(before)
    assert warnings_logged(caplog) == []


async def test_shutdown_cancels_a_legacy_request_of_an_application_without_the_hook() -> None:
    """An application that routes to streamable_http_handler itself and skips end_requests_on_shutdown: aiohttp's
    own cancel at shutdown still reaches the tool, since only a disconnect lets a legacy request run on."""
    tool = Tool()
    app_builder = AppBuilder(mcp=waiting_mcp(tool), path=TEST_PATH)
    app = web.Application()
    app.router.add_route("*", TEST_PATH, app_builder.streamable_http_handler)

    async with AsyncExitStack() as client:
        async with run_on_default_runner(app, TEST_PATH) as url:
            await client.enter_async_context(calling_the_tool(url, LEGACY))
            await wait_until_entered(tool)
        # The client is still connected. aiohttp cancels the handler without waiting for it
        async with asyncio.timeout(5.0):
            await tool.cancelled.wait()


@pytest.mark.parametrize("handler_cancellation", [False, True])
async def test_modern_request_is_cancelled_while_the_tool_unwinds_its_own_timeout(handler_cancellation: bool) -> None:
    """The client leaves while the tool cleans up after its own asyncio.timeout, which has cancelled the tool and
    not yet taken that back: the request is still cancelled, not left to retry."""
    entered, in_cleanup, cancelled, handled = (asyncio.Event() for _ in range(4))
    mcp = AiohttpMCP()

    @mcp.tool()
    async def waiting() -> str:
        """Time out an attempt, clean up after it, and retry"""
        try:
            try:
                async with asyncio.timeout(0.05):
                    try:
                        entered.set()
                        await asyncio.Event().wait()
                    finally:
                        in_cleanup.set()
                        await asyncio.sleep(1.0)  # Clean-up that awaits: the client leaves meanwhile
            except TimeoutError:
                pass
            await asyncio.Event().wait()  # The retry
        except asyncio.CancelledError:
            cancelled.set()
            raise
        return "done"

    @web.middleware
    async def mark_handled(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        try:
            return await handler(request)
        finally:
            handled.set()

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.middlewares.append(mark_handled)
    async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
        async with calling_the_tool(url, MODERN):
            async with asyncio.timeout(5.0):
                await in_cleanup.wait()
        async with asyncio.timeout(5.0):
            await cancelled.wait()
            await handled.wait()


@pytest.mark.parametrize("handler_cancellation", [False, True])
async def test_modern_request_cancelled_while_a_prepare_hook_runs_logs_nothing(
    handler_cancellation: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """The tool's notification opens the SSE stream, an on_response_prepare hook awaits, and the client leaves
    meanwhile: the opening fails once the hook returns, and nothing is logged at WARNING or above."""
    tool, handled = Tool(notify_first=True), asyncio.Event()
    app = build_app(tool, handled, json_response=False)
    hook_entered, hook_release = asyncio.Event(), asyncio.Event()

    async def hook(request: web.Request, response: web.StreamResponse) -> None:
        hook_entered.set()
        await hook_release.wait()

    app.on_response_prepare.append(hook)
    async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
        async with calling_the_tool(url, MODERN):
            async with asyncio.timeout(5.0):
                await hook_entered.wait()
        async with asyncio.timeout(5.0):
            await tool.cancelled.wait()
        hook_release.set()
        async with asyncio.timeout(5.0):
            await handled.wait()
        await asyncio.sleep(0.1)  # The opening fails once the hook returns

    assert warnings_logged(caplog) == []


@pytest.mark.parametrize("batch", [False, True])
async def test_endpoint_keeps_no_request_cancelled_as_it_finished(batch: bool) -> None:
    """The handler's cancel lands as the tool returns, once the request's task has finished: the endpoint keeps no
    reference to that task, nor so to its result, after the request."""
    handlers: list[asyncio.Task[Any]] = []
    returned: list[str] = []
    mcp = AiohttpMCP()

    @mcp.tool()
    async def finishing() -> str:
        """Return as the handler is cancelled"""
        asyncio.get_running_loop().call_soon(handlers[-1].cancel)
        returned.append("done")
        return "done"

    @web.middleware
    async def record_handler(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        task = asyncio.current_task()
        assert task is not None
        handlers.append(task)
        return await handler(request)

    builder = AppBuilder(mcp=mcp, path=TEST_PATH)
    app = builder.build()
    app.middlewares.append(record_handler)
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "finishing", "arguments": {}}}
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        for _ in range(3):
            with contextlib.suppress(ClientError):
                # Without a version header: 2025-03-26, the only version that serves a batch
                response = await http.post(TEST_PATH, json=[call] if batch else call, headers=rpc_headers(None))
                await response.read()

    endpoint = builder._endpoint
    assert (len(handlers), returned, endpoint._running, endpoint._cancelled) == (3, ["done"] * 3, {}, set())
