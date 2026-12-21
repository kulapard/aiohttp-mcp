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
import gc
import json
import logging
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager

import pytest
from aiohttp import ClientSession, web
from yarl import URL

from aiohttp_mcp import AiohttpMCP, AppBuilder, Context, build_mcp_app, setup_mcp_subapp, streamable_http_manager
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
        if tool.notify_first:
            await ctx.info("working")
        tool.entered.set()
        try:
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
async def calling_the_tool(url: str, protocol_version: str) -> AsyncIterator[None]:
    """A client that posts a call of the tool on a connection of its own, and closes it on exit.

    Its own socket, so that the close does not depend on how the aiohttp client treats a cancelled request.
    """
    params = rpc_params(protocol_version, {"name": "waiting", "arguments": {}})
    if "_meta" in params:
        # A 2026-07-28 request gets log messages only when it names a level
        params["_meta"][LOG_LEVEL_META_KEY] = "info"
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    body = json.dumps(call).encode()
    target = URL(url)
    headers = {
        **rpc_headers(protocol_version, call),
        "Host": f"{target.host}:{target.port}",
        "Content-Length": len(body),
    }
    head = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
    _, writer = await asyncio.open_connection(target.host, target.port)
    writer.write(f"POST {target.path} HTTP/1.1\r\n{head}\r\n".encode() + body)
    try:
        yield
    finally:
        writer.close()
        await writer.wait_closed()


async def wait_until_entered(tool: Tool) -> None:
    """A request refused before the tool runs fails the test instead of hanging it."""
    async with asyncio.timeout(5.0):
        await tool.entered.wait()


@pytest.fixture(autouse=True)
def check_often(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(streamable_http_manager, "CONNECTION_CHECK_INTERVAL", 0.05)


async def disconnect_during_tool(url: str, protocol_version: str, tool: Tool) -> None:
    """Call the tool, and close the connection once it runs: mid-stream if the tool has opened an SSE stream by
    notifying, else before the response starts."""
    async with calling_the_tool(url, protocol_version):
        await wait_until_entered(tool)


def warnings_logged(caplog: pytest.LogCaptureFixture) -> list[str]:
    gc.collect()  # So that "Task exception was never retrieved" is logged now
    return [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING]


@pytest.mark.parametrize("notify_first", [False, True])
@pytest.mark.parametrize("handler_cancellation", [False, True])
@pytest.mark.parametrize("json_response", [False, True])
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


@pytest.mark.parametrize("json_response", [False, True])
async def test_modern_request_runs_while_its_client_is_connected(json_response: bool) -> None:
    tool, handled = Tool(), asyncio.Event()
    app = build_app(tool, handled, json_response=json_response)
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


@pytest.mark.parametrize("handler_cancellation", [False, True])
@pytest.mark.parametrize("json_response", [False, True])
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


@pytest.mark.parametrize("handler_cancellation", [False, True])
@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize("protocol_version", [MODERN, LEGACY])
async def test_shutdown_cancels_a_request_whose_client_is_connected(
    protocol_version: str, json_response: bool, handler_cancellation: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """A server that shuts down cancels a request at every version, as aiohttp cancels the handler after the
    runner's shutdown_timeout: only a disconnect lets a legacy request run on."""
    tool, handled = Tool(), asyncio.Event()
    app = build_app(tool, handled, json_response=json_response)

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
    """The README's pattern for work that must finish: the tool is cancelled, the shielded work is not."""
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
            # README, Cancellation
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


@pytest.mark.parametrize("json_response", [False, True])
async def test_application_cancels_a_legacy_request_whose_client_has_gone(json_response: bool) -> None:
    """On the default runner a disconnect cancels no handler, so a later cancel comes from the application, such
    as a middleware's timeout, and reaches the tool, as it does while the client is connected."""
    tool, handled = Tool(), asyncio.Event()
    app = build_app(tool, handled, json_response=json_response)
    deadlines: list[asyncio.Timeout] = []

    @web.middleware
    async def deadline(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        async with asyncio.timeout(None) as timeout:
            deadlines.append(timeout)
            return await handler(request)

    app.middlewares.append(deadline)

    async with run_on_default_runner(app, TEST_PATH) as url:
        await disconnect_during_tool(url, LEGACY, tool)
        await asyncio.sleep(0.2)  # Several connection checks: the server has seen the client go
        deadlines[0].reschedule(asyncio.get_running_loop().time())
        async with asyncio.timeout(5.0):
            await tool.cancelled.wait()
            await handled.wait()


@pytest.mark.parametrize("handler_cancellation", [False, True])
@pytest.mark.parametrize("subapp", [False, True])
async def test_shutdown_cancels_a_legacy_request_left_running_before_the_application_cleans_up(
    subapp: bool, handler_cancellation: bool, caplog: pytest.LogCaptureFixture
) -> None:
    """A legacy request runs on after a disconnect, but not past shutdown: it is cancelled before the
    application's own clean-up runs, so its tool never uses a resource that clean-up has closed."""
    tool = Tool()
    mcp = waiting_mcp(tool)
    cancelled_before_cleanup: list[bool] = []

    async def resource(app: web.Application) -> AsyncIterator[None]:
        yield
        cancelled_before_cleanup.append(tool.cancelled.is_set())

    if subapp:
        app = web.Application()
        setup_mcp_subapp(app, mcp, prefix=TEST_PATH)
    else:
        app = build_mcp_app(mcp, path=TEST_PATH)
    app.cleanup_ctx.append(resource)
    before = asyncio.all_tasks()

    async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
        await disconnect_during_tool(url, LEGACY, tool)
        await asyncio.sleep(0.2)  # Several connection checks
        assert not tool.cancelled.is_set()

    assert cancelled_before_cleanup == [True]
    # A handler aiohttp no longer tracks ends shortly after, once its request has stopped
    assert await no_task_left(before)
    assert warnings_logged(caplog) == []
