"""
Integration tests for the Streamable HTTP handler over HTTP.

The server keeps no state between requests (ADR 0003): each POST is served in one handler
(admission, then MCPServer, then a JSON or SSE response), every other HTTP method gets 405,
no response carries an Mcp-Session-Id and one on a request is ignored.

Related test files:
- test_admission.py: Admission rules (Accept, Content-Type, size, parse, protocol version, _meta)
- test_streamable_http_unit.py: Error paths with mocked requests
- test_mcp_client_interop.py: Official mcp SDK client against the server over HTTP
"""

import asyncio
import contextlib
import json
import logging
import sys
from collections.abc import Awaitable, Callable
from http import HTTPStatus
from typing import Any
from unittest.mock import patch

import pytest
from aiohttp import ClientPayloadError, ClientSession, web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp.typedefs import Middleware
from aiohttp_sse import EventSourceResponse

from aiohttp_mcp import AiohttpMCP, AppBuilder, Context, build_mcp_app, get_current_context
from aiohttp_mcp.admission import CONTENT_TYPE_JSON, CONTENT_TYPE_SSE
from aiohttp_mcp.protocol.models import LOG_LEVEL_META_KEY, MCP_PROTOCOL_VERSION_HEADER

from .utils import (
    STALE_CANCEL_COUNT_MIDDLEWARES,
    no_task_left,
    register_mcp_resources,
    response_messages,
    rpc_headers,
    rpc_params,
    run_on_default_runner,
)

TEST_PATH = "/streamable-mcp"
DONE = {"content": [{"type": "text", "text": "done"}], "isError": False}


def tools_call(name: str, request_id: int = 1, **params: Any) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": {}, **params},
    }


def build_notifying_mcp(finished: asyncio.Event | None = None) -> AiohttpMCP:
    mcp = AiohttpMCP()

    @mcp.tool()
    async def notifying(ctx: Context) -> str:
        """Log twice and finish"""
        await ctx.info("one")
        await ctx.info("two")
        if finished is not None:
            finished.set()
        return "done"

    return mcp


class TestAppBuilderIntegration:
    @pytest.fixture
    def mcp_instance(self) -> AiohttpMCP:
        mcp = AiohttpMCP()
        register_mcp_resources(mcp)
        return mcp

    async def test_app_builder_routes_every_method_to_one_handler(self, mcp_instance: AiohttpMCP) -> None:
        app = AppBuilder(mcp=mcp_instance, path=TEST_PATH, json_response=False).build()

        routes = list(app.router.routes())
        assert [(route.method, route.resource.canonical if route.resource else None) for route in routes] == [
            ("*", TEST_PATH)
        ]

    async def test_build_mcp_app_streamable_mode(self, mcp_instance: AiohttpMCP) -> None:
        app = build_mcp_app(mcp_instance, path=TEST_PATH, json_response=True)

        assert isinstance(app, web.Application)


class TestOneHandlerPerRequest:
    """Each POST is answered by the handler that admitted it, as JSON or as an SSE stream."""

    async def test_json_mode_answers_with_the_response_only(self) -> None:
        app = build_mcp_app(build_notifying_mcp(), path=TEST_PATH, json_response=True)
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=tools_call("notifying"), headers=rpc_headers(None))
            body = await response.json()

        assert (response.status, response.content_type, body) == (
            HTTPStatus.OK,
            CONTENT_TYPE_JSON,
            {"jsonrpc": "2.0", "id": 1, "result": DONE},
        )

    async def test_sse_mode_sends_the_notifications_then_the_response(self) -> None:
        app = build_mcp_app(build_notifying_mcp(), path=TEST_PATH)
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=tools_call("notifying"), headers=rpc_headers(None))
            body = await response.text()

        assert (response.status, response.content_type, sse_messages(body)) == (
            HTTPStatus.OK,
            CONTENT_TYPE_SSE,
            [
                log_message("one"),
                log_message("two"),
                {"jsonrpc": "2.0", "id": 1, "result": DONE},
            ],
        )

    @pytest.mark.parametrize("protocol_version", [None, "2025-06-18", "2025-11-25"])
    async def test_legacy_sse_stream_has_no_priming_event(self, protocol_version: str | None) -> None:
        """2025-11-25, Streamable HTTP, Sending Messages, item 6: the server SHOULD send an event with an event ID
        "to prime the client to reconnect". Declined in #175: without resumption the ID resumes nothing."""
        app = build_mcp_app(build_notifying_mcp(), path=TEST_PATH)
        async with TestClient(TestServer(app)) as http:
            call = tools_call("notifying")
            response = await http.post(TEST_PATH, json=call, headers=rpc_headers(protocol_version, call))
            body = await response.text()

        assert [line for line in body.splitlines() if line.startswith(("id:", "retry:"))] == []
        assert [line for line in body.splitlines() if line.startswith("event:")] == ["event: message"] * 3

    @pytest.mark.parametrize("protocol_version", [None, "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
    async def test_sse_response_tells_proxies_not_to_buffer(self, protocol_version: str | None) -> None:
        """2026-07-28, Streamable HTTP, Receiving Messages: "When initiating an SSE stream, servers **SHOULD** include
        the `X-Accel-Buffering: no` header in the HTTP response." Sent at every version (#186). aiohttp-sse sets the
        header, not this library: a future aiohttp-sse that drops it fails here."""
        mcp = AiohttpMCP()

        @mcp.tool()
        async def progressing(ctx: Context) -> str:
            """Report progress and finish"""
            await ctx.report_progress(1)
            return "done"

        app = build_mcp_app(mcp, path=TEST_PATH)
        call = tools_call("progressing")
        call["params"] = rpc_params(protocol_version, call["params"])
        call["params"].setdefault("_meta", {})["progressToken"] = "progress"
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=call, headers=rpc_headers(protocol_version, call))
            body = await response.text()

        assert (response.status, response.content_type) == (HTTPStatus.OK, CONTENT_TYPE_SSE)
        # A notification before the result: what makes the response a stream
        assert sse_messages(body)[0]["method"] == "notifications/progress"
        assert response.headers.getall("X-Accel-Buffering") == ["no"]

    @pytest.mark.parametrize("json_response", [False, True])
    async def test_posted_notification_gets_202(self, json_response: bool) -> None:
        app = build_mcp_app(AiohttpMCP(), path=TEST_PATH, json_response=json_response)
        async with TestClient(TestServer(app)) as http:
            response = await http.post(
                TEST_PATH,
                json={"jsonrpc": "2.0", "method": "notifications/initialized"},
                headers=rpc_headers(None),
            )
            body = await response.read()

        assert (response.status, body) == (HTTPStatus.ACCEPTED, b"")

    async def test_legacy_cancellation_is_ignored(self) -> None:
        """Without sessions a request id does not identify a request: the ids of different clients collide.

        2025-11-25, Cancellation, Behavior Requirements, item 5: "Receivers MAY ignore cancellation
        notifications if: [...] The request cannot be cancelled".
        """
        entered = asyncio.Event()
        release = asyncio.Event()
        mcp = AiohttpMCP()

        @mcp.tool()
        async def slow() -> str:
            """Finish once released"""
            entered.set()
            await release.wait()
            return "done"

        app = build_mcp_app(mcp, path=TEST_PATH, json_response=True)
        async with TestClient(TestServer(app)) as http:
            calling = asyncio.create_task(http.post(TEST_PATH, json=tools_call("slow"), headers=rpc_headers(None)))
            await asyncio.wait_for(entered.wait(), 5)
            cancel = await http.post(
                TEST_PATH,
                json={"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 1}},
                headers=rpc_headers("2025-11-25"),
            )
            release.set()
            response = await asyncio.wait_for(calling, 5)
            body = await response.json()

        assert (cancel.status, response.status, body["result"]) == (HTTPStatus.ACCEPTED, HTTPStatus.OK, DONE)

    @pytest.mark.parametrize("json_response", [False, True])
    async def test_concurrent_requests_each_get_their_own_response(self, json_response: bool) -> None:
        mcp = AiohttpMCP()
        register_mcp_resources(mcp)
        app = build_mcp_app(mcp, path=TEST_PATH, json_response=json_response)

        async def echo(http: TestClient[web.Request, web.Application], request_id: int) -> str:
            response = await http.post(
                TEST_PATH,
                json=tools_call("echo_tool", request_id, arguments={"message": str(request_id)}),
                headers=rpc_headers(None),
            )
            [message] = await response_messages(response)
            assert message["id"] == request_id
            return str(message["result"]["content"][0]["text"])

        async with TestClient(TestServer(app)) as http:
            texts = await asyncio.gather(*(echo(http, i) for i in range(5)))

        assert texts == [f"Tool echo: {i}" for i in range(5)]


METHOD_NOT_ALLOWED_BODY = {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Method Not Allowed"}}


@pytest.mark.parametrize("protocol_version", [None, "2025-11-25", "2026-07-28"])
@pytest.mark.parametrize("http_method", ["GET", "DELETE", "PUT", "PATCH"])
async def test_methods_other_than_post_get_405(http_method: str, protocol_version: str | None) -> None:
    """No standalone GET stream and no session to DELETE at any version (ADR 0003)."""
    headers = {"Accept": CONTENT_TYPE_SSE, "mcp-session-id": "from-an-earlier-server"}
    if protocol_version is not None:
        headers[MCP_PROTOCOL_VERSION_HEADER] = protocol_version
    async with TestClient(TestServer(build_mcp_app(AiohttpMCP(), path=TEST_PATH))) as http:
        response = await http.request(http_method, TEST_PATH, headers=headers)
        body = await response.json()

    assert (response.status, response.headers.get("Allow"), body) == (
        HTTPStatus.METHOD_NOT_ALLOWED,
        "POST",
        METHOD_NOT_ALLOWED_BODY,
    )
    assert "mcp-session-id" not in response.headers


INITIALIZE_PARAMS = {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}


@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize(
    ("protocol_version", "method", "params"),
    [
        pytest.param(None, "initialize", INITIALIZE_PARAMS, id="initialize"),
        pytest.param("2025-11-25", "tools/list", {}, id="2025-11-25"),
        pytest.param("2026-07-28", "tools/list", {}, id="2026-07-28"),
    ],
)
async def test_mcp_session_id_is_ignored_and_never_sent(
    json_response: bool, protocol_version: str | None, method: str, params: dict[str, Any]
) -> None:
    """A request with a session ID from an earlier server is served as any other, and no response mints one.

    2026-07-28, Streamable HTTP, Earlier Streamable HTTP Revisions: "An `Mcp-Session-Id` header on a request:
    ignore it, and do not mint or echo session IDs."
    """
    app = build_mcp_app(AiohttpMCP(), path=TEST_PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": rpc_params(protocol_version, params)}
        response = await http.post(
            TEST_PATH,
            json=message,
            headers={**rpc_headers(protocol_version, message), "mcp-session-id": "from-an-earlier-server"},
        )
        text = await response.text()

    assert (response.status, "mcp-session-id" in response.headers) == (HTTPStatus.OK, False)
    assert '"result"' in text


async def wait_for_disconnect(request: web.Request) -> None:
    while request.transport is not None:
        await asyncio.sleep(0.01)


def marking_handled(handled: asyncio.Event) -> Middleware:
    """A middleware that sets ``handled`` once the handler has returned or raised."""

    @web.middleware
    async def mark_handled(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        try:
            return await handler(request)
        finally:
            handled.set()

    return mark_handled


def sse_messages(body: str) -> list[dict[str, Any]]:
    return [json.loads(line.removeprefix("data: ")) for line in body.splitlines() if line.startswith("data: ")]


def log_message(text: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": text}}


@pytest.fixture
def short_interval(monkeypatch: pytest.MonkeyPatch) -> float:
    """Shorten how long a response waits for its first message before the SSE stream opens."""
    interval = 0.05
    monkeypatch.setattr(EventSourceResponse, "DEFAULT_PING_INTERVAL", interval)
    return interval


@pytest.mark.usefixtures("short_interval")
async def test_legacy_tool_runs_to_completion_after_client_closes_its_sse_stream(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """2025-11-25, Streamable HTTP, Sending Messages to the Server, item 6: "Disconnection **SHOULD NOT** be
    interpreted as the client cancelling its request."

    The request runs to completion, its notifications after the disconnect are dropped, and the handler ends
    with it. The tool is silent until then: the stream opens once the interval passes. A 2026-07-28 request is
    cancelled instead (test_disconnect.py).
    """
    protocol_version = "2025-11-25"
    entered = asyncio.Event()
    release = asyncio.Event()
    handled = asyncio.Event()
    finished = asyncio.Event()
    requests: list[web.Request] = []
    mcp = AiohttpMCP()

    @mcp.tool()
    async def slow() -> str:
        """Notify and finish once released"""
        ctx = mcp.get_context()
        assert ctx.request is not None
        requests.append(ctx.request)
        entered.set()
        await release.wait()
        # Writing to the closed stream fails; the tool goes on notifying after that
        await ctx.info("still working")
        await ctx.info("almost done")
        finished.set()
        return "done"

    app = AppBuilder(mcp=mcp, path=TEST_PATH, json_response=False).build()
    app.middlewares.append(marking_handled(handled))
    params = rpc_params(protocol_version, {"name": "slow", "arguments": {}})
    async with run_on_default_runner(app, TEST_PATH) as url, ClientSession() as session:
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        async with asyncio.timeout(5.0):
            response = await session.post(url, json=call, headers=rpc_headers(protocol_version, call))
        assert response.status == HTTPStatus.OK
        await entered.wait()
        response.close()

        async with asyncio.timeout(5.0):
            await wait_for_disconnect(requests[0])
            release.set()
            await handled.wait()

    assert finished.is_set()
    assert [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING] == []


async def test_tool_runs_to_completion_when_the_client_leaves_before_the_stream_opens(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """The client gives up while the response waits: the stream then fails to open, and the request still ends."""
    interval = 0.2
    monkeypatch.setattr(EventSourceResponse, "DEFAULT_PING_INTERVAL", interval)
    entered = asyncio.Event()
    release = asyncio.Event()
    handled = asyncio.Event()
    finished = asyncio.Event()
    requests: list[web.Request] = []
    mcp = AiohttpMCP()

    @mcp.tool()
    async def slow() -> str:
        """Finish once released"""
        ctx = mcp.get_context()
        assert ctx.request is not None
        requests.append(ctx.request)
        entered.set()
        await release.wait()
        finished.set()
        return "done"

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.middlewares.append(marking_handled(handled))
    async with run_on_default_runner(app, TEST_PATH) as url, ClientSession() as session:
        posting = asyncio.create_task(session.post(url, json=tools_call("slow"), headers=rpc_headers(None)))
        async with asyncio.timeout(5.0):
            await entered.wait()
            posting.cancel()
            await wait_for_disconnect(requests[0])
            # The interval passes after the disconnect: the stream fails to open
            await asyncio.sleep(interval * 2)
            release.set()
            await handled.wait()

    assert finished.is_set()
    assert [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING] == []


async def test_tool_runs_to_completion_when_the_client_stalls(caplog: pytest.LogCaptureFixture) -> None:
    """aiohttp-sse raises TimeoutError and aborts the connection when a write outlasts its send timeout."""
    finished = asyncio.Event()
    mcp = build_notifying_mcp(finished)

    async def stalled(self: EventSourceResponse, *args: Any, **kwargs: Any) -> None:
        raise TimeoutError

    app = build_mcp_app(mcp, path=TEST_PATH)
    with patch.object(EventSourceResponse, "send", stalled):
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=tools_call("notifying"), headers=rpc_headers(None))
            body = await response.text()

    assert (finished.is_set(), response.status, sse_messages(body)) == (True, HTTPStatus.OK, [])
    assert [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING] == []


@pytest.mark.parametrize("notify_first", [True, False])
async def test_nothing_follows_the_response(notify_first: bool) -> None:
    """A task the tool leaves running sends nothing after the response, and its notifications never raise, whether
    the response ends an SSE stream or goes out as JSON.

    2026-07-28, Streamable HTTP, Receiving Messages: "The final JSON-RPC _response_ **SHOULD** terminate the
    stream." 2025-11-25, Streamable HTTP, Sending Messages, item 6: "After the JSON-RPC _response_ has been sent,
    the server **SHOULD** terminate the SSE stream."
    """
    answered = asyncio.Event()
    outcomes: list[str] = []
    tasks: list[asyncio.Task[None]] = []
    mcp = AiohttpMCP()

    async def notify(ctx: Context, wait: asyncio.Event | None) -> None:
        if wait is not None:
            await wait.wait()
        try:
            await ctx.info("late")
            outcomes.append("dropped")
        except Exception as e:  # noqa: BLE001 - any exception is an outcome
            outcomes.append(f"raised {type(e).__name__}")

    @mcp.tool()
    async def spawn(ctx: Context) -> str:
        """Leave two tasks behind: one notifies at once, one after the client has the response"""
        if notify_first:
            await ctx.info("first")
        tasks.append(asyncio.create_task(notify(ctx, None)))
        tasks.append(asyncio.create_task(notify(ctx, answered)))
        return "done"

    send = EventSourceResponse.send

    async def yielding_send(self: EventSourceResponse, *args: Any, **kwargs: Any) -> None:
        # A write that yields, as one to a slow client does: the task notifying at once runs while the response
        # is being written
        await asyncio.sleep(0)
        await send(self, *args, **kwargs)

    app = build_mcp_app(mcp, path=TEST_PATH)
    with patch.object(EventSourceResponse, "send", yielding_send):
        async with run_on_default_runner(app, TEST_PATH) as url, ClientSession() as session:
            response = await session.post(url, json=tools_call("spawn"), headers=rpc_headers(None))
            messages = await response_messages(response)
            answered.set()
            async with asyncio.timeout(5.0):
                await asyncio.gather(*tasks)

    result = {"jsonrpc": "2.0", "id": 1, "result": DONE}
    expected = (CONTENT_TYPE_SSE, [log_message("first"), result]) if notify_first else (CONTENT_TYPE_JSON, [result])
    assert (response.content_type, messages) == expected
    assert outcomes == ["dropped", "dropped"]


@pytest.mark.parametrize("protocol_version", [None, "2026-07-28"])
@pytest.mark.parametrize(("text", "last"), [("done", "result"), ("\ud800", "error")])
async def test_response_follows_a_notification_waiting_for_the_stream(
    protocol_version: str | None, text: str, last: str
) -> None:
    """A task's notification waits for the stream to open, and the tool returns once it has opened: the response,
    or the error that replaces a result that cannot be serialized, still comes last. A second task's notification,
    queued behind the first, is dropped once the response is decided.

    2026-07-28, Streamable HTTP, Receiving Messages: "The final JSON-RPC _response_ **SHOULD** terminate the
    stream." The tool wakes before the waiting sender does, and writes its response at once unless the writes are
    serialized.
    """
    prepared = asyncio.Event()
    prepare = EventSourceResponse.prepare
    tasks: list[asyncio.Task[None]] = []
    mcp = AiohttpMCP()

    async def signalling_prepare(self: EventSourceResponse, request: web.Request) -> Any:
        writer = await prepare(self, request)
        prepared.set()
        return writer

    @mcp.tool()
    async def race(ctx: Context) -> str:
        """Notify from two tasks, and return once the stream has opened"""
        tasks.append(asyncio.create_task(ctx.info("first")))
        tasks.append(asyncio.create_task(ctx.info("second")))
        await prepared.wait()
        return text

    params = rpc_params(protocol_version, {"name": "race", "arguments": {}})
    if "_meta" in params:
        params["_meta"][LOG_LEVEL_META_KEY] = "info"
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    app = build_mcp_app(mcp, path=TEST_PATH)
    with patch.object(EventSourceResponse, "prepare", signalling_prepare):
        async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
            response = await http.post(TEST_PATH, json=call, headers=rpc_headers(protocol_version, call))
            messages = await response_messages(response)
            await asyncio.gather(*tasks)

    # A log message by its text, the response by its kind
    kinds = [
        message["params"]["data"] if "method" in message else ("error" if "error" in message else "result")
        for message in messages
    ]
    assert kinds == ["first", last]


@pytest.mark.parametrize("protocol_version", [None, "2026-07-28"])
@pytest.mark.parametrize("from_a_task", [False, True], ids=["awaited", "gathered"])
@pytest.mark.parametrize(
    "eager",
    [
        False,
        pytest.param(
            True,
            marks=pytest.mark.skipif(sys.version_info < (3, 12), reason="asyncio.eager_task_factory is 3.12+"),
        ),
    ],
    ids=["lazy", "eager"],
)
async def test_response_prepare_hook_that_logs_does_not_block_the_stream(
    protocol_version: str | None, from_a_task: bool, eager: bool
) -> None:
    """An ``on_response_prepare`` hook runs while the stream opens, in the request's context: a log message it
    sends, itself or from a task it starts, is dropped, since the stream it would go on is not open yet, instead
    of waiting for that stream. With an eager task factory the opening runs before the server holds its task."""
    hooked: list[str] = []

    async def log_on_prepare(request: web.Request, response: web.StreamResponse) -> None:
        if isinstance(response, EventSourceResponse):
            ctx = get_current_context()
            if from_a_task:
                await asyncio.gather(ctx.info("preparing"))
            else:
                await ctx.info("preparing")
            hooked.append("preparing")

    params = rpc_params(protocol_version, {"name": "notifying", "arguments": {}})
    if "_meta" in params:
        params["_meta"][LOG_LEVEL_META_KEY] = "info"
    call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
    app = build_mcp_app(build_notifying_mcp(), path=TEST_PATH)
    app.on_response_prepare.append(log_on_prepare)
    loop = asyncio.get_running_loop()
    if eager and sys.version_info >= (3, 12):  # the condition of the skip, for ty
        loop.set_task_factory(asyncio.eager_task_factory)
    try:
        async with TestClient(TestServer(app)) as http, asyncio.timeout(2.0):
            response = await http.post(TEST_PATH, json=call, headers=rpc_headers(protocol_version, call))
            messages = await response_messages(response)
    finally:
        loop.set_task_factory(None)

    *notifications, result = messages
    assert (hooked, notifications, result["result"]["content"]) == (
        ["preparing"],
        [log_message("one"), log_message("two")],
        DONE["content"],
    )


async def test_cancelled_handler_sends_nothing_after_it() -> None:
    """A middleware's deadline cancels the handler: a task the tool left running then notifies while the connection
    is still open, and neither opens a stream nor leaves a task behind."""
    answered = asyncio.Event()
    tasks: list[asyncio.Task[None]] = []
    prepared: list[EventSourceResponse] = []
    prepare = EventSourceResponse.prepare
    mcp = AiohttpMCP()

    async def counting_prepare(self: EventSourceResponse, request: web.Request) -> Any:
        prepared.append(self)
        return await prepare(self, request)

    async def late(ctx: Context) -> None:
        await answered.wait()
        await ctx.info("late")

    @mcp.tool()
    async def slow(ctx: Context) -> str:
        """Leave a task behind, then outlast the deadline"""
        tasks.append(asyncio.create_task(late(ctx)))
        await asyncio.sleep(10)
        return "done"

    @web.middleware
    async def deadline(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        try:
            async with asyncio.timeout(0.05):
                return await handler(request)
        except TimeoutError:
            return web.Response(status=HTTPStatus.GATEWAY_TIMEOUT)

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.middlewares.append(deadline)
    with patch.object(EventSourceResponse, "prepare", counting_prepare):
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=tools_call("slow"), headers=rpc_headers(None))
            await response.read()
            before = asyncio.all_tasks()
            answered.set()
            await asyncio.gather(*tasks)
            idle = await no_task_left(before)

    assert (response.status, prepared, idle) == (HTTPStatus.GATEWAY_TIMEOUT, [], True)


async def test_handler_cancelled_as_the_tool_returns_stops_the_pings() -> None:
    """Cancellation that reaches the handler as the tool returns, once a notification has opened the stream, still
    stops the stream's pings. The tool runs in a task of its own (#180), so the cancel reaches the handler while it
    waits for that task, before the response is written."""
    mcp = AiohttpMCP()
    # The handler's task: the tool runs in a task of its own (#180)
    handlers: list[asyncio.Task[Any]] = []

    @mcp.tool()
    async def notify_and_cancel(ctx: Context) -> str:
        """Open the stream, then have the handler cancelled at its next suspension"""
        await ctx.info("first")
        asyncio.get_running_loop().call_soon(handlers[0].cancel)
        return "done"

    @web.middleware
    async def record_handler(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        task = asyncio.current_task()
        assert task is not None
        handlers.append(task)
        return await handler(request)

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.middlewares.append(record_handler)
    async with TestClient(TestServer(app)) as http:
        before = asyncio.all_tasks()
        with contextlib.suppress(ClientPayloadError):
            response = await http.post(TEST_PATH, json=tools_call("notify_and_cancel"), headers=rpc_headers(None))
            await response.read()
        idle = await no_task_left(before)

    assert idle


async def test_notification_that_cannot_be_serialized_fails_the_tool() -> None:
    """A lone surrogate has no UTF-8 encoding: the error reaches the tool, which fails without opening the stream."""
    mcp = AiohttpMCP()

    @mcp.tool()
    async def bad_note(ctx: Context) -> str:
        """Log a string JSON cannot encode"""
        await ctx.info("\ud800")
        return "unreachable"

    app = build_mcp_app(mcp, path=TEST_PATH)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(TEST_PATH, json=tools_call("bad_note"), headers=rpc_headers(None))
        message = await response.json()

    assert (response.status, message["id"], message["result"]["isError"]) == (HTTPStatus.OK, 1, True)


def method_not_found(method: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "error": {"code": -32601, "message": f"Method not found: {method}"}}


class TestResponseWaitsForHandler:
    """A response waits for the request's first message, so its status can follow the result (ADR 0002)."""

    @pytest.mark.parametrize("json_response", [False, True])
    @pytest.mark.parametrize("method", ["no/such/method", "ping", "logging/setLevel"])
    async def test_modern_unknown_method_gets_404(self, method: str, json_response: bool) -> None:
        """2026-07-28, Streamable HTTP, Protocol Version Header: "If the server does not implement the requested RPC
        method, it **MUST** respond with `404 Not Found` and a JSON-RPC error with code `-32601`". Key Changes, Major
        changes, item 5: "Remove `ping`, `logging/setLevel`, and `notifications/roots/list_changed`"."""
        app = build_mcp_app(AiohttpMCP(), path=TEST_PATH, json_response=json_response)
        call = {"jsonrpc": "2.0", "id": 1, "method": method, "params": rpc_params("2026-07-28", {})}
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=call, headers=rpc_headers("2026-07-28", call))
            body = await response.json()

        assert (response.status, response.content_type, body) == (
            HTTPStatus.NOT_FOUND,
            CONTENT_TYPE_JSON,
            method_not_found(method),
        )

    @pytest.mark.parametrize("json_response", [False, True])
    @pytest.mark.parametrize("protocol_version", [None, "2025-06-18", "2025-11-25"])
    async def test_legacy_unknown_method_gets_200(self, protocol_version: str | None, json_response: bool) -> None:
        """Legacy revisions tie no HTTP status to a JSON-RPC error code."""
        app = build_mcp_app(AiohttpMCP(), path=TEST_PATH, json_response=json_response)
        async with TestClient(TestServer(app)) as http:
            response = await http.post(
                TEST_PATH,
                json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
                headers=rpc_headers(protocol_version),
            )
            body = await response.json()

        assert (response.status, response.content_type, body) == (
            HTTPStatus.OK,
            CONTENT_TYPE_JSON,
            method_not_found("server/discover"),
        )

    @pytest.mark.parametrize("json_response", [False, True])
    @pytest.mark.parametrize("protocol_version", [None, "2025-06-18", "2025-11-25"])
    async def test_legacy_ping_gets_its_result(self, protocol_version: str | None, json_response: bool) -> None:
        app = build_mcp_app(AiohttpMCP(), path=TEST_PATH, json_response=json_response)
        async with TestClient(TestServer(app)) as http:
            response = await http.post(
                TEST_PATH, json={"jsonrpc": "2.0", "id": 1, "method": "ping"}, headers=rpc_headers(protocol_version)
            )
            body = await response.json()

        assert (response.status, body) == (HTTPStatus.OK, {"jsonrpc": "2.0", "id": 1, "result": {}})

    @pytest.mark.parametrize("protocol_version", [None, "2026-07-28"])
    async def test_notification_opens_the_stream(self, protocol_version: str | None) -> None:
        app = build_mcp_app(build_notifying_mcp(), path=TEST_PATH)
        params = rpc_params(protocol_version, {"name": "notifying", "arguments": {}})
        if "_meta" in params:
            # A 2026-07-28 request gets log messages only when it names a level
            params["_meta"][LOG_LEVEL_META_KEY] = "info"
        call = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=call, headers=rpc_headers(protocol_version, call))
            messages = await response_messages(response)

        assert (response.status, response.content_type, [message.get("method") for message in messages]) == (
            HTTPStatus.OK,
            CONTENT_TYPE_SSE,
            ["notifications/message", "notifications/message", None],
        )

    @pytest.mark.usefixtures("short_interval")
    async def test_silent_request_opens_the_stream_after_the_interval(self) -> None:
        """A tool that sends nothing within the interval gets an SSE stream, then its result on it."""
        release = asyncio.Event()
        mcp = AiohttpMCP()

        @mcp.tool()
        async def slow() -> str:
            """Finish once released, without a notification"""
            await release.wait()
            return "done"

        app = build_mcp_app(mcp, path=TEST_PATH)
        async with TestClient(TestServer(app)) as http:
            async with asyncio.timeout(5.0):
                # The headers arrive while the tool still waits
                response = await http.post(TEST_PATH, json=tools_call("slow"), headers=rpc_headers(None))
            release.set()
            messages = await response_messages(response)

        assert (response.status, response.content_type, messages) == (
            HTTPStatus.OK,
            CONTENT_TYPE_SSE,
            [{"jsonrpc": "2.0", "id": 1, "result": DONE}],
        )

    async def test_cancelled_sender_does_not_cancel_the_stream(self) -> None:
        """A task that notifies and is cancelled while the stream opens leaves the stream to the other messages."""
        mcp = AiohttpMCP()

        @mcp.tool()
        async def racy(ctx: Context) -> str:
            """Notify from a task cancelled while the stream opens"""
            side = asyncio.ensure_future(ctx.info("side"))
            # The task starts opening the stream and waits for it
            await asyncio.sleep(0)
            side.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await side
            return "done"

        app = build_mcp_app(mcp, path=TEST_PATH)
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=tools_call("racy"), headers=rpc_headers(None))
            messages = await response_messages(response)

        assert (response.status, response.content_type, messages[-1]) == (
            HTTPStatus.OK,
            CONTENT_TYPE_SSE,
            {"jsonrpc": "2.0", "id": 1, "result": DONE},
        )

    async def test_dispatch_delayed_past_the_interval_still_gets_404(self, short_interval: float) -> None:
        """A busy event loop can delay dispatch: the interval starts only once the dispatcher has found the method."""
        mcp = AiohttpMCP()
        handle_request = mcp.server.handle_request

        async def delayed(*args: Any, **kwargs: Any) -> Any:
            await asyncio.sleep(short_interval * 4)
            return await handle_request(*args, **kwargs)

        app = build_mcp_app(mcp, path=TEST_PATH)
        call = {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": rpc_params("2026-07-28", {})}
        with patch.object(mcp.server, "handle_request", delayed):
            async with TestClient(TestServer(app)) as http:
                response = await http.post(TEST_PATH, json=call, headers=rpc_headers("2026-07-28", call))
                body = await response.json()

        assert (response.status, body) == (HTTPStatus.NOT_FOUND, method_not_found("ping"))


class TestResponseThatCannotBeSerialized:
    """A lone surrogate has no UTF-8 encoding, so a result that carries one cannot be sent as it is."""

    async def test_before_the_response_starts_gets_500(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        async def bad_result() -> str:
            """Return a string JSON cannot encode"""
            return "\ud800"

        app = build_mcp_app(mcp, path=TEST_PATH)
        async with TestClient(TestServer(app)) as http:
            response = await http.post(TEST_PATH, json=tools_call("bad_result"), headers=rpc_headers(None))
            body = await response.json()

        assert (response.status, response.content_type, body["id"], body["error"]) == (
            HTTPStatus.INTERNAL_SERVER_ERROR,
            CONTENT_TYPE_JSON,
            1,
            {"code": -32603, "message": "Internal error"},
        )

    async def test_after_the_stream_opened_ends_it_with_an_error(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        async def bad_result(ctx: Context) -> str:
            """Notify, then return a string JSON cannot encode"""
            await ctx.info("one")
            return "\ud800"

        app = build_mcp_app(mcp, path=TEST_PATH)
        async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
            response = await http.post(TEST_PATH, json=tools_call("bad_result"), headers=rpc_headers(None))
            *notifications, last = await response_messages(response)

        assert (response.status, response.content_type, notifications) == (
            HTTPStatus.OK,
            CONTENT_TYPE_SSE,
            [log_message("one")],
        )
        assert (last["id"], last["error"]) == (1, {"code": -32603, "message": "Internal error"})


@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize("middleware", STALE_CANCEL_COUNT_MIDDLEWARES)
async def test_cancel_count_left_by_a_middleware_does_not_change_the_response(
    middleware: Middleware, json_response: bool
) -> None:
    """A middleware may leave the handler's task with a cancel count that is not the handler's, as a TaskGroup that
    handled a child's failure does on Python 3.11: the request still gets its notifications and its result, and the
    stream ends cleanly."""
    app = build_mcp_app(build_notifying_mcp(), path=TEST_PATH, json_response=json_response)
    app.middlewares.append(middleware)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(TEST_PATH, json=tools_call("notifying"), headers=rpc_headers(None))
        # Reads to the end: a stream cut short raises here
        messages = await response_messages(response)

    result = {"jsonrpc": "2.0", "id": 1, "result": DONE}
    expected = [result] if json_response else [log_message("one"), log_message("two"), result]
    assert (response.status, messages) == (HTTPStatus.OK, expected)
