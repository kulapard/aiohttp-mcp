"""JSON-RPC batches through the Streamable HTTP handler, served only at 2025-03-26 (issue #195).

2025-03-26, Basic, Batching: "MCP implementations **MAY** support sending JSON-RPC batches, but **MUST** support
receiving JSON-RPC batches." 2025-03-26, Streamable HTTP, Sending Messages to the Server, items 3 to 6: the body
may batch requests and notifications, or responses; for only responses or notifications "the server **MUST**
return HTTP status code 202 Accepted with no body", and an SSE stream "**SHOULD** eventually include one JSON-RPC
_response_ per each JSON-RPC _request_ sent in the POST body".

Which arrays admission refuses, and which elements it answers in their place, is tested in test_admission.py.
"""

import asyncio
import contextlib
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import AsyncExitStack, asynccontextmanager
from http import HTTPStatus
from typing import Any

import pytest
from aiohttp import ClientError, ClientSession, web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp_sse import EventSourceResponse
from yarl import URL

from aiohttp_mcp import AiohttpMCP, Context, build_mcp_app, streamable_http_endpoint
from aiohttp_mcp.admission import CONTENT_TYPE_JSON, CONTENT_TYPE_SSE
from aiohttp_mcp.protocol.models import Content, JSONRPCError, JSONRPCNotification, JSONRPCResponse, PromptMessage
from aiohttp_mcp.protocol.server import NotificationSink
from aiohttp_mcp.streamable_http import respond_batch

from .utils import (
    CONTENT_BLOCKS,
    RESOURCE_LINK_AS_TEXT,
    STALE_CANCEL_COUNT_MIDDLEWARES,
    no_task_left,
    response_messages,
    rpc_headers,
    run_on_default_runner,
)

TEST_PATH = "/mcp"
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
CLIENT_RESPONSE = {"jsonrpc": "2.0", "id": 3, "result": {}}
NOT_A_MESSAGE = "Invalid Request: not a JSON-RPC request or notification"
INVALID_ID = {
    "jsonrpc": "2.0",
    "error": {"code": -32600, "message": "Invalid Request: id must be a string or an integer"},
}


def tools_call(name: str, request_id: int | str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": {"name": name, "arguments": {}}}


def text_result(request_id: int | str, text: str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {"content": [{"type": "text", "text": text}], "isError": False},
    }


def log_message(text: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": text}}


# Two requests that each wait for the other, an element admission refuses, a notification, and a request the
# server answers with an error
MIXED_BATCH = [
    tools_call("first", 1),
    {**tools_call("second", 2), "id": True},
    INITIALIZED,
    tools_call("second", "two"),
    {"jsonrpc": "2.0", "id": 4, "method": "no/such/method"},
]


def build_mcp() -> AiohttpMCP:
    """Two tools that each wait for the other: the batch's requests run concurrently, or neither finishes."""
    mcp = AiohttpMCP()
    first_entered = asyncio.Event()
    second_entered = asyncio.Event()

    @mcp.tool()
    async def first(ctx: Context) -> str:
        """Wait for the second, notifying on the way"""
        first_entered.set()
        await ctx.info("first")
        await second_entered.wait()
        return "first done"

    @mcp.tool()
    async def second(ctx: Context) -> str:
        """Wait for the first, notifying on the way"""
        second_entered.set()
        await ctx.info("second")
        await first_entered.wait()
        return "second done"

    return mcp


@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize("body", [[INITIALIZED, INITIALIZED], [CLIENT_RESPONSE, CLIENT_RESPONSE]])
async def test_batch_without_requests_gets_202(json_response: bool, body: list[dict[str, Any]]) -> None:
    app = build_mcp_app(build_mcp(), path=TEST_PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(TEST_PATH, json=body, headers=rpc_headers(None))
        text = await response.text()

    assert (response.status, text) == (HTTPStatus.ACCEPTED, "")


async def test_refused_batch_gets_400_with_an_error_without_id() -> None:
    app = build_mcp_app(build_mcp(), path=TEST_PATH)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(TEST_PATH, json=[tools_call("first", 1)], headers=rpc_headers("2025-11-25"))
        body = await response.json()

    assert (response.status, body) == (
        HTTPStatus.BAD_REQUEST,
        {
            "jsonrpc": "2.0",
            "error": {"code": -32600, "message": "Invalid Request: a batch is served only at 2025-03-26"},
        },
    )


@pytest.mark.parametrize("protocol_version", [None, "2025-03-26"])
async def test_json_mode_answers_with_an_array_in_request_order(protocol_version: str | None) -> None:
    """Each request gets its response in its place, an element admission refused its error, and a notification
    nothing. A handler's error keeps status 200 at 2025-03-26."""
    app = build_mcp_app(build_mcp(), path=TEST_PATH, json_response=True)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(TEST_PATH, json=MIXED_BATCH, headers=rpc_headers(protocol_version))
        body = await response.json()

    assert (response.status, response.content_type, body) == (
        HTTPStatus.OK,
        CONTENT_TYPE_JSON,
        [
            text_result(1, "first done"),
            INVALID_ID,
            text_result("two", "second done"),
            {"jsonrpc": "2.0", "id": 4, "error": {"code": -32601, "message": "Method not found: no/such/method"}},
        ],
    )


@pytest.mark.parametrize("protocol_version", [None, "2025-03-26"])
async def test_sse_mode_sends_each_response_and_notification_as_its_own_event(protocol_version: str | None) -> None:
    """The responses are not batched: each is an event, after its request's notifications, and the stream ends
    after the last one (2025-03-26, Streamable HTTP, Sending Messages to the Server, item 6)."""
    app = build_mcp_app(build_mcp(), path=TEST_PATH)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(TEST_PATH, json=MIXED_BATCH, headers=rpc_headers(protocol_version))
        messages = await response_messages(response)

    first_result, second_result = text_result(1, "first done"), text_result("two", "second done")
    unknown = {"jsonrpc": "2.0", "id": 4, "error": {"code": -32601, "message": "Method not found: no/such/method"}}
    assert (response.status, response.content_type, sorted(messages, key=json.dumps)) == (
        HTTPStatus.OK,
        CONTENT_TYPE_SSE,
        sorted(
            [log_message("first"), log_message("second"), first_result, INVALID_ID, second_result, unknown],
            key=json.dumps,
        ),
    )
    assert messages.index(log_message("first")) < messages.index(first_result)
    assert messages.index(log_message("second")) < messages.index(second_result)


async def test_nothing_a_request_sends_follows_its_response() -> None:
    """A task a request of the batch leaves running sends nothing once that request's response is out, while the
    other requests still send theirs."""
    early_answered = asyncio.Event()
    release_late = asyncio.Event()
    outcomes: list[str] = []
    tasks: list[asyncio.Task[None]] = []
    mcp = AiohttpMCP()

    async def notify_after_the_response(ctx: Context) -> None:
        await early_answered.wait()
        await ctx.info("after early's response")
        outcomes.append("returned")
        release_late.set()

    @mcp.tool()
    async def early(ctx: Context) -> str:
        """Leave a task that notifies once the client has the response"""
        tasks.append(asyncio.create_task(notify_after_the_response(ctx)))
        return "early done"

    @mcp.tool()
    async def late(ctx: Context) -> str:
        """Notify and finish once released"""
        await release_late.wait()
        await ctx.info("late")
        return "late done"

    app = build_mcp_app(mcp, path=TEST_PATH)
    messages: list[dict[str, Any]] = []
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(
            TEST_PATH, json=[tools_call("early", 1), tools_call("late", 2)], headers=rpc_headers(None)
        )
        async for line in response.content:
            if line.startswith(b"data:"):
                messages.append(json.loads(line.removeprefix(b"data:")))
                if messages[-1].get("id") == 1:
                    early_answered.set()

    assert messages == [text_result(1, "early done"), log_message("late"), text_result(2, "late done")]
    assert outcomes == ["returned"]


@pytest.mark.parametrize("json_response", [False, True])
async def test_resource_link_goes_out_as_text_in_a_batch(json_response: bool) -> None:
    """A batch is served at 2025-03-26, which has no resource_link block (issue #152)."""
    mcp = AiohttpMCP()
    link, _ = CONTENT_BLOCKS["resource-link"]

    @mcp.tool()
    async def notes_link() -> Content:
        """Link the notes"""
        return link

    @mcp.prompt()
    async def notes() -> list[PromptMessage]:
        """Link the notes"""
        return [PromptMessage(role="user", content=link)]

    prompts_get = {"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": "notes"}}
    app = build_mcp_app(mcp, path=TEST_PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(
            TEST_PATH, json=[tools_call("notes_link", 1), prompts_get], headers=rpc_headers(None)
        )
        messages = await response.json() if json_response else await response_messages(response)

    assert sorted(messages, key=lambda message: message["id"]) == [
        {"jsonrpc": "2.0", "id": 1, "result": {"content": [RESOURCE_LINK_AS_TEXT], "isError": False}},
        {"jsonrpc": "2.0", "id": 2, "result": {"messages": [{"role": "user", "content": RESOURCE_LINK_AS_TEXT}]}},
    ]


@pytest.mark.parametrize("json_response", [False, True])
async def test_response_that_cannot_be_serialized_gets_an_error_in_its_place(json_response: bool) -> None:
    """A lone surrogate has no UTF-8 encoding: that response becomes -32603 with its id, the others go out."""
    mcp = AiohttpMCP()

    @mcp.tool()
    async def bad_result() -> str:
        """Return a string JSON cannot encode"""
        return "\ud800"

    @mcp.tool()
    async def good_result() -> str:
        """Return a plain string"""
        return "good"

    app = build_mcp_app(mcp, path=TEST_PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(
            TEST_PATH, json=[tools_call("bad_result", 1), tools_call("good_result", 2)], headers=rpc_headers(None)
        )
        messages = await response.json() if json_response else await response_messages(response)

    assert response.status == HTTPStatus.OK
    assert sorted((message["id"], "error" in message) for message in messages) == [(1, True), (2, False)]
    assert next(message for message in messages if message["id"] == 1)["error"] == {
        "code": -32603,
        "message": "Internal error",
    }


async def test_requests_run_to_completion_after_the_client_closes_the_stream() -> None:
    """2025-03-26, Streamable HTTP, Sending Messages to the Server, item 6: "Disconnection **SHOULD NOT** be
    interpreted as the client cancelling its request." The server runs on aiohttp's default runner, which keeps the
    handler running after a disconnect, as in production."""
    entered = [asyncio.Event(), asyncio.Event()]
    release = asyncio.Event()
    handled = asyncio.Event()
    finished: list[int] = []
    requests: list[web.Request] = []
    mcp = AiohttpMCP()

    @mcp.tool()
    async def slow(number: int, ctx: Context) -> str:
        """Notify, then notify again and finish once released"""
        assert ctx.request is not None
        requests.append(ctx.request)
        await ctx.info(f"entered {number}")
        entered[number].set()
        await release.wait()
        await ctx.info(f"still working {number}")
        finished.append(number)
        return "done"

    @web.middleware
    async def mark_handled(request: web.Request, handler: Any) -> web.StreamResponse:
        try:
            return await handler(request)  # type: ignore[no-any-return]
        finally:
            handled.set()

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.middlewares.append(mark_handled)
    batch = [
        {**tools_call("slow", number), "params": {"name": "slow", "arguments": {"number": number}}} for number in (0, 1)
    ]
    async with run_on_default_runner(app, TEST_PATH) as url, ClientSession() as session, asyncio.timeout(5.0):
        # Taken before the POST, and compared while the server still runs: every task the batch started has ended
        before = asyncio.all_tasks()
        response = await session.post(url, json=batch, headers=rpc_headers(None))
        assert response.status == HTTPStatus.OK
        await asyncio.gather(*(event.wait() for event in entered))
        response.close()
        while requests[0].transport is not None:
            await asyncio.sleep(0.01)
        release.set()
        await handled.wait()
        idle = await no_task_left(before)

    assert (sorted(finished), idle) == ([0, 1], True)


async def test_silent_batch_opens_the_stream_after_the_interval(monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR 0002: a request that sends nothing within aiohttp-sse's ping interval, once its method is found, gets the
    stream opened then, so that pings keep the connection alive; the same holds for a batch."""
    monkeypatch.setattr(EventSourceResponse, "DEFAULT_PING_INTERVAL", 0.05)
    release = asyncio.Event()
    mcp = AiohttpMCP()

    @mcp.tool()
    async def silent() -> str:
        """Finish once released, sending nothing"""
        await release.wait()
        return "done"

    app = build_mcp_app(mcp, path=TEST_PATH)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(
            TEST_PATH, json=[tools_call("silent", 1), tools_call("silent", 2)], headers=rpc_headers(None)
        )
        opened = (response.status, response.content_type, release.is_set())
        release.set()
        messages = await response_messages(response)

    assert opened == (HTTPStatus.OK, CONTENT_TYPE_SSE, False)
    assert sorted(messages, key=json.dumps) == [text_result(1, "done"), text_result(2, "done")]


async def test_a_request_that_fails_to_send_does_not_cancel_the_others() -> None:
    """A response-prepare hook that raises fails the stream for every request of the batch, but each still runs to
    completion, as after a disconnect."""
    finished: list[str] = []
    handled = asyncio.Event()
    mcp = AiohttpMCP()

    @mcp.tool()
    async def fast() -> str:
        """Finish at once"""
        finished.append("fast")
        return "fast"

    @mcp.tool()
    async def slow() -> str:
        """Finish a little later"""
        await asyncio.sleep(0.1)
        finished.append("slow")
        return "slow"

    async def failing_hook(request: web.Request, response: web.StreamResponse) -> None:
        if isinstance(response, EventSourceResponse):
            raise RuntimeError("hook fails")

    @web.middleware
    async def mark_handled(request: web.Request, handler: Any) -> web.StreamResponse:
        try:
            return await handler(request)  # type: ignore[no-any-return]
        finally:
            handled.set()

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.on_response_prepare.append(failing_hook)
    app.middlewares.append(mark_handled)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        with contextlib.suppress(ClientError):
            await http.post(TEST_PATH, json=[tools_call("fast", 1), tools_call("slow", 2)], headers=rpc_headers(None))
        await handled.wait()

    assert sorted(finished) == ["fast", "slow"]


@pytest.mark.parametrize("json_response", [False, True])
async def test_cancelled_handler_ends_after_every_request_of_the_batch(json_response: bool) -> None:
    """A middleware's deadline cancels the handler: it regains control only once every request of the batch has
    stopped, cleanup that awaits included, so that nothing of the batch runs on."""
    cleaned_up: list[str] = []
    seen_at_deadline: list[list[str]] = []
    mcp = AiohttpMCP()

    @mcp.tool()
    async def quick_to_stop() -> str:
        """Outlast the deadline, stopping at once when cancelled"""
        await asyncio.sleep(10)
        return "done"

    @mcp.tool()
    async def slow_to_stop() -> str:
        """Outlast the deadline, cleaning up for a while when cancelled"""
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            await asyncio.sleep(0.05)
            cleaned_up.append("slow_to_stop")
            raise
        return "done"

    @web.middleware
    async def deadline(request: web.Request, handler: Any) -> web.StreamResponse:
        try:
            async with asyncio.timeout(0.05):
                return await handler(request)  # type: ignore[no-any-return]
        except TimeoutError:
            seen_at_deadline.append(list(cleaned_up))
            return web.Response(status=HTTPStatus.GATEWAY_TIMEOUT)

    app = build_mcp_app(mcp, path=TEST_PATH, json_response=json_response)
    app.middlewares.append(deadline)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        # Taken before the POST, and compared while the server still runs; the connection closes after the
        # response, so that its keep-alive task is not counted
        before = asyncio.all_tasks()
        response = await http.post(
            TEST_PATH,
            json=[tools_call("quick_to_stop", 1), tools_call("slow_to_stop", 2)],
            headers={**rpc_headers(None), "Connection": "close"},
        )
        await response.read()
        idle = await no_task_left(before)

    assert (response.status, seen_at_deadline, idle) == (HTTPStatus.GATEWAY_TIMEOUT, [["slow_to_stop"]], True)


def build_recording_mcp(recorded: list[Any]) -> AiohttpMCP:
    mcp = AiohttpMCP()

    @mcp.tool()
    async def record() -> str:
        """Record the id of the request that called it"""
        ctx = mcp.get_context()
        recorded.append(ctx.request_id)
        return "recorded"

    return mcp


@pytest.mark.parametrize("json_response", [False, True])
async def test_element_admission_refuses_has_no_side_effect(json_response: bool) -> None:
    """An element that is not a valid request does not run, even where a message model would fill in what it lacks,
    and does not stop a valid sibling."""
    recorded: list[Any] = []
    without_jsonrpc = {key: value for key, value in tools_call("record", 1).items() if key != "jsonrpc"}
    batch = [
        without_jsonrpc,
        {**tools_call("record", 2), "params": None},
        tools_call("record", 3),
        {**CLIENT_RESPONSE, "error": {"code": -32700, "message": "oops"}},
    ]
    app = build_mcp_app(build_recording_mcp(recorded), path=TEST_PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(TEST_PATH, json=batch, headers=rpc_headers(None))
        messages = await response.json() if json_response else await response_messages(response)

    not_a_message = {"jsonrpc": "2.0", "error": {"code": -32600, "message": NOT_A_MESSAGE}}
    assert (response.status, recorded) == (HTTPStatus.OK, [3])
    assert sorted(messages, key=json.dumps) == sorted(
        [not_a_message, not_a_message, text_result(3, "recorded"), not_a_message], key=json.dumps
    )


@pytest.mark.parametrize("json_response", [False, True])
async def test_batch_over_100_elements_runs_nothing(json_response: bool) -> None:
    recorded: list[Any] = []
    app = build_mcp_app(build_recording_mcp(recorded), path=TEST_PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(
            TEST_PATH, json=[tools_call("record", n) for n in range(101)], headers=rpc_headers(None)
        )
        body = await response.json()

    assert (response.status, body, recorded) == (
        HTTPStatus.BAD_REQUEST,
        {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Invalid Request: a batch has more than 100 elements"}},
        [],
    )


@pytest.mark.parametrize("own_task", [False, True])
@pytest.mark.parametrize("json_response", [False, True])
async def test_request_cancelled_on_its_own_gets_an_error_in_its_place(json_response: bool, own_task: bool) -> None:
    """A tool that ends with CancelledError though nothing cancelled the handler, as one awaiting a future someone
    else cancelled does, gets -32603 with its id: the other responses still reach the client, and the response
    ends cleanly. 2025-03-26, Streamable HTTP, Sending Messages to the Server, item 6: "one JSON-RPC response per
    each JSON-RPC request"."""
    mcp = AiohttpMCP()

    @mcp.tool()
    async def cancelled() -> str:
        """Cancel its own task, or await a future that was cancelled"""
        future: asyncio.Future[str] = asyncio.get_running_loop().create_future()
        if own_task:
            task = asyncio.current_task()
            assert task is not None
            task.cancel()
        else:
            future.cancel()
        return await future

    @mcp.tool()
    async def ok() -> str:
        """Finish a little later"""
        await asyncio.sleep(0.01)
        return "ok"

    app = build_mcp_app(mcp, path=TEST_PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(
            TEST_PATH, json=[tools_call("cancelled", 1), tools_call("ok", 2)], headers=rpc_headers(None)
        )
        # Reads to the end: an incomplete body raises here
        messages = await response.json() if json_response else await response_messages(response)

    assert response.status == HTTPStatus.OK
    assert sorted(messages, key=json.dumps) == [
        {"jsonrpc": "2.0", "id": 1, "error": {"code": -32603, "message": "Request cancelled"}},
        text_result(2, "ok"),
    ]


@pytest.mark.parametrize("notify_in_cleanup", [False, True])
@pytest.mark.parametrize("batch", [False, True])
async def test_nothing_opens_the_stream_while_a_cancelled_handler_waits_for_its_requests(
    batch: bool, notify_in_cleanup: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A middleware's deadline cancels the handler, which waits for its requests to stop. Neither the ping
    interval's timer, when the clean-up outlasts it, nor a notification sent from the clean-up may open the stream
    meanwhile: only the middleware's response goes out. The same holds for a single request (#205, #206)."""
    if not notify_in_cleanup:
        monkeypatch.setattr(EventSourceResponse, "DEFAULT_PING_INTERVAL", 0.08)
    prepared: list[int] = []
    mcp = AiohttpMCP()

    @mcp.tool()
    async def slow_to_stop(ctx: Context) -> str:
        """Outlast the deadline, then clean up past the ping interval, or notify from the clean-up"""
        try:
            await asyncio.sleep(10)
        except asyncio.CancelledError:
            if notify_in_cleanup:
                await ctx.info("cleaning up")
            else:
                await asyncio.sleep(0.2)
            raise
        return "done"

    @web.middleware
    async def deadline(request: web.Request, handler: Any) -> web.StreamResponse:
        try:
            async with asyncio.timeout(0.04):
                return await handler(request)  # type: ignore[no-any-return]
        except TimeoutError:
            return web.Response(status=HTTPStatus.GATEWAY_TIMEOUT)

    async def record_prepared(request: web.Request, response: web.StreamResponse) -> None:
        prepared.append(response.status)

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.middlewares.append(deadline)
    app.on_response_prepare.append(record_prepared)
    body: Any = (
        [tools_call("slow_to_stop", 1), tools_call("slow_to_stop", 2)] if batch else tools_call("slow_to_stop", 1)
    )
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(TEST_PATH, json=body, headers=rpc_headers(None))
        await response.read()

    assert (response.status, prepared) == (HTTPStatus.GATEWAY_TIMEOUT, [HTTPStatus.GATEWAY_TIMEOUT])


class WaitingTools:
    """Two calls of a tool that waits until released, recording what happens to each."""

    def __init__(self) -> None:
        self.entered = [asyncio.Event(), asyncio.Event()]
        self.release = asyncio.Event()
        self.cancelled: list[int] = []
        self.finished: list[int] = []

    def mcp(self) -> AiohttpMCP:
        mcp = AiohttpMCP()

        @mcp.tool()
        async def waiting(number: int, ctx: Context) -> str:
            """Wait until released, then notify and finish"""
            try:
                self.entered[number].set()
                await self.release.wait()
            except asyncio.CancelledError:
                await asyncio.sleep(0)  # Clean-up that awaits: nothing may end before it
                self.cancelled.append(number)
                raise
            await ctx.info("after the wait")
            self.finished.append(number)
            return "done"

        return mcp

    async def wait_until_entered(self) -> None:
        async with asyncio.timeout(5.0):
            await asyncio.gather(*(event.wait() for event in self.entered))


WAITING_BATCH = [
    {
        "jsonrpc": "2.0",
        "id": number,
        "method": "tools/call",
        "params": {"name": "waiting", "arguments": {"number": number}},
    }
    for number in (0, 1)
]


@asynccontextmanager
async def posting_the_batch(url: str) -> AsyncIterator[None]:
    """A client that posts WAITING_BATCH on a connection of its own, and closes it on exit."""
    body = json.dumps(WAITING_BATCH).encode()
    target = URL(url)
    headers = {**rpc_headers(None), "Host": f"{target.host}:{target.port}", "Content-Length": len(body)}
    head = "".join(f"{name}: {value}\r\n" for name, value in headers.items())
    _, writer = await asyncio.open_connection(target.host, target.port)
    writer.write(f"POST {target.path} HTTP/1.1\r\n{head}\r\n".encode() + body)
    try:
        yield
    finally:
        writer.close()
        await writer.wait_closed()


def marking_handled(handled: asyncio.Event) -> Any:
    @web.middleware
    async def mark_handled(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        try:
            return await handler(request)
        finally:
            handled.set()

    return mark_handled


@pytest.mark.parametrize("handler_cancellation", [False, True])
@pytest.mark.parametrize("json_response", [False, True])
async def test_batch_runs_on_after_the_client_disconnects(
    json_response: bool, handler_cancellation: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    """2025-03-26, Streamable HTTP, Sending Messages to the Server, item 6: "Disconnection **SHOULD NOT** be
    interpreted as the client cancelling its request", whether aiohttp keeps the handler running or cancels it."""
    monkeypatch.setattr(streamable_http_endpoint, "CONNECTION_CHECK_INTERVAL", 0.05)
    tools, handled = WaitingTools(), asyncio.Event()
    app = build_mcp_app(tools.mcp(), path=TEST_PATH, json_response=json_response)
    app.middlewares.append(marking_handled(handled))

    async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
        before = asyncio.all_tasks()
        async with posting_the_batch(url):
            await tools.wait_until_entered()
        await asyncio.sleep(0.2)  # Several connection checks
        tools.release.set()
        async with asyncio.timeout(5.0):
            while len(tools.finished) < 2:
                await asyncio.sleep(0.01)
            await handled.wait()
        # Including the tasks of requests that ran on after aiohttp cancelled their handler
        assert await no_task_left(before)

    assert (sorted(tools.finished), tools.cancelled) == ([0, 1], [])


@pytest.mark.parametrize("client_gone", [False, True])
@pytest.mark.parametrize("handler_cancellation", [False, True])
@pytest.mark.parametrize("json_response", [False, True])
async def test_shutdown_cancels_every_request_of_a_batch_before_the_application_cleans_up(
    json_response: bool,
    handler_cancellation: bool,
    client_gone: bool,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """At shutdown every request of the batch is cancelled, whether its client is still connected or gone and the
    requests run on, before the application's own clean-up runs, and nothing of the batch is left running."""
    monkeypatch.setattr(streamable_http_endpoint, "CONNECTION_CHECK_INTERVAL", 0.05)
    tools = WaitingTools()
    cancelled_before_cleanup: list[list[int]] = []

    async def resource(app: web.Application) -> AsyncIterator[None]:
        yield
        cancelled_before_cleanup.append(sorted(tools.cancelled))

    app = build_mcp_app(tools.mcp(), path=TEST_PATH, json_response=json_response)
    app.cleanup_ctx.append(resource)
    before = asyncio.all_tasks()

    async with AsyncExitStack() as client:
        async with run_on_default_runner(app, TEST_PATH, handler_cancellation=handler_cancellation) as url:
            await client.enter_async_context(posting_the_batch(url))
            await tools.wait_until_entered()
            if client_gone:
                await client.aclose()
                await asyncio.sleep(0.2)  # Several connection checks: the requests run on
                assert tools.cancelled == []
        assert await no_task_left(before)

    assert (cancelled_before_cleanup, tools.finished) == ([[0, 1]], [])
    # The endpoint's own cancel is not a request cancelled on its own
    assert [record.getMessage() for record in caplog.records if "cancelled on its own" in record.getMessage()] == []


@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize("middleware", STALE_CANCEL_COUNT_MIDDLEWARES)
async def test_cancel_count_left_by_a_middleware_does_not_lose_the_batch(middleware: Any, json_response: bool) -> None:
    """A middleware may leave the handler's task with a cancel count that is not the handler's, as a TaskGroup that
    handled a child's failure does on Python 3.11: every request of the batch still gets its notifications and its
    response, and the stream ends cleanly."""
    mcp = AiohttpMCP()

    @mcp.tool()
    async def notifying(ctx: Context) -> str:
        """Notify, then finish"""
        await ctx.info("working")
        return "done"

    app = build_mcp_app(mcp, path=TEST_PATH, json_response=json_response)
    app.middlewares.append(middleware)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(
            TEST_PATH, json=[tools_call("notifying", 1), tools_call("notifying", 2)], headers=rpc_headers(None)
        )
        # Reads to the end: a stream cut short raises here
        messages = await response.json() if json_response else await response_messages(response)

    results = [text_result(1, "done"), text_result(2, "done")]
    expected = results if json_response else [log_message("working"), log_message("working"), *results]
    assert (response.status, sorted(messages, key=json.dumps)) == (HTTPStatus.OK, sorted(expected, key=json.dumps))


async def test_waiting_notification_is_dropped_once_its_request_is_answered() -> None:
    """Two tasks of a request notify while the stream opens, and the tool returns once it has opened: the first
    message goes out, and the second, still waiting behind it, is dropped instead of following the response."""
    prepared = asyncio.Event()
    tasks: list[asyncio.Task[None]] = []
    mcp = AiohttpMCP()

    @mcp.tool()
    async def race(ctx: Context) -> str:
        """Notify from two tasks, and return once the stream has opened"""
        tasks.append(asyncio.create_task(ctx.info("first")))
        tasks.append(asyncio.create_task(ctx.info("second")))
        await prepared.wait()
        return "done"

    async def signal_prepared(request: web.Request, response: web.StreamResponse) -> None:
        prepared.set()

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.on_response_prepare.append(signal_prepared)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(TEST_PATH, json=[tools_call("race", 1)], headers=rpc_headers(None))
        messages = await response_messages(response)
        await asyncio.gather(*tasks)

    assert messages == [log_message("first"), text_result(1, "done")]


@pytest.mark.parametrize("text", ["late", "\ud800"], ids=["serializable", "not-serializable"])
async def test_respond_batch_sends_nothing_of_a_request_after_its_response(text: str) -> None:
    """The transport's own guard, without MCPServer's: a notification a request sends after its handle returned is
    dropped, even one that cannot be serialized, while another request of the batch still runs and sends."""
    late_sent = asyncio.Event()
    leftovers: list[asyncio.Task[None]] = []

    async def early(send: NotificationSink, method_found: Callable[[], None]) -> JSONRPCResponse | JSONRPCError:
        async def send_late() -> None:
            await asyncio.sleep(0.01)
            await send(JSONRPCNotification(method="notifications/message", params={"level": "info", "data": text}))
            late_sent.set()

        leftovers.append(asyncio.create_task(send_late()))
        return JSONRPCResponse(id=1, result={})

    async def later(send: NotificationSink, method_found: Callable[[], None]) -> JSONRPCResponse | JSONRPCError:
        await late_sent.wait()
        await send(JSONRPCNotification(method="notifications/message", params={"level": "info", "data": "later"}))
        return JSONRPCResponse(id=2, result={})

    async def handler(request: web.Request) -> web.StreamResponse:
        return await respond_batch(request, [early, later])

    app = web.Application()
    app.router.add_post(TEST_PATH, handler)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        response = await http.post(TEST_PATH)
        messages = await response_messages(response)
        await asyncio.gather(*leftovers)

    assert messages == [
        {"jsonrpc": "2.0", "id": 1, "result": {}},
        {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": "later"}},
        {"jsonrpc": "2.0", "id": 2, "result": {}},
    ]


async def test_prepare_hook_that_notifies_does_not_block_the_batch() -> None:
    """A response-prepare hook that sends a notification through a request of the batch, directly or from a task,
    while the stream opens: the message is dropped, since it would wait for the stream it runs in, and every
    request still gets its response (#205)."""
    contexts: dict[str, Context] = {}
    both_in = asyncio.Event()
    mcp = AiohttpMCP()

    @mcp.tool()
    async def a(ctx: Context) -> str:
        """Open the stream once both tools run"""
        contexts["a"] = ctx
        await both_in.wait()
        await ctx.info("a")
        return "a done"

    @mcp.tool()
    async def b(ctx: Context) -> str:
        """Notify after a"""
        contexts["b"] = ctx
        both_in.set()
        await asyncio.sleep(0.02)
        await ctx.info("b")
        return "b done"

    async def notify_from_hook(request: web.Request, response: web.StreamResponse) -> None:
        if isinstance(response, EventSourceResponse):
            for name, ctx in sorted(contexts.items()):
                await ctx.info(f"hook via {name}")
                await asyncio.gather(ctx.info(f"hook task via {name}"))

    app = build_mcp_app(mcp, path=TEST_PATH)
    app.on_response_prepare.append(notify_from_hook)
    async with TestClient(TestServer(app)) as http, asyncio.timeout(5.0):
        before = asyncio.all_tasks()
        response = await http.post(
            TEST_PATH,
            json=[tools_call("a", 1), tools_call("b", 2)],
            headers={**rpc_headers(None), "Connection": "close"},
        )
        messages = await response_messages(response)
        idle = await no_task_left(before)

    assert (response.status, sorted(messages, key=json.dumps), idle) == (
        HTTPStatus.OK,
        sorted(
            [log_message("a"), text_result(1, "a done"), log_message("b"), text_result(2, "b done")], key=json.dumps
        ),
        True,
    )
