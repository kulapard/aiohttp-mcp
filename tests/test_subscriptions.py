"""subscriptions/listen at 2026-07-28: a subscription carries only its acknowledgement until notifications exist (#189).

2026-07-28, Basic, Patterns, Subscriptions.
"""

import asyncio
import json
from collections.abc import Awaitable, Callable
from http import HTTPStatus
from typing import Any
from unittest.mock import ANY

import pytest
from aiohttp import ClientResponse, ClientSession, web
from aiohttp.test_utils import TestClient, TestServer
from aiohttp_sse import EventSourceResponse

from aiohttp_mcp import (
    AiohttpMCP,
    AppBuilder,
    build_mcp_app,
    setup_mcp_subapp,
    streamable_http,
    streamable_http_manager,
)
from aiohttp_mcp.protocol.models import INVALID_PARAMS, METHOD_NOT_FOUND, SERVER_INFO_META_KEY

from .utils import no_task_left, rpc_headers, rpc_params, run_on_default_runner

PATH = "/mcp"
MODERN = "2026-07-28"
# Spelled out, not imported: the test pins the key the spec names
SUBSCRIPTION_ID_META_KEY = "io.modelcontextprotocol/subscriptionId"


@pytest.fixture(autouse=True)
def check_often(monkeypatch: pytest.MonkeyPatch) -> None:
    """Check that the client is still there often enough that a test does not wait for it."""
    monkeypatch.setattr(streamable_http_manager, "CONNECTION_CHECK_INTERVAL", 0.05)


class FastPings(EventSourceResponse):
    """Pings often enough that a test sees them without waiting aiohttp-sse's default 15 s."""

    def __init__(self, **kwargs: Any) -> None:
        super().__init__(ping_interval=0.05, **kwargs)


def listen(request_id: int | str, notifications: Any, protocol_version: str = MODERN) -> dict[str, Any]:
    params = {} if notifications is None else {"notifications": notifications}
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "method": "subscriptions/listen",
        "params": rpc_params(protocol_version, params),
    }


def listen_post(request_id: int | str, notifications: Any, protocol_version: str = MODERN) -> dict[str, Any]:
    """The JSON body and headers of a POST of ``subscriptions/listen``."""
    message = listen(request_id, notifications, protocol_version)
    return {"json": message, "headers": rpc_headers(protocol_version, message)}


async def next_event(response: ClientResponse) -> dict[str, Any]:
    """The data of the next SSE event, skipping comments such as pings."""
    data: list[str] = []
    while True:
        line = (await response.content.readline()).decode()
        assert line, "the stream ended"
        line = line.rstrip("\r\n")
        if line.startswith("data: "):
            data.append(line.removeprefix("data: "))
        elif not line and data:
            return json.loads("\n".join(data))  # type: ignore[no-any-return]


@pytest.mark.parametrize("request_id", [7, "sub-1"])
@pytest.mark.parametrize("json_response", [False, True])
async def test_acknowledgement_comes_first_and_carries_the_request_id(
    request_id: int | str, json_response: bool
) -> None:
    """Subscriptions, Acknowledgment: the server MUST send notifications/subscriptions/acknowledged as the first
    message, with the subscription ID (the request's JSON-RPC id) in _meta. Notification types the server does
    not support are omitted: it supports none yet, so a filter that asks for list changes is acknowledged as {}.

    A subscription is always an SSE stream, also with json_response=True.
    """
    app = build_mcp_app(AiohttpMCP(), path=PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(
            PATH, **listen_post(request_id, {"toolsListChanged": True, "resourceSubscriptions": ["file:///a"]})
        )
        assert (response.status, response.content_type) == (HTTPStatus.OK, "text/event-stream")
        assert await next_event(response) == {
            "jsonrpc": "2.0",
            "method": "notifications/subscriptions/acknowledged",
            "params": {"_meta": {SUBSCRIPTION_ID_META_KEY: request_id}, "notifications": {}},
        }
        response.close()


async def test_stream_stays_open_with_pings_until_the_client_closes_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """Subscriptions, Cancellation: on HTTP the client ends a subscription by closing the SSE stream. Until then the
    stream stays open, and aiohttp-sse's pings keep it alive (Streamable HTTP: servers are encouraged to emit an SSE
    comment line as a keep-alive on the subscriptions/listen stream). The close cancels the subscription as any
    2026-07-28 request (Streamable HTTP, Cancellation): the handler ends at the next connection check and leaves no
    task behind.

    Runs on aiohttp's default runner, where only the connection check notices the close: TestServer cancels the
    handler on disconnect, which hides that path.
    """
    handled = asyncio.Event()

    @web.middleware
    async def mark_handled(
        request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
    ) -> web.StreamResponse:
        try:
            return await handler(request)
        finally:
            handled.set()

    monkeypatch.setattr(streamable_http, "EventSourceResponse", FastPings)
    builder = AppBuilder(mcp=AiohttpMCP(), path=PATH)
    app = builder.build()
    app.middlewares.append(mark_handled)
    async with run_on_default_runner(app, PATH) as url, ClientSession() as session:
        before = asyncio.all_tasks()
        response = await session.post(url, **listen_post(1, {}))
        await next_event(response)
        async with asyncio.timeout(5.0):
            assert await response.content.readline() == b": ping\r\n"
            assert await response.content.readline() == b"\r\n"
            assert await response.content.readline() == b": ping\r\n"
        assert not handled.is_set()

        response.close()
        async with asyncio.timeout(5.0):
            await handled.wait()
        assert await no_task_left(before)
        assert open_subscriptions(builder) == 0
        # The manager cancelled the request: it keeps no record of that either
        manager = builder._session_manager
        assert (manager._running, manager._cancelled) == ({}, set())


def open_subscriptions(builder: AppBuilder) -> int:
    """How many subscriptions ``builder`` remembers: none once they have ended (ADR 0003)."""
    return len(builder._session_manager._subscriptions)


async def start(app: web.Application, shutdown_timeout: float = 10.0) -> tuple[web.AppRunner, str]:
    runner = web.AppRunner(app, shutdown_timeout=shutdown_timeout)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    host, port = runner.addresses[0][:2]
    return runner, f"http://{host}:{port}{PATH}"


def completion(request_id: int | str) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "_meta": {
                SUBSCRIPTION_ID_META_KEY: request_id,
                SERVER_INFO_META_KEY: {"name": "aiohttp-mcp", "version": "1.0.0"},
            },
            "resultType": "complete",
        },
    }


async def test_shutdown_ends_every_subscription_and_leaves_no_task() -> None:
    """Shutdown alone, with the server still listening, ends each subscription with its completion result, and
    nothing of them stays: no task and no remembered stream (ADR 0003)."""
    builder = AppBuilder(mcp=AiohttpMCP(), path=PATH)
    runner, url = await start(builder.build())
    try:
        before = asyncio.all_tasks()
        async with ClientSession() as session:
            responses = [await session.post(url, **listen_post(request_id, {})) for request_id in range(3)]
            for response in responses:
                await next_event(response)
            assert open_subscriptions(builder) == 3

            async with asyncio.timeout(5.0):
                await runner.shutdown()
                for request_id, response in enumerate(responses):
                    assert await next_event(response) == completion(request_id)
                    assert await response.content.read() == b""
        # The client's keep-alive connections are closed now: their aiohttp handler tasks end with them
        assert await no_task_left(before)
        assert open_subscriptions(builder) == 0
    finally:
        await runner.cleanup()


async def test_shutting_down_one_app_leaves_the_subscriptions_of_another_open() -> None:
    """Two applications built from one AppBuilder: each one's shutdown ends only its own subscriptions."""
    builder = AppBuilder(mcp=AiohttpMCP(), path=PATH)
    runner_a, url_a = await start(builder.build())
    runner_b, url_b = await start(builder.build())
    try:
        async with ClientSession() as session:
            on_a = await session.post(url_a, **listen_post("a", {}))
            on_b = await session.post(url_b, **listen_post("b", {}))
            await next_event(on_a)
            await next_event(on_b)

            async with asyncio.timeout(5.0):
                await runner_a.cleanup()
                assert await next_event(on_a) == completion("a")
            assert open_subscriptions(builder) == 1

            async with asyncio.timeout(5.0):
                await runner_b.cleanup()
                assert await next_event(on_b) == completion("b")
    finally:
        await runner_a.cleanup()
        await runner_b.cleanup()


@pytest.mark.parametrize("in_subapp", [False, True], ids=["own-route", "route-in-subapp"])
async def test_app_with_its_own_handler_ends_subscriptions_with_end_requests_on_shutdown(in_subapp: bool) -> None:
    """An application that routes to streamable_http_handler from its own handler, as in the authentication
    pattern, calls AppBuilder.end_requests_on_shutdown: its shutdown then ends each subscription with its
    completion result instead of waiting for aiohttp's shutdown timeout.

    With the handler routed in a sub-application and the hook on the parent, the request's ``request.app`` is the
    sub-application: the hook still ends it, since the parent is one of the applications the request went through.
    """
    builder = AppBuilder(mcp=AiohttpMCP(), path=PATH)

    async def authenticated_handler(request: web.Request) -> web.StreamResponse:
        return await builder.streamable_http_handler(request)

    app = web.Application()
    if in_subapp:
        subapp = web.Application()
        subapp.router.add_route("*", "", authenticated_handler)
        app.add_subapp(PATH, subapp)
    else:
        app.router.add_route("*", PATH, authenticated_handler)
    builder.end_requests_on_shutdown(app)
    runner, url = await start(app, shutdown_timeout=30.0)
    try:
        async with ClientSession() as session:
            response = await session.post(url, **listen_post(5, {}))
            await next_event(response)
            async with asyncio.timeout(5.0):
                await runner.cleanup()
                assert await next_event(response) == completion(5)
    finally:
        await runner.cleanup()


def app_builder_app(mcp: AiohttpMCP) -> web.Application:
    return AppBuilder(mcp=mcp, path=PATH).build()


def subapp_by_hand_app(mcp: AiohttpMCP) -> web.Application:
    """A sub-application mounted by hand: its hooks are on the sub-application only, which a request reaches
    second in ``request.match_info.apps``."""
    app = web.Application()
    app.add_subapp(PATH, build_mcp_app(mcp, is_subapp=True))
    return app


def subapp_app(mcp: AiohttpMCP) -> web.Application:
    app = web.Application()
    setup_mcp_subapp(app, mcp, prefix=PATH)
    return app


@pytest.mark.parametrize(
    "make_app",
    [app_builder_app, lambda mcp: build_mcp_app(mcp, path=PATH), subapp_app, subapp_by_hand_app],
    ids=["AppBuilder", "build_mcp_app", "setup_mcp_subapp", "subapp-by-hand"],
)
@pytest.mark.parametrize("request_id", [7, "sub-1"])
async def test_shutdown_ends_the_subscription_with_its_completion_result(
    make_app: Callable[[AiohttpMCP], web.Application], request_id: int | str
) -> None:
    """Subscriptions, Graceful Closure: when the server ends a subscription on its own initiative (for example,
    during shutdown), it SHOULD respond to the subscriptions/listen request with a completion result before
    closing the stream; the result carries the subscription ID in _meta.

    Shutdown does not wait for aiohttp's shutdown timeout, which would cancel the handler instead.
    """
    runner = web.AppRunner(make_app(AiohttpMCP()), shutdown_timeout=10.0)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    host, port = runner.addresses[0][:2]
    async with ClientSession() as session:
        response = await session.post(f"http://{host}:{port}{PATH}", **listen_post(request_id, {}))
        await next_event(response)

        async with asyncio.timeout(5.0):
            cleanup = asyncio.create_task(runner.cleanup())
            completion = await next_event(response)
            rest = await response.content.read()
            await cleanup

    assert completion == {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
            "_meta": {
                SUBSCRIPTION_ID_META_KEY: request_id,
                SERVER_INFO_META_KEY: {"name": "aiohttp-mcp", "version": "1.0.0"},
            },
            "resultType": "complete",
        },
    }
    assert rest == b""


@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize("notifications", [None, [], "all", True], ids=["missing", "list", "string", "bool"])
async def test_listen_without_a_notifications_object_gets_invalid_params(
    notifications: Any, json_response: bool
) -> None:
    """The spec names no error for a request without a filter; -32602 is this project's choice (#181)."""
    app = build_mcp_app(AiohttpMCP(), path=PATH, json_response=json_response)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(PATH, **listen_post(3, notifications))
        body = await response.json()

    assert (response.status, body["id"], body["error"]["code"]) == (HTTPStatus.OK, 3, INVALID_PARAMS)


@pytest.mark.parametrize("protocol_version", ["2025-11-25", "2025-06-18", "2025-03-26"])
async def test_listen_is_unknown_at_legacy_versions(protocol_version: str) -> None:
    app = build_mcp_app(AiohttpMCP(), path=PATH, json_response=True)
    async with TestClient(TestServer(app)) as http:
        response = await http.post(PATH, **listen_post(3, {}, protocol_version))
        body = await response.json()

    assert body == {"jsonrpc": "2.0", "id": 3, "error": {"code": METHOD_NOT_FOUND, "message": ANY}}
