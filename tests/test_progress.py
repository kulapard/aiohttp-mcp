"""Progress notifications over HTTP follow the request's params._meta.progressToken (issue #125)."""

import json
from http import HTTPStatus
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from aiohttp_mcp import AiohttpMCP, build_mcp_app, get_current_context

from .utils import PATH, request_meta, rpc_headers

TOOL_RESULT = {"content": [{"type": "text", "text": "done"}], "isError": False}
SERVER_INFO_META = {"io.modelcontextprotocol/serverInfo": {"name": "test-server", "version": "1.0.0"}}


def build_app() -> web.Application:
    mcp = AiohttpMCP(name="test-server")

    @mcp.tool()
    async def work() -> str:
        """Report half of the work done"""
        await get_current_context().report_progress(1, 2)
        return "done"

    return build_mcp_app(mcp, path=PATH)


async def call_work(meta: dict[str, Any] | None, protocol_version: str) -> tuple[int, list[dict[str, Any]]]:
    params: dict[str, Any] = {"name": "work", "arguments": {}}
    if meta is not None:
        params["_meta"] = meta
    async with TestClient(TestServer(build_app())) as http:
        response = await http.post(
            PATH,
            json={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params},
            headers=rpc_headers(protocol_version),
        )
        lines = (await response.text()).splitlines()
    return response.status, [json.loads(line.removeprefix("data:")) for line in lines if line.startswith("data:")]


def progress(token: str | int) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {"progressToken": token, "progress": 1, "total": 2},
    }


@pytest.mark.parametrize("token", ["tok-abc", 0])
async def test_progress_carries_the_request_token(token: str | int) -> None:
    response = await call_work({"progressToken": token}, "2025-11-25")

    assert response == (
        HTTPStatus.OK,
        [progress(token), {"jsonrpc": "2.0", "id": 7, "result": TOOL_RESULT}],
    )


async def test_progress_carries_the_request_token_at_2026_07_28() -> None:
    meta = {**request_meta("2026-07-28")["_meta"], "progressToken": "tok-abc"}

    response = await call_work(meta, "2026-07-28")

    assert response == (
        HTTPStatus.OK,
        [
            progress("tok-abc"),
            {
                "jsonrpc": "2.0",
                "id": 7,
                "result": {**TOOL_RESULT, "_meta": SERVER_INFO_META, "resultType": "complete"},
            },
        ],
    )


@pytest.mark.parametrize("meta", [pytest.param(None, id="no-meta"), pytest.param({"progressToken": True}, id="bool")])
async def test_no_progress_without_a_token(meta: dict[str, Any] | None) -> None:
    response = await call_work(meta, "2025-11-25")

    assert response == (HTTPStatus.OK, [{"jsonrpc": "2.0", "id": 7, "result": TOOL_RESULT}])
