"""Interoperability tests: the official ``mcp`` SDK client drives the server over real HTTP."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from http import HTTPStatus
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer
from mcp import Client
from mcp.types import LoggingMessageNotificationParams, TextContent, TextResourceContents
from pydantic import BaseModel

from aiohttp_mcp import AiohttpMCP, AppBuilder, InMemoryEventStore, get_current_context
from aiohttp_mcp.protocol.models import MCP_PROTOCOL_VERSION_HEADER

PATH = "/mcp"
USER_SCHEMA = {
    "properties": {"name": {"title": "Name", "type": "string"}, "age": {"title": "Age", "type": "integer"}},
    "required": ["name", "age"],
    "title": "User",
    "type": "object",
}
SERVER_MODES = [
    pytest.param(True, False, id="stateless-sse"),
    pytest.param(True, True, id="stateless-json"),
    pytest.param(False, False, id="stateful-sse"),
    pytest.param(False, True, id="stateful-json"),
]


class User(BaseModel):
    name: str
    age: int


def build_app_builder(*, stateless: bool, json_response: bool) -> AppBuilder:
    mcp = AiohttpMCP(event_store=None if stateless else InMemoryEventStore())

    @mcp.tool()
    async def add(a: int, b: int) -> int:
        """Add two numbers"""
        ctx = get_current_context()
        await ctx.info("adding")
        await ctx.report_progress(1, 2)
        return a + b

    @mcp.tool(title="Get user")
    async def get_user(name: str) -> User:
        """Get a user"""
        return User(name=name, age=30)

    @mcp.tool()
    async def broken_user() -> User:
        """Return a value that does not match the declared type"""
        return "not a user"  # type: ignore[return-value]

    @mcp.resource("config://{service}")
    async def config(service: str) -> str:
        """Service config"""
        return f"config for {service}"

    @mcp.prompt()
    async def greet(name: str) -> str:
        """Greet a user"""
        return f"Greet {name}"

    return AppBuilder(mcp=mcp, path=PATH, stateless=stateless, json_response=json_response)


async def wait_until_idle(app_builder: AppBuilder) -> bool:
    manager = app_builder._session_manager
    for _ in range(100):
        if not manager._tasks and not manager._server_instances:
            return True
        await asyncio.sleep(0.05)
    return False


@asynccontextmanager
async def run_server(app_builder: AppBuilder) -> AsyncIterator[str]:
    async with TestServer(app_builder.build()) as server:
        yield str(server.make_url(PATH))


@pytest.mark.parametrize(("stateless", "json_response"), SERVER_MODES)
@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_official_client_full_session(stateless: bool, json_response: bool, mode: str) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=json_response)

    async with run_server(app_builder) as url:
        async with Client(url, mode=mode) as client:
            tools = await client.list_tools()
            add_result = await client.call_tool("add", {"a": 1, "b": 2})
            user_result = await client.call_tool("get_user", {"name": "Ann"})
            broken_result = await client.call_tool("broken_user", {})
            resource = await client.read_resource("config://billing")
            templates = await client.list_resource_templates()
            prompts = await client.list_prompts()
            prompt = await client.get_prompt("greet", {"name": "Ann"})

            assert client.protocol_version == "2025-11-25"
            assert [(t.name, t.title, t.output_schema) for t in tools.tools] == [
                ("add", None, None),
                ("get_user", "Get user", USER_SCHEMA),
                ("broken_user", None, USER_SCHEMA),
            ]
            assert (add_result.content, add_result.structured_content, add_result.is_error) == (
                [TextContent(type="text", text="3")],
                None,
                False,
            )
            assert (user_result.content, user_result.structured_content, user_result.is_error) == (
                [TextContent(type="text", text='{"name":"Ann","age":30}')],
                {"name": "Ann", "age": 30},
                False,
            )
            assert (broken_result.is_error, broken_result.structured_content) == (True, None)
            assert [(str(c.uri), c.text) for c in resource.contents if isinstance(c, TextResourceContents)] == [
                ("config://billing", "config for billing")
            ]
            assert [t.uri_template for t in templates.resource_templates] == ["config://{service}"]
            assert [p.name for p in prompts.prompts] == ["greet"]
            assert [m.content for m in prompt.messages] == [TextContent(type="text", text="Greet Ann")]


@pytest.mark.parametrize("stateless", [True, False])
async def test_official_client_receives_tool_notifications_over_sse(stateless: bool) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=False)
    logs: list[Any] = []
    seen_progress: list[tuple[float, float | None]] = []

    async def on_log(params: LoggingMessageNotificationParams) -> None:
        logs.append(params.data)

    async def on_progress(progress: float, total: float | None, message: str | None) -> None:
        seen_progress.append((progress, total))

    async with run_server(app_builder) as url:
        async with Client(url, logging_callback=on_log) as client:
            await client.call_tool("add", {"a": 1, "b": 2}, progress_callback=on_progress)

    assert (logs, seen_progress) == (["adding"], [(1.0, 2.0)])


@pytest.mark.parametrize(("stateless", "json_response"), SERVER_MODES)
async def test_official_client_leaves_no_server_tasks_or_sessions(stateless: bool, json_response: bool) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=json_response)

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            await client.call_tool("add", {"a": 1, "b": 2})

        assert await wait_until_idle(app_builder)


def rpc_headers(protocol_version: str | None) -> dict[str, str]:
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if protocol_version is not None:
        headers[MCP_PROTOCOL_VERSION_HEADER] = protocol_version
    return headers


@pytest.mark.parametrize(
    ("protocol_version", "expected_tool"),
    [
        (None, {"name": "get_user", "description": "Get a user"}),
        ("2025-03-26", {"name": "get_user", "description": "Get a user"}),
        (
            "2025-06-18",
            {"name": "get_user", "title": "Get user", "description": "Get a user", "outputSchema": USER_SCHEMA},
        ),
        (
            "2025-11-25",
            {"name": "get_user", "title": "Get user", "description": "Get a user", "outputSchema": USER_SCHEMA},
        ),
    ],
)
async def test_stateless_response_shape_follows_protocol_version_header(
    protocol_version: str | None, expected_tool: dict[str, Any]
) -> None:
    app_builder = build_app_builder(stateless=True, json_response=True)

    async with TestClient(TestServer(app_builder.build())) as http:
        list_response = await http.post(
            PATH, json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"}, headers=rpc_headers(protocol_version)
        )
        call_response = await http.post(
            PATH,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "get_user", "arguments": {"name": "Ann"}},
            },
            headers=rpc_headers(protocol_version),
        )
        tool = (await list_response.json())["result"]["tools"][1]
        call_result = (await call_response.json())["result"]

    tool.pop("inputSchema")
    assert tool == expected_tool
    assert ("structuredContent" in call_result) == ("outputSchema" in expected_tool)


@pytest.mark.parametrize("stateless", [True, False])
async def test_unsupported_protocol_version_lists_supported_versions(stateless: bool) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=True)

    async with TestClient(TestServer(app_builder.build())) as http:
        response = await http.post(
            PATH,
            json={"jsonrpc": "2.0", "id": 1, "method": "server/discover"},
            headers=rpc_headers("2026-07-28"),
        )
        body = await response.json()
        idle = await wait_until_idle(app_builder)

    assert (response.status, body) == (
        HTTPStatus.BAD_REQUEST,
        {
            "jsonrpc": "2.0",
            "id": "server-error",
            "error": {
                "code": -32022,
                "message": (
                    "Bad Request: Unsupported protocol version: 2026-07-28. "
                    "Supported versions: 2025-11-25, 2025-06-18, 2025-03-26"
                ),
                "data": {"supported": ["2025-11-25", "2025-06-18", "2025-03-26"], "requested": "2026-07-28"},
            },
        },
    )
    assert idle
