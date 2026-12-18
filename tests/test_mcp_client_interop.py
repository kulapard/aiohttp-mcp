"""Interoperability tests: the official ``mcp`` SDK client drives the server over real HTTP."""

import asyncio
import datetime
import inspect
import json
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from http import HTTPStatus
from typing import Any
from unittest.mock import MagicMock

import pytest
from aiohttp import ClientResponse, web
from aiohttp.test_utils import TestClient, TestServer
from mcp import Client, MCPError
from mcp.types import (
    ContentBlock,
    DiscoverResult,
    LoggingMessageNotificationParams,
    PromptsCapability,
    ResourcesCapability,
    ServerCapabilities,
    TextContent,
    TextResourceContents,
    ToolsCapability,
)
from pydantic import BaseModel, Field, TypeAdapter

from aiohttp_mcp import AiohttpMCP, AppBuilder, InMemoryEventStore, build_mcp_app, get_current_context, setup_mcp_subapp
from aiohttp_mcp.protocol.messages import EventMessage, EventStore, SessionMessage
from aiohttp_mcp.protocol.models import (
    MCP_PROTOCOL_VERSION_HEADER,
    GetPromptResult,
    JSONRPCMessage,
    JSONRPCResponse,
    PromptMessage,
)
from aiohttp_mcp.protocol.models import TextContent as ServerTextContent
from aiohttp_mcp.streamable_http import GET_STREAM_KEY, StreamableHTTPServerTransport
from aiohttp_mcp.streamable_http_manager import DEFAULT_SESSION_IDLE_TIMEOUT, StreamableHTTPSessionManager

from .utils import (
    CONTENT_BLOCKS,
    MAYBE_COUNT_SCHEMA,
    NODE_SCHEMA,
    PATH,
    Node,
    add_content_block_tools,
    content_block_wire,
    initialize_session,
    rpc_headers,
    rpc_params,
    run_on_default_runner,
)

USER_SCHEMA = {
    "properties": {"name": {"title": "Name", "type": "string"}, "age": {"title": "Age", "type": "integer"}},
    "required": ["name", "age"],
    "title": "User",
    "type": "object",
}
SLOW_TOOL_STARTED = asyncio.Event()
SLOW_TOOL_RELEASE = asyncio.Event()
SERVER_MODES = [
    pytest.param(True, False, id="stateless-sse"),
    pytest.param(True, True, id="stateless-json"),
    pytest.param(False, False, id="stateful-sse"),
    pytest.param(False, True, id="stateful-json"),
]


class User(BaseModel):
    name: str
    age: int


class Aliased(BaseModel):
    value: int = Field(serialization_alias="wireValue")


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

    @mcp.tool()
    async def aliased() -> Aliased:
        """Serialise a field under another name"""
        return Aliased(value=1)

    @mcp.tool()
    async def mutated_user() -> User:
        """Return a model made invalid after construction"""
        user = User(name="Ann", age=30)
        user.age = "oops"  # type: ignore[assignment]
        return user

    @mcp.tool()
    async def holidays() -> dict[str, datetime.date]:
        """Return values that plain json cannot serialise"""
        return {"new_year": datetime.date(2027, 1, 1)}

    @mcp.tool()
    async def coerced() -> dict[str, int]:
        """Return a value the output type coerces"""
        return {"count": "3"}  # type: ignore[dict-item]

    @mcp.tool()
    async def slow() -> str:
        """Wait until released"""
        SLOW_TOOL_STARTED.set()
        await SLOW_TOOL_RELEASE.wait()
        return "done"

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
    for _ in range(40):
        if not manager._tasks and not manager._server_instances:
            return True
        await asyncio.sleep(0.05)
    return False


@asynccontextmanager
async def run_server(app_builder: AppBuilder) -> AsyncIterator[str]:
    async with TestServer(app_builder.build()) as server:
        yield str(server.make_url(PATH))


@pytest.mark.parametrize(
    ("mode", "stateless", "json_response", "expected_version"),
    [
        pytest.param("auto", True, False, "2026-07-28", id="auto-stateless-sse"),
        pytest.param("auto", True, True, "2026-07-28", id="auto-stateless-json"),
        # Stateful mode refuses 2026-07-28 and lists only legacy versions, so auto falls back to initialize
        pytest.param("auto", False, False, "2025-11-25", id="auto-stateful-sse"),
        pytest.param("auto", False, True, "2025-11-25", id="auto-stateful-json"),
        pytest.param("legacy", True, False, "2025-11-25", id="legacy-stateless-sse"),
        pytest.param("legacy", True, True, "2025-11-25", id="legacy-stateless-json"),
        pytest.param("legacy", False, False, "2025-11-25", id="legacy-stateful-sse"),
        pytest.param("legacy", False, True, "2025-11-25", id="legacy-stateful-json"),
    ],
)
async def test_official_client_full_session(
    mode: str, stateless: bool, json_response: bool, expected_version: str
) -> None:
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

            # 2026-07-28 gives a non-object return type a schema and structured content (issue #101)
            add_schema, add_structured = ({"type": "integer"}, 3) if expected_version == "2026-07-28" else (None, None)
            assert client.protocol_version == expected_version
            assert [(t.name, t.title, t.output_schema) for t in tools.tools[:3]] == [
                ("add", None, add_schema),
                ("get_user", "Get user", USER_SCHEMA),
                ("broken_user", None, USER_SCHEMA),
            ]
            assert (add_result.content, add_result.structured_content, add_result.is_error) == (
                [TextContent(type="text", text="3")],
                add_structured,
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


async def test_official_client_adopts_the_discover_result() -> None:
    mcp = AiohttpMCP(name="discover-server", instructions="Use the tools")
    app_builder = AppBuilder(mcp=mcp, path=PATH, stateless=True)

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            discover_result = client.session.discover_result

    assert discover_result == DiscoverResult(
        supported_versions=["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
        capabilities=ServerCapabilities(
            prompts=PromptsCapability(), resources=ResourcesCapability(), tools=ToolsCapability()
        ),
        instructions="Use the tools",
        ttl_ms=0,
        cache_scope="private",
        _meta={"io.modelcontextprotocol/serverInfo": {"name": "discover-server", "version": "1.0.0"}},
    )


@pytest.mark.parametrize("mode", ["auto", "legacy"])
@pytest.mark.parametrize("stateless", [True, False])
async def test_official_client_receives_tool_notifications_over_sse(stateless: bool, mode: str) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=False)
    logs: list[Any] = []
    seen_progress: list[tuple[float, float | None]] = []

    async def on_log(params: LoggingMessageNotificationParams) -> None:
        logs.append(params.data)

    async def on_progress(progress: float, total: float | None, message: str | None) -> None:
        seen_progress.append((progress, total))

    async with run_server(app_builder) as url:
        async with Client(url, mode=mode, logging_callback=on_log) as client:
            await client.call_tool("add", {"a": 1, "b": 2}, progress_callback=on_progress)

    assert (logs, seen_progress) == (["adding"], [(1.0, 2.0)])


@pytest.mark.parametrize("mode", ["auto", "legacy"])
@pytest.mark.parametrize(("stateless", "json_response"), SERVER_MODES)
async def test_official_client_leaves_no_server_tasks_or_sessions(
    stateless: bool, json_response: bool, mode: str
) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=json_response)

    async with run_server(app_builder) as url:
        async with Client(url, mode=mode) as client:
            await client.call_tool("add", {"a": 1, "b": 2})

        assert await wait_until_idle(app_builder)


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
        (
            "2026-07-28",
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
            PATH,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": rpc_params(protocol_version, {})},
            headers=rpc_headers(protocol_version),
        )
        call_response = await http.post(
            PATH,
            json={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": rpc_params(protocol_version, {"name": "get_user", "arguments": {"name": "Ann"}}),
            },
            headers=rpc_headers(protocol_version),
        )
        tool = (await list_response.json())["result"]["tools"][1]
        call_result = (await call_response.json())["result"]

    tool.pop("inputSchema")
    assert tool == expected_tool
    assert ("structuredContent" in call_result) == ("outputSchema" in expected_tool)


@pytest.mark.parametrize(
    ("stateless", "supported"),
    [
        pytest.param(True, ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"], id="stateless"),
        pytest.param(False, ["2025-11-25", "2025-06-18", "2025-03-26"], id="stateful"),
    ],
)
@pytest.mark.parametrize("method", ["server/discover", "initialize"])
async def test_unsupported_protocol_version_header_is_rejected(
    stateless: bool, supported: list[str], method: str
) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=True)

    async with TestClient(TestServer(app_builder.build())) as http:
        response = await http.post(
            PATH,
            json={"jsonrpc": "2.0", "id": 42, "method": method, "params": {"protocolVersion": "2025-11-25"}},
            headers=rpc_headers("2099-01-01"),
        )
        body = await response.json()
        idle = await wait_until_idle(app_builder)

    assert (response.status, body) == (
        HTTPStatus.BAD_REQUEST,
        {
            "jsonrpc": "2.0",
            "id": 42,
            "error": {
                "code": -32022,
                "message": (
                    f"Bad Request: Unsupported protocol version: 2099-01-01. Supported versions: {', '.join(supported)}"
                ),
                "data": {"supported": supported, "requested": "2099-01-01"},
            },
        },
    )
    assert "mcp-session-id" not in response.headers
    assert idle


async def call_tool_over_http(http: TestClient[Any, Any], name: str, protocol_version: str | None) -> dict[str, Any]:
    response = await http.post(
        PATH,
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": name, "arguments": {}}},
        headers=rpc_headers(protocol_version),
    )
    result: dict[str, Any] = (await response.json())["result"]
    return result


@pytest.mark.parametrize(
    ("tool", "expected"),
    [
        ("aliased", {"wireValue": 1}),
        ("holidays", {"new_year": "2027-01-01"}),
        ("coerced", {"count": 3}),
    ],
)
async def test_structured_content_and_text_come_from_one_serialisation(tool: str, expected: dict[str, Any]) -> None:
    app_builder = build_app_builder(stateless=True, json_response=True)

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            result = await client.call_tool(tool, {})

    text = [c.text for c in result.content if isinstance(c, TextContent)]
    assert (result.is_error, result.structured_content, [json.loads(t) for t in text]) == (False, expected, [expected])


@pytest.mark.parametrize(
    ("stateless", "code"),
    [
        pytest.param(True, -32602, id="stateless-2026-07-28"),
        pytest.param(False, -32002, id="stateful-2025-11-25"),
    ],
)
async def test_unknown_resource_error_code(stateless: bool, code: int) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=False)

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            with pytest.raises(MCPError) as error:
                await asyncio.wait_for(client.read_resource("missing://x"), 5)

    assert (error.value.code, error.value.error.data) == (code, {"uri": "missing://x"})


async def test_output_made_invalid_after_construction_is_a_tool_error() -> None:
    app_builder = build_app_builder(stateless=True, json_response=True)

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            result = await client.call_tool("mutated_user", {})

    assert (result.is_error, result.structured_content) == (True, None)


NODE = {"value": 1, "children": [{"value": 2, "children": []}]}
NODE_TEXT = '{"value":1,"children":[{"value":2,"children":[]}]}'


def build_structured_app_builder(*, stateless: bool, json_response: bool) -> AppBuilder:
    """Tools whose return types are not JSON objects: structured only at 2026-07-28 (issue #101)."""
    mcp = AiohttpMCP(event_store=None if stateless else InMemoryEventStore())

    @mcp.tool()
    async def count() -> int:
        return 3

    @mcp.tool()
    async def tags() -> list[str]:
        return ["a", "b"]

    @mcp.tool()
    async def maybe_count(n: int | None = None) -> int | None:
        return n

    @mcp.tool()
    async def tree() -> Node:
        return Node(value=1, children=[Node(value=2)])

    @mcp.tool()
    async def blocks() -> list[ServerTextContent]:
        return [ServerTextContent(text="hi")]

    @mcp.tool()
    async def wrong_count() -> int:
        return "many"  # type: ignore[return-value]

    return AppBuilder(mcp=mcp, path=PATH, stateless=stateless, json_response=json_response)


# Tool name, arguments, outputSchema at 2026-07-28, legacy text, 2026-07-28 text and structuredContent
STRUCTURED_CALLS: list[tuple[str, dict[str, Any], dict[str, Any] | None, list[str], list[str], dict[str, Any]]] = [
    ("count", {}, {"type": "integer"}, ["3"], ["3"], {"structuredContent": 3}),
    (
        "tags",
        {},
        {"items": {"type": "string"}, "type": "array"},
        ["a", "b"],
        ['["a","b"]'],
        {"structuredContent": ["a", "b"]},
    ),
    ("maybe_count", {}, MAYBE_COUNT_SCHEMA, ["None"], ["null"], {"structuredContent": None}),
    ("maybe_count", {"n": 3}, MAYBE_COUNT_SCHEMA, ["3"], ["3"], {"structuredContent": 3}),
    ("tree", {}, NODE_SCHEMA, [NODE_TEXT], [NODE_TEXT], {"structuredContent": NODE}),
    ("blocks", {}, None, ["hi"], ["hi"], {}),
]


@pytest.mark.parametrize("protocol_version", [None, "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
async def test_non_object_return_is_structured_over_http_only_at_2026_07_28(protocol_version: str | None) -> None:
    app = build_structured_app_builder(stateless=True, json_response=True).build()
    modern = protocol_version == "2026-07-28"

    async with TestClient(TestServer(app)) as http:
        list_response = await http.post(
            PATH,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": rpc_params(protocol_version, {})},
            headers=rpc_headers(protocol_version),
        )
        schemas = {t["name"]: t.get("outputSchema") for t in (await list_response.json())["result"]["tools"]}
        results = []
        for name, arguments, *_ in [*STRUCTURED_CALLS, ("wrong_count", {})]:
            call_response = await http.post(
                PATH,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": rpc_params(protocol_version, {"name": name, "arguments": arguments}),
                },
                headers=rpc_headers(protocol_version),
            )
            result = (await call_response.json())["result"]
            results.append({k: result[k] for k in ("content", "structuredContent", "isError") if k in result})

    def text(texts: list[str]) -> list[dict[str, str]]:
        return [{"type": "text", "text": t} for t in texts]

    expected_schemas = {name: schema if modern else None for name, _, schema, *_ in STRUCTURED_CALLS}
    expected = [
        {"content": text(modern_text), **structured, "isError": False}
        if modern
        else {"content": text(legacy_text), "isError": False}
        for _, _, _, legacy_text, modern_text, structured in STRUCTURED_CALLS
    ]
    wrong_count = results.pop()
    assert schemas == {**expected_schemas, "wrong_count": {"type": "integer"} if modern else None}
    assert results == expected
    if modern:
        assert wrong_count["isError"] is True
        assert wrong_count["content"][0]["text"].startswith("Tool output does not match its output schema:")
    else:
        assert wrong_count == {"content": text(["many"]), "isError": False}


@pytest.mark.parametrize(
    ("mode", "stateless", "json_response", "expected_version"),
    [
        pytest.param("auto", True, False, "2026-07-28", id="auto-stateless-sse"),
        pytest.param("auto", True, True, "2026-07-28", id="auto-stateless-json"),
        pytest.param("auto", False, False, "2025-11-25", id="auto-stateful-sse"),
        pytest.param("legacy", True, False, "2025-11-25", id="legacy-stateless-sse"),
    ],
)
async def test_official_client_accepts_structured_results_of_non_object_types(
    mode: str, stateless: bool, json_response: bool, expected_version: str
) -> None:
    app_builder = build_structured_app_builder(stateless=stateless, json_response=json_response)

    async with run_server(app_builder) as url:
        async with Client(url, mode=mode) as client:
            tools = await client.list_tools()
            results = [await client.call_tool(name, arguments) for name, arguments, *_ in STRUCTURED_CALLS]
            wrong_count = await client.call_tool("wrong_count", {})
            protocol_version = client.protocol_version

    modern = expected_version == "2026-07-28"
    schemas = {name: schema if modern else None for name, _, schema, *_ in STRUCTURED_CALLS}
    expected = [
        (
            [TextContent(type="text", text=t) for t in (modern_text if modern else legacy_text)],
            "structuredContent" in structured if modern else False,
            structured.get("structuredContent") if modern else None,
            False,
        )
        for _, _, _, legacy_text, modern_text, structured in STRUCTURED_CALLS
    ]
    assert protocol_version == expected_version
    assert {t.name: t.output_schema for t in tools.tools} == {**schemas, "wrong_count": schemas["count"]}
    assert [
        (r.content, "structured_content" in r.model_fields_set, r.structured_content, r.is_error) for r in results
    ] == expected
    assert (wrong_count.is_error, wrong_count.structured_content) == (modern, None)


def build_content_block_app() -> web.Application:
    mcp = AiohttpMCP()
    add_content_block_tools(mcp)
    return build_mcp_app(mcp, path=PATH, stateless=True, json_response=True)


@pytest.mark.parametrize("protocol_version", [None, "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
async def test_content_block_tool_returns_the_block_over_http(protocol_version: str | None) -> None:
    async with TestClient(TestServer(build_content_block_app())) as http:
        list_response = await http.post(
            PATH,
            json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": rpc_params(protocol_version, {})},
            headers=rpc_headers(protocol_version),
        )
        tools = (await list_response.json())["result"]["tools"]
        results = []
        for name in CONTENT_BLOCKS:
            call_response = await http.post(
                PATH,
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": rpc_params(protocol_version, {"name": name, "arguments": {}}),
                },
                headers=rpc_headers(protocol_version),
            )
            result = (await call_response.json())["result"]
            results.append((result["content"], result["isError"], "structuredContent" in result))

    assert [(t["name"], "outputSchema" in t) for t in tools] == [(name, False) for name in CONTENT_BLOCKS]
    assert results == [([content_block_wire(name, protocol_version)], False, False) for name in CONTENT_BLOCKS]


def build_resource_link_prompt_app() -> web.Application:
    mcp = AiohttpMCP()
    link, _ = CONTENT_BLOCKS["resource-link"]

    @mcp.prompt()
    async def notes() -> GetPromptResult:
        return GetPromptResult(
            description="Read the notes",
            messages=[
                PromptMessage(role="user", content=ServerTextContent(text="Summarize these notes")),
                PromptMessage(role="assistant", content=link),
            ],
        )

    return build_mcp_app(mcp, path=PATH, stateless=True, json_response=True)


@pytest.mark.parametrize("protocol_version", [None, "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
async def test_prompt_message_with_a_resource_link_over_http(protocol_version: str | None) -> None:
    async with TestClient(TestServer(build_resource_link_prompt_app())) as http:
        response = await http.post(
            PATH,
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "prompts/get",
                "params": rpc_params(protocol_version, {"name": "notes"}),
            },
            headers=rpc_headers(protocol_version),
        )
        result = (await response.json())["result"]

    assert {k: result[k] for k in ("description", "messages")} == {
        "description": "Read the notes",
        "messages": [
            {"role": "user", "content": {"type": "text", "text": "Summarize these notes"}},
            {"role": "assistant", "content": content_block_wire("resource-link", protocol_version)},
        ],
    }


@pytest.mark.parametrize(("mode", "expected_version"), [("auto", "2026-07-28"), ("legacy", "2025-11-25")])
async def test_official_client_receives_a_content_block_tool_result_as_the_block(
    mode: str, expected_version: str
) -> None:
    async with TestServer(build_content_block_app()) as server:
        async with Client(str(server.make_url(PATH)), mode=mode) as client:
            tools = await client.list_tools()
            results = [await client.call_tool(name, {}) for name in CONTENT_BLOCKS]
            protocol_version = client.protocol_version

    block_adapter: TypeAdapter[ContentBlock] = TypeAdapter(ContentBlock)
    assert protocol_version == expected_version
    assert [(t.name, t.output_schema) for t in tools.tools] == [(name, None) for name in CONTENT_BLOCKS]
    assert [(r.content, r.structured_content, r.is_error) for r in results] == [
        ([block_adapter.validate_python(wire)], None, False) for _, wire in CONTENT_BLOCKS.values()
    ]


async def test_client_without_output_schema_gets_plain_content_for_mismatched_output() -> None:
    app_builder = build_app_builder(stateless=True, json_response=True)

    async with TestClient(TestServer(app_builder.build())) as http:
        result = await call_tool_over_http(http, "broken_user", None)

    assert result == {"content": [{"type": "text", "text": "not a user"}], "isError": False}


async def test_stateless_standalone_get_is_not_allowed() -> None:
    app_builder = build_app_builder(stateless=True, json_response=False)

    async with TestClient(TestServer(app_builder.build())) as http:
        response = await http.get(PATH, headers={"Accept": "text/event-stream"})
        idle = await wait_until_idle(app_builder)

    assert (response.status, idle) == (HTTPStatus.METHOD_NOT_ALLOWED, True)


async def test_header_cannot_change_version_of_established_session() -> None:
    app_builder = build_app_builder(stateless=False, json_response=True)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-03-26")
        response = await http.post(
            PATH,
            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            headers={**rpc_headers("2025-11-25"), "mcp-session-id": session_id},
        )
        tool = (await response.json())["result"]["tools"][1]

    tool.pop("inputSchema")
    assert tool == {"name": "get_user", "description": "Get a user"}


async def test_delete_removes_session_while_a_tool_is_running() -> None:
    app_builder = build_app_builder(stateless=False, json_response=True)
    manager = app_builder._session_manager
    SLOW_TOOL_STARTED.clear()
    SLOW_TOOL_RELEASE.clear()

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        headers = {**rpc_headers("2025-11-25"), "mcp-session-id": session_id}
        call = asyncio.create_task(
            http.post(
                PATH,
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "slow", "arguments": {}}},
                headers=headers,
            )
        )
        await asyncio.wait_for(SLOW_TOOL_STARTED.wait(), 5)
        delete_response = await http.delete(PATH, headers=headers)
        sessions_after_delete = len(manager._server_instances)
        SLOW_TOOL_RELEASE.set()
        await asyncio.wait([call], timeout=5)
        idle = await wait_until_idle(app_builder)

    assert (delete_response.status, sessions_after_delete, idle) == (HTTPStatus.OK, 0, True)


@pytest.mark.parametrize("stateless", [True, False])
@pytest.mark.parametrize("cancel_during", ["startup", "handler"])
async def test_cancelled_request_leaves_no_server_task_or_session(
    stateless: bool, cancel_during: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    app_builder = build_app_builder(stateless=stateless, json_response=True)
    manager = app_builder._session_manager
    body_requested = asyncio.Event()
    server_starting = asyncio.Event()

    @asynccontextmanager
    async def blocked_connect(self: StreamableHTTPServerTransport) -> AsyncIterator[None]:
        server_starting.set()
        await asyncio.Event().wait()
        yield

    if cancel_during == "startup":
        monkeypatch.setattr(StreamableHTTPServerTransport, "connect", blocked_connect)

    async def blocked_body() -> str:
        body_requested.set()
        await asyncio.Event().wait()
        return ""

    request = MagicMock()
    request.method = "POST"
    request.headers = {"accept": "application/json, text/event-stream", "content-type": "application/json"}
    request.text = blocked_body

    async with manager.run():
        handler = asyncio.create_task(manager.handle_request(request))
        if cancel_during == "startup":
            await asyncio.wait_for(server_starting.wait(), 5)
        else:
            await asyncio.wait_for(body_requested.wait(), 5)
        handler.cancel()
        await asyncio.wait([handler])

        assert await wait_until_idle(app_builder)


CHATTY_REQUEST_ID = 2


class ResponseAwareEventStore(InMemoryEventStore):
    def __init__(self) -> None:
        super().__init__()
        self.response_stored = asyncio.Event()

    async def store_event(self, stream_id: str | int, message: JSONRPCMessage) -> str:
        event_id = await super().store_event(stream_id, message)
        if isinstance(message.root, JSONRPCResponse) and message.root.id == CHATTY_REQUEST_ID:
            self.response_stored.set()
        return event_id


class FailingReplayEventStore(InMemoryEventStore):
    async def replay_events_after(
        self, last_event_id: str, send_callback: Callable[[EventMessage], Awaitable[None]]
    ) -> str | None:
        raise RuntimeError("event store unavailable")


def build_replay_app_builder(
    event_store: EventStore | None, release: asyncio.Event, session_idle_timeout: float | None = None
) -> AppBuilder:
    mcp = AiohttpMCP(event_store=event_store)

    @mcp.tool()
    async def chatty() -> str:
        """Log, wait until released, log again"""
        ctx = get_current_context()
        await ctx.info("one")
        await release.wait()
        await ctx.info("two")
        await ctx.info("three")
        return "done"

    return AppBuilder(mcp=mcp, path=PATH, stateless=False, session_idle_timeout=session_idle_timeout)


def sse_headers(session_id: str, last_event_id: str | None = None) -> dict[str, str]:
    headers = {"Accept": "text/event-stream", MCP_PROTOCOL_VERSION_HEADER: "2025-11-25", "mcp-session-id": session_id}
    if last_event_id is not None:
        headers["last-event-id"] = last_event_id
    return headers


async def start_chatty_call(http: TestClient[Any, Any], session_id: str) -> tuple[ClientResponse, str, dict[str, Any]]:
    call = await http.post(
        PATH,
        json={
            "jsonrpc": "2.0",
            "id": CHATTY_REQUEST_ID,
            "method": "tools/call",
            "params": {"name": "chatty", "arguments": {}},
        },
        headers={**rpc_headers("2025-11-25"), "mcp-session-id": session_id},
    )
    first_event = await read_next_sse_event(call, 5)
    assert first_event is not None
    return call, *first_event


async def read_sse_event(response: ClientResponse) -> tuple[str, dict[str, Any]] | None:
    fields: dict[str, str] = {}
    async for raw_line in response.content:
        line = raw_line.decode().rstrip("\r\n")
        if not line:
            if "data" in fields:
                return fields.get("id", ""), json.loads(fields["data"])
            continue
        name, _, value = line.partition(":")
        fields[name] = value.removeprefix(" ")
    return None


async def read_next_sse_event(response: ClientResponse, timeout: float) -> tuple[str, dict[str, Any]] | None:
    try:
        return await asyncio.wait_for(read_sse_event(response), timeout)
    except TimeoutError:
        return None


async def wait_for_request_stream(app_builder: AppBuilder, stream_id: str) -> None:
    transport = next(iter(app_builder._session_manager._server_instances.values()))
    async with asyncio.timeout(5):
        while stream_id not in transport._request_streams:
            await asyncio.sleep(0.01)


async def wait_for_request_streams_closed(app_builder: AppBuilder) -> list[str | int]:
    transport = next(iter(app_builder._session_manager._server_instances.values()))
    for _ in range(40):
        if not transport._request_streams:
            break
        await asyncio.sleep(0.05)
    return list(transport._request_streams)


def log_notification(data: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": "info", "data": data}}


CHATTY_TAIL = [
    log_notification("two"),
    log_notification("three"),
    {"jsonrpc": "2.0", "id": 2, "result": {"content": [{"type": "text", "text": "done"}], "isError": False}},
]


async def test_reconnect_with_last_event_id_replays_missed_events() -> None:
    event_store = ResponseAwareEventStore()
    release = asyncio.Event()
    app_builder = build_replay_app_builder(event_store, release)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        call, first_id, first = await start_chatty_call(http, session_id)
        call.close()
        streams_after_drop = await wait_for_request_streams_closed(app_builder)
        release.set()
        await asyncio.wait_for(event_store.response_stored.wait(), 5)

        replay = await http.get(PATH, headers=sse_headers(session_id, first_id))
        replayed = [await read_next_sse_event(replay, 5) for _ in range(3)]
        rest_of_stream = await asyncio.wait_for(replay.content.read(), 5)
        replay.close()
        streams_left = await wait_for_request_streams_closed(app_builder)

    assert streams_after_drop == []
    assert (call.status, replay.status, first["params"]["data"], rest_of_stream) == (
        HTTPStatus.OK,
        HTTPStatus.OK,
        "one",
        b"",
    )
    assert [message for _, message in filter(None, replayed)] == CHATTY_TAIL
    assert len({first_id, *(event_id for event_id, _ in filter(None, replayed))}) == 4
    assert streams_left == []


async def test_official_client_in_auto_mode_resumes_a_dropped_stream() -> None:
    logs: list[Any] = []
    first_log_received = asyncio.Event()
    mcp = AiohttpMCP(event_store=InMemoryEventStore())

    @mcp.tool()
    async def dropped() -> str:
        """Log, drop the connection, log again"""
        ctx = get_current_context()
        assert ctx.request is not None and ctx.request.transport is not None
        await ctx.info("before the drop")
        await first_log_received.wait()
        ctx.request.transport.close()
        await ctx.info("after the drop")
        return "done"

    async def on_log(params: LoggingMessageNotificationParams) -> None:
        logs.append(params.data)
        first_log_received.set()

    async with run_on_default_runner(build_mcp_app(mcp, path=PATH, stateless=False), PATH) as url:
        async with Client(url, mode="auto", logging_callback=on_log) as client:
            result = await asyncio.wait_for(client.call_tool("dropped", {}), 10)
            version = client.protocol_version

    assert (version, logs) == ("2025-11-25", ["before the drop", "after the drop"])
    assert (result.is_error, result.content) == (False, [TextContent(type="text", text="done")])


async def test_resumed_stream_forwards_events_sent_after_reconnect() -> None:
    release = asyncio.Event()
    app_builder = build_replay_app_builder(InMemoryEventStore(), release)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        call, first_id, _ = await start_chatty_call(http, session_id)
        call.close()
        streams_after_drop = await wait_for_request_streams_closed(app_builder)

        resumed = await http.get(PATH, headers=sse_headers(session_id, first_id))
        await wait_for_request_stream(app_builder, "2")
        release.set()
        forwarded = [await read_next_sse_event(resumed, 5) for _ in range(3)]
        rest_of_stream = await asyncio.wait_for(resumed.content.read(), 5)
        resumed.close()
        streams_left = await wait_for_request_streams_closed(app_builder)

    assert (streams_after_drop, resumed.status, rest_of_stream, streams_left) == ([], HTTPStatus.OK, b"", [])
    assert [message for _, message in filter(None, forwarded)] == CHATTY_TAIL


async def test_resume_while_stream_is_open_leaves_original_stream_intact() -> None:
    release = asyncio.Event()
    app_builder = build_replay_app_builder(InMemoryEventStore(), release)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        call, first_id, _ = await start_chatty_call(http, session_id)

        resumed = await http.get(PATH, headers=sse_headers(session_id, first_id))
        resumed_body = await asyncio.wait_for(resumed.read(), 5)
        release.set()
        rest = [await read_next_sse_event(call, 5) for _ in range(3)]
        call.close()

    assert (resumed.status, resumed_body) == (HTTPStatus.OK, b"")
    assert [message for _, message in filter(None, rest)] == CHATTY_TAIL


async def test_resume_with_unknown_event_id_is_rejected() -> None:
    app_builder = build_replay_app_builder(InMemoryEventStore(), asyncio.Event())

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        resumed = await http.get(PATH, headers=sse_headers(session_id, "unknown"))
        body = await asyncio.wait_for(resumed.json(), 5)
        streams_left = await wait_for_request_streams_closed(app_builder)

    assert (resumed.status, body, streams_left) == (
        HTTPStatus.BAD_REQUEST,
        {
            "jsonrpc": "2.0",
            "id": "server-error",
            "error": {"code": -32600, "message": "Bad Request: Unknown Last-Event-ID"},
        },
        [],
    )


def replay_error(message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": "server-error", "error": {"code": -32603, "message": message}}


async def test_resume_returns_500_when_event_store_fails() -> None:
    app_builder = build_replay_app_builder(FailingReplayEventStore(), asyncio.Event())

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        resumed = await http.get(PATH, headers=sse_headers(session_id, "unknown"))
        body = await asyncio.wait_for(resumed.json(), 5)
        streams_left = await wait_for_request_streams_closed(app_builder)

    assert (resumed.status, body, streams_left) == (
        HTTPStatus.INTERNAL_SERVER_ERROR,
        replay_error("Error replaying events: event store unavailable"),
        [],
    )


async def test_resume_returns_500_when_sse_response_cannot_start(monkeypatch: pytest.MonkeyPatch) -> None:
    def broken_sse_response(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("cannot start stream")

    release = asyncio.Event()
    app_builder = build_replay_app_builder(InMemoryEventStore(), release)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        call, first_id, _ = await start_chatty_call(http, session_id)
        call.close()
        streams_after_drop = await wait_for_request_streams_closed(app_builder)
        monkeypatch.setattr("aiohttp_mcp.streamable_http.sse_response", broken_sse_response)
        resumed = await http.get(PATH, headers=sse_headers(session_id, first_id))
        body = await asyncio.wait_for(resumed.json(), 5)
        streams_left = await wait_for_request_streams_closed(app_builder)
        release.set()

    assert (streams_after_drop, resumed.status, body, streams_left) == (
        [],
        HTTPStatus.INTERNAL_SERVER_ERROR,
        replay_error("Error replaying events: cannot start stream"),
        [],
    )


async def test_standalone_stream_can_reopen_after_resumed_stream_disconnects() -> None:
    app_builder = build_replay_app_builder(InMemoryEventStore(), asyncio.Event())

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        transport = app_builder._session_manager._server_instances[session_id]
        notification = JSONRPCMessage.model_validate({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})

        standalone = await http.get(PATH, headers=sse_headers(session_id))
        await wait_for_request_stream(app_builder, GET_STREAM_KEY)
        assert transport._write_stream is not None
        await transport._write_stream.send(SessionMessage(notification))
        pushed = await read_next_sse_event(standalone, 5)
        assert pushed is not None
        standalone.close()
        await wait_for_request_streams_closed(app_builder)

        resumed = await http.get(PATH, headers=sse_headers(session_id, pushed[0]))
        nothing_missed = await read_next_sse_event(resumed, 0.2)
        resumed.close()
        await wait_for_request_streams_closed(app_builder)

        reopened = await http.get(PATH, headers=sse_headers(session_id))
        reopened.close()

    assert (resumed.status, nothing_missed, reopened.status) == (HTTPStatus.OK, None, HTTPStatus.OK)


async def test_replay_does_not_include_another_sessions_events() -> None:
    release = asyncio.Event()
    app_builder = build_replay_app_builder(InMemoryEventStore(), release)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_a = await initialize_session(http, "2025-11-25")
        session_b = await initialize_session(http, "2025-11-25")
        call_a, first_a, _ = await start_chatty_call(http, session_a)
        call_a.close()
        call_b, _, _ = await start_chatty_call(http, session_b)

        resumed_a = await http.get(PATH, headers=sse_headers(session_a, first_a))
        transport_a = app_builder._session_manager._server_instances[session_a]
        async with asyncio.timeout(5):
            while "2" not in transport_a._request_streams:
                await asyncio.sleep(0.01)
        release.set()
        received_a = [await read_next_sse_event(resumed_a, 5) for _ in range(3)]
        extra_a = await read_next_sse_event(resumed_a, 0.2)
        rest_b = [await read_next_sse_event(call_b, 5) for _ in range(3)]
        resumed_a.close()
        call_b.close()

    assert [message for _, message in filter(None, received_a)] == CHATTY_TAIL
    assert extra_a is None
    assert [message for _, message in filter(None, rest_b)] == CHATTY_TAIL


async def test_resume_with_another_sessions_event_id_is_rejected() -> None:
    release = asyncio.Event()
    app_builder = build_replay_app_builder(InMemoryEventStore(), release)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_a = await initialize_session(http, "2025-11-25")
        session_b = await initialize_session(http, "2025-11-25")
        call_b, first_b, _ = await start_chatty_call(http, session_b)
        release.set()
        rest_b = [await read_next_sse_event(call_b, 5) for _ in range(3)]
        call_b.close()

        resumed = await http.get(PATH, headers=sse_headers(session_a, first_b))
        body = await asyncio.wait_for(resumed.read(), 5)

    assert [message for _, message in filter(None, rest_b)] == CHATTY_TAIL
    assert (resumed.status, json.loads(body)) == (
        HTTPStatus.BAD_REQUEST,
        {
            "jsonrpc": "2.0",
            "id": "server-error",
            "error": {"code": -32600, "message": "Bad Request: Unknown Last-Event-ID"},
        },
    )


@pytest.mark.parametrize("with_event_store", [True, False])
async def test_response_for_dropped_request_stream_is_not_sent_on_standalone_stream(with_event_store: bool) -> None:
    event_store = ResponseAwareEventStore() if with_event_store else None
    release = asyncio.Event()
    app_builder = build_replay_app_builder(event_store, release)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        standalone = await http.get(PATH, headers=sse_headers(session_id))
        await wait_for_request_stream(app_builder, GET_STREAM_KEY)
        call, _, _ = await start_chatty_call(http, session_id)
        call.close()
        transport = app_builder._session_manager._server_instances[session_id]
        async with asyncio.timeout(5):
            while "2" in transport._request_streams:
                await asyncio.sleep(0.01)
        release.set()
        if event_store is not None:
            await asyncio.wait_for(event_store.response_stored.wait(), 5)
        on_standalone = await read_next_sse_event(standalone, 0.5)
        standalone.close()

    assert on_standalone is None


IDLE_TIMEOUT = 0.5
LONGER_THAN_IDLE_TIMEOUT = 1.0


async def list_tools_status(http: TestClient[Any, Any], session_id: str) -> int:
    response = await http.post(
        PATH,
        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
        headers={**rpc_headers("2025-11-25"), "mcp-session-id": session_id},
    )
    await asyncio.wait_for(response.read(), 5)
    return response.status


async def test_idle_session_is_removed() -> None:
    app_builder = build_replay_app_builder(None, asyncio.Event(), session_idle_timeout=IDLE_TIMEOUT)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        await asyncio.sleep(LONGER_THAN_IDLE_TIMEOUT)
        status = await list_tools_status(http, session_id)
        idle = await wait_until_idle(app_builder)

    assert (status, idle) == (HTTPStatus.NOT_FOUND, True)


async def test_requests_keep_session_alive() -> None:
    app_builder = build_replay_app_builder(None, asyncio.Event(), session_idle_timeout=IDLE_TIMEOUT)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        statuses = []
        for _ in range(3):
            await asyncio.sleep(IDLE_TIMEOUT / 2)
            statuses.append(await list_tools_status(http, session_id))
        await asyncio.sleep(LONGER_THAN_IDLE_TIMEOUT)
        statuses.append(await list_tools_status(http, session_id))

    assert statuses == [HTTPStatus.OK, HTTPStatus.OK, HTTPStatus.OK, HTTPStatus.NOT_FOUND]


async def test_open_standalone_stream_keeps_session_alive() -> None:
    app_builder = build_replay_app_builder(None, asyncio.Event(), session_idle_timeout=IDLE_TIMEOUT)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        standalone = await http.get(PATH, headers=sse_headers(session_id))
        await wait_for_request_stream(app_builder, GET_STREAM_KEY)
        await asyncio.sleep(LONGER_THAN_IDLE_TIMEOUT)
        status_while_open = await list_tools_status(http, session_id)
        standalone.close()
        await wait_for_request_streams_closed(app_builder)
        await asyncio.sleep(LONGER_THAN_IDLE_TIMEOUT)
        status_after_close = await list_tools_status(http, session_id)

    assert (status_while_open, status_after_close) == (HTTPStatus.OK, HTTPStatus.NOT_FOUND)


async def test_request_in_flight_keeps_session_alive() -> None:
    release = asyncio.Event()
    app_builder = build_replay_app_builder(None, release, session_idle_timeout=IDLE_TIMEOUT)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        call, _, _ = await start_chatty_call(http, session_id)
        await asyncio.sleep(LONGER_THAN_IDLE_TIMEOUT)
        release.set()
        rest = [await read_next_sse_event(call, 5) for _ in range(3)]
        call.close()
        status = await list_tools_status(http, session_id)

    assert ([message for _, message in filter(None, rest)], status) == (CHATTY_TAIL, HTTPStatus.OK)


async def test_sessions_never_expire_with_idle_timeout_none() -> None:
    app_builder = build_replay_app_builder(None, asyncio.Event(), session_idle_timeout=None)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        await asyncio.sleep(LONGER_THAN_IDLE_TIMEOUT)
        status = await list_tools_status(http, session_id)

    assert status == HTTPStatus.OK


async def test_dropped_request_does_not_keep_session_alive() -> None:
    release = asyncio.Event()
    app_builder = build_replay_app_builder(None, release, session_idle_timeout=IDLE_TIMEOUT)

    async with TestClient(TestServer(app_builder.build())) as http:
        session_id = await initialize_session(http, "2025-11-25")
        call, _, _ = await start_chatty_call(http, session_id)
        call.close()
        await asyncio.sleep(LONGER_THAN_IDLE_TIMEOUT)
        status = await list_tools_status(http, session_id)
        release.set()
        idle = await wait_until_idle(app_builder)

    assert (status, idle) == (HTTPStatus.NOT_FOUND, True)


@pytest.mark.parametrize("entry_point", ["AppBuilder", "build_mcp_app", "setup_mcp_subapp"])
@pytest.mark.parametrize("session_idle_timeout", [0, -1, float("inf"), float("nan")])
def test_invalid_session_idle_timeout_is_rejected(entry_point: str, session_idle_timeout: float) -> None:
    mcp = AiohttpMCP()
    build: Callable[[], object] = {
        "AppBuilder": lambda: AppBuilder(mcp=mcp, stateless=False, session_idle_timeout=session_idle_timeout),
        "build_mcp_app": lambda: build_mcp_app(mcp, stateless=False, session_idle_timeout=session_idle_timeout),
        "setup_mcp_subapp": lambda: setup_mcp_subapp(
            web.Application(), mcp, stateless=False, session_idle_timeout=session_idle_timeout
        ),
    }[entry_point]
    with pytest.raises(ValueError, match="session_idle_timeout must be a positive, finite number of seconds"):
        build()


@pytest.mark.parametrize("json_response", [False, True])
async def test_official_client_keeps_its_session_alive(json_response: bool) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    async def add(a: int, b: int) -> int:
        """Add two numbers"""
        return a + b

    app_builder = AppBuilder(
        mcp=mcp, path=PATH, stateless=False, json_response=json_response, session_idle_timeout=IDLE_TIMEOUT
    )

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            await client.call_tool("add", {"a": 1, "b": 2})
            await asyncio.sleep(LONGER_THAN_IDLE_TIMEOUT)
            result = await asyncio.wait_for(client.call_tool("add", {"a": 2, "b": 2}), 5)

    assert [c.text for c in result.content if isinstance(c, TextContent)] == ["4"]


@pytest.mark.parametrize("entry_point", [AppBuilder, build_mcp_app, setup_mcp_subapp, StreamableHTTPSessionManager])
def test_session_idle_timeout_defaults_to_30_minutes(entry_point: Callable[..., object]) -> None:
    default = inspect.signature(entry_point).parameters["session_idle_timeout"].default

    assert default == DEFAULT_SESSION_IDLE_TIMEOUT == 1800
