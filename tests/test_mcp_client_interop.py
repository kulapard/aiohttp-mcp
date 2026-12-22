"""Interoperability tests: the official ``mcp`` SDK client drives the server over real HTTP."""

import asyncio
import datetime
import json
import math
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from http import HTTPStatus
from typing import Any
from unittest.mock import MagicMock

import pytest
from aiohttp import ClientSession, web
from aiohttp.test_utils import TestClient, TestServer
from mcp import Client, MCPError
from mcp.types import (
    ContentBlock,
    DiscoverResult,
    LoggingCapability,
    LoggingLevel,
    LoggingMessageNotificationParams,
    PromptReference,
    PromptsCapability,
    ResourcesCapability,
    ServerCapabilities,
    TextContent,
    TextResourceContents,
    ToolsCapability,
)
from multidict import CIMultiDict
from pydantic import BaseModel, ConfigDict, Field, TypeAdapter

from aiohttp_mcp import AiohttpMCP, AppBuilder, Context, build_mcp_app, get_current_context
from aiohttp_mcp.protocol.models import Content, GetPromptResult, PromptMessage
from aiohttp_mcp.protocol.models import TextContent as ServerTextContent

from .utils import (
    CONTENT_BLOCKS,
    MAYBE_COUNT_SCHEMA,
    NODE_SCHEMA,
    PATH,
    Node,
    add_content_block_tools,
    content_block_wire,
    no_task_left,
    response_messages,
    rpc_headers,
    rpc_params,
)

USER_SCHEMA = {
    "properties": {"name": {"title": "Name", "type": "string"}, "age": {"title": "Age", "type": "integer"}},
    "required": ["name", "age"],
    "title": "User",
    "type": "object",
}
RESPONSE_MODES = [pytest.param(False, id="sse"), pytest.param(True, id="json")]


class User(BaseModel):
    name: str
    age: int


class Aliased(BaseModel):
    value: int = Field(serialization_alias="wireValue")


def build_app_builder(*, json_response: bool) -> AppBuilder:
    mcp = AiohttpMCP()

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

    @mcp.resource("config://{service}")
    async def config(service: str) -> str:
        """Service config"""
        return f"config for {service}"

    @mcp.prompt()
    async def greet(name: str) -> str:
        """Greet a user"""
        return f"Greet {name}"

    return AppBuilder(mcp=mcp, path=PATH, json_response=json_response)


@asynccontextmanager
async def run_server(app_builder: AppBuilder) -> AsyncIterator[str]:
    async with TestServer(app_builder.build()) as server:
        yield str(server.make_url(PATH))


@pytest.mark.parametrize(
    ("mode", "json_response", "expected_version"),
    [
        pytest.param("auto", False, "2026-07-28", id="auto-sse"),
        pytest.param("auto", True, "2026-07-28", id="auto-json"),
        pytest.param("legacy", False, "2025-11-25", id="legacy-sse"),
        pytest.param("legacy", True, "2025-11-25", id="legacy-json"),
    ],
)
async def test_official_client_full_session(mode: str, json_response: bool, expected_version: str) -> None:
    app_builder = build_app_builder(json_response=json_response)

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
    app_builder = AppBuilder(mcp=mcp, path=PATH)

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            discover_result = client.session.discover_result

    assert discover_result == DiscoverResult(
        supported_versions=["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
        capabilities=ServerCapabilities(
            logging=LoggingCapability(),
            prompts=PromptsCapability(),
            resources=ResourcesCapability(),
            tools=ToolsCapability(),
        ),
        instructions="Use the tools",
        ttl_ms=0,
        cache_scope="private",
        _meta={"io.modelcontextprotocol/serverInfo": {"name": "discover-server", "version": "1.0.0"}},
    )


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_official_client_receives_tool_notifications_over_sse(mode: str) -> None:
    app_builder = build_app_builder(json_response=False)
    logs: list[Any] = []
    seen_progress: list[tuple[float, float | None]] = []

    async def on_log(params: LoggingMessageNotificationParams) -> None:
        logs.append(params.data)

    async def on_progress(progress: float, total: float | None, message: str | None) -> None:
        seen_progress.append((progress, total))

    async with run_server(app_builder) as url:
        async with Client(url, mode=mode, logging_callback=on_log, log_level="info") as client:
            await client.call_tool("add", {"a": 1, "b": 2}, progress_callback=on_progress)

    assert (logs, seen_progress) == (["adding"], [(1.0, 2.0)])


# The client warns that 2026-07-28 deprecates Logging; the library keeps it (#175)
@pytest.mark.filterwarnings("ignore:The logging capability is deprecated")
async def test_official_legacy_client_sets_a_log_level_that_no_later_request_keeps() -> None:
    logs: list[Any] = []

    async def on_log(params: LoggingMessageNotificationParams) -> None:
        logs.append(params.data)

    async with run_server(build_app_builder(json_response=False)) as url:
        async with Client(url, mode="legacy", logging_callback=on_log) as client:
            await client.set_logging_level("error")
            # Without sessions the level changes nothing: the next request still gets its info message
            await client.call_tool("add", {"a": 1, "b": 2})

    assert logs == ["adding"]


@pytest.mark.parametrize(
    ("log_level", "expected"),
    [(None, []), ("debug", ["debug", "info", "warning"]), ("warning", ["warning"])],
)
async def test_official_client_gets_log_messages_at_the_level_it_asks_for(
    log_level: LoggingLevel | None, expected: list[str]
) -> None:
    """2026-07-28, Logging, Per-request log level: no messages without io.modelcontextprotocol/logLevel in _meta,
    and with it only those at or above that level."""
    mcp = AiohttpMCP()

    @mcp.tool()
    async def chatty() -> str:
        ctx = get_current_context()
        await ctx.debug("debug")
        await ctx.info("info")
        await ctx.warning("warning")
        return "done"

    logs: list[Any] = []

    async def on_log(params: LoggingMessageNotificationParams) -> None:
        logs.append(params.data)

    async with run_server(AppBuilder(mcp=mcp, path=PATH)) as url:
        async with Client(url, logging_callback=on_log, log_level=log_level) as client:
            result = await client.call_tool("chatty", {})

    assert (result.is_error, logs) == (False, expected)


@pytest.mark.parametrize("mode", ["auto", "legacy"])
@pytest.mark.parametrize("json_response", RESPONSE_MODES)
async def test_official_client_leaves_no_server_tasks(json_response: bool, mode: str) -> None:
    app_builder = build_app_builder(json_response=json_response)
    before = asyncio.all_tasks()

    async with run_server(app_builder) as url:
        async with Client(url, mode=mode) as client:
            await client.call_tool("add", {"a": 1, "b": 2})

        # While the server still runs: a leak that shutdown would clean up still piles up until then
        assert await no_task_left(before)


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
async def test_response_shape_follows_protocol_version_header(
    protocol_version: str | None, expected_tool: dict[str, Any]
) -> None:
    app_builder = build_app_builder(json_response=True)

    async with TestClient(TestServer(app_builder.build())) as http:
        list_tools = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": rpc_params(protocol_version, {})}
        list_response = await http.post(PATH, json=list_tools, headers=rpc_headers(protocol_version, list_tools))
        call = {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": rpc_params(protocol_version, {"name": "get_user", "arguments": {"name": "Ann"}}),
        }
        call_response = await http.post(PATH, json=call, headers=rpc_headers(protocol_version, call))
        tool = (await list_response.json())["result"]["tools"][1]
        call_result = (await call_response.json())["result"]

    tool.pop("inputSchema")
    assert tool == expected_tool
    assert ("structuredContent" in call_result) == ("outputSchema" in expected_tool)


@pytest.mark.parametrize("method", ["server/discover", "initialize"])
async def test_unsupported_protocol_version_header_is_rejected(method: str) -> None:
    supported = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"]
    app_builder = build_app_builder(json_response=True)

    before = asyncio.all_tasks()

    async with run_server(app_builder) as url:
        async with ClientSession() as http:
            response = await http.post(
                url,
                json={"jsonrpc": "2.0", "id": 42, "method": method, "params": {"protocolVersion": "2025-11-25"}},
                headers=rpc_headers("2099-01-01"),
            )
            body = await response.json()
        idle = await no_task_left(before)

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
    app_builder = build_app_builder(json_response=True)

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            result = await client.call_tool(tool, {})

    text = [c.text for c in result.content if isinstance(c, TextContent)]
    assert (result.is_error, result.structured_content, [json.loads(t) for t in text]) == (False, expected, [expected])


@pytest.mark.parametrize(
    ("mode", "code"),
    [
        pytest.param("auto", -32602, id="2026-07-28"),
        pytest.param("legacy", -32002, id="2025-11-25"),
    ],
)
async def test_unknown_resource_error_code(mode: str, code: int) -> None:
    app_builder = build_app_builder(json_response=False)

    async with run_server(app_builder) as url:
        async with Client(url, mode=mode) as client:
            with pytest.raises(MCPError) as error:
                await asyncio.wait_for(client.read_resource("missing://x"), 5)

    assert (error.value.code, error.value.error.data) == (code, {"uri": "missing://x"})


@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_official_client_gets_method_not_found_from_the_body(mode: str, json_response: bool) -> None:
    """At 2026-07-28 the error comes with 404, at legacy versions with 200: the client reads it from the body either
    way, not the bare "Not Found" it falls back to for a 404 without a JSON-RPC error."""
    async with run_server(build_app_builder(json_response=json_response)) as url:
        async with Client(url, mode=mode) as client:
            with pytest.raises(MCPError) as error:
                await asyncio.wait_for(client.complete(PromptReference(name="p"), {"name": "a", "value": ""}), 5)

    assert (error.value.code, error.value.error.message) == (-32601, "Method not found: completion/complete")


async def test_official_client_mcp_name_is_decoded() -> None:
    """2026-07-28, Streamable HTTP, Value Encoding: a client sends a name that is not plain ASCII as
    ``=?base64?...?=``, and "servers **MUST** decode an encoded `Mcp-Name` [...] before comparing it"."""
    mcp = AiohttpMCP()

    @mcp.tool(name="погода")
    async def weather() -> str:
        return "sunny"

    @mcp.resource("notes://мой-файл")
    async def notes() -> str:
        return "notes"

    async with run_server(AppBuilder(mcp=mcp, path=PATH)) as url, Client(url) as client:
        version = client.protocol_version
        result = await client.call_tool("погода", {})
        resource = await client.read_resource("notes://мой-файл")

    assert version == "2026-07-28"
    assert (result.content, result.is_error) == ([TextContent(type="text", text="sunny")], False)
    assert [c.text for c in resource.contents if isinstance(c, TextResourceContents)] == ["notes"]


async def test_output_made_invalid_after_construction_is_a_tool_error() -> None:
    app_builder = build_app_builder(json_response=True)

    async with run_server(app_builder) as url:
        async with Client(url) as client:
            result = await client.call_tool("mutated_user", {})

    assert (result.is_error, result.structured_content) == (True, None)


NODE = {"value": 1, "children": [{"value": 2, "children": []}]}
NODE_TEXT = '{"value":1,"children":[{"value":2,"children":[]}]}'


def build_structured_app_builder(*, json_response: bool) -> AppBuilder:
    """Tools whose return types are not JSON objects: structured only at 2026-07-28 (issue #101)."""
    mcp = AiohttpMCP()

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

    return AppBuilder(mcp=mcp, path=PATH, json_response=json_response)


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
    app = build_structured_app_builder(json_response=True).build()
    modern = protocol_version == "2026-07-28"

    async with TestClient(TestServer(app)) as http:
        list_tools = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": rpc_params(protocol_version, {})}
        list_response = await http.post(PATH, json=list_tools, headers=rpc_headers(protocol_version, list_tools))
        schemas = {t["name"]: t.get("outputSchema") for t in (await list_response.json())["result"]["tools"]}
        results = []
        for name, arguments, *_ in [*STRUCTURED_CALLS, ("wrong_count", {})]:
            call = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": rpc_params(protocol_version, {"name": name, "arguments": arguments}),
            }
            call_response = await http.post(PATH, json=call, headers=rpc_headers(protocol_version, call))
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
    ("mode", "json_response", "expected_version"),
    [
        pytest.param("auto", False, "2026-07-28", id="auto-sse"),
        pytest.param("auto", True, "2026-07-28", id="auto-json"),
        pytest.param("legacy", False, "2025-11-25", id="legacy-sse"),
    ],
)
async def test_official_client_accepts_structured_results_of_non_object_types(
    mode: str, json_response: bool, expected_version: str
) -> None:
    app_builder = build_structured_app_builder(json_response=json_response)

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
    return build_mcp_app(mcp, path=PATH, json_response=True)


@pytest.mark.parametrize("protocol_version", [None, "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
async def test_content_block_tool_returns_the_block_over_http(protocol_version: str | None) -> None:
    async with TestClient(TestServer(build_content_block_app())) as http:
        list_tools = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": rpc_params(protocol_version, {})}
        list_response = await http.post(PATH, json=list_tools, headers=rpc_headers(protocol_version, list_tools))
        tools = (await list_response.json())["result"]["tools"]
        results = []
        for name in CONTENT_BLOCKS:
            call = {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": rpc_params(protocol_version, {"name": name, "arguments": {}}),
            }
            call_response = await http.post(PATH, json=call, headers=rpc_headers(protocol_version, call))
            result = (await call_response.json())["result"]
            results.append((result["content"], result["isError"], "structuredContent" in result))

    assert [(t["name"], "outputSchema" in t) for t in tools] == [(name, False) for name in CONTENT_BLOCKS]
    assert results == [([content_block_wire(name, protocol_version)], False, False) for name in CONTENT_BLOCKS]


def build_resource_link_app(json_response: bool) -> web.Application:
    mcp = AiohttpMCP()
    link, _ = CONTENT_BLOCKS["resource-link"]

    @mcp.tool()
    async def notes_link(ctx: Context) -> Content:
        # A log message opens the SSE stream at a legacy version in SSE mode, so the result goes out as an event
        await ctx.info("linking the notes")
        return link

    @mcp.prompt()
    async def notes() -> GetPromptResult:
        return GetPromptResult(
            description="Read the notes",
            messages=[
                PromptMessage(role="user", content=ServerTextContent(text="Summarize these notes")),
                PromptMessage(role="assistant", content=link),
            ],
        )

    return build_mcp_app(mcp, path=PATH, json_response=json_response)


@pytest.mark.parametrize("json_response", [False, True])
@pytest.mark.parametrize("protocol_version", [None, "2026-07-28"])
async def test_resource_link_over_http(protocol_version: str | None, json_response: bool) -> None:
    async with TestClient(TestServer(build_resource_link_app(json_response))) as http:
        results = []
        calls: list[tuple[str, dict[str, Any]]] = [
            ("tools/call", {"name": "notes_link", "arguments": {}}),
            ("prompts/get", {"name": "notes"}),
        ]
        for method, params in calls:
            message = {"jsonrpc": "2.0", "id": 1, "method": method, "params": rpc_params(protocol_version, params)}
            response = await http.post(PATH, json=message, headers=rpc_headers(protocol_version, message))
            results.append((response.content_type, (await response_messages(response))[-1]["result"]))

    wire = content_block_wire("resource-link", protocol_version)
    stream = "text/event-stream" if protocol_version is None and not json_response else "application/json"
    (tool_type, tool_result), (prompt_type, prompt_result) = results
    assert (tool_type, tool_result["content"]) == (stream, [wire])
    assert (prompt_type, prompt_result["messages"]) == (
        "application/json",
        [
            {"role": "user", "content": {"type": "text", "text": "Summarize these notes"}},
            {"role": "assistant", "content": wire},
        ],
    )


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
    app_builder = build_app_builder(json_response=True)

    async with TestClient(TestServer(app_builder.build())) as http:
        result = await call_tool_over_http(http, "broken_user", None)

    assert result == {"content": [{"type": "text", "text": "not a user"}], "isError": False}


async def test_standalone_get_is_not_allowed() -> None:
    app_builder = build_app_builder(json_response=False)

    before = asyncio.all_tasks()

    async with run_server(app_builder) as url:
        async with ClientSession() as http:
            response = await http.get(url, headers={"Accept": "text/event-stream"})
        idle = await no_task_left(before)

    assert (response.status, idle) == (HTTPStatus.METHOD_NOT_ALLOWED, True)


async def test_cancelled_request_leaves_no_task() -> None:
    app_builder = build_app_builder(json_response=True)
    body_requested = asyncio.Event()

    async def blocked_body() -> bytes:
        body_requested.set()
        await asyncio.Event().wait()
        return b""

    request = MagicMock()
    request.method = "POST"
    # No Origin: past the Origin check
    request.headers = CIMultiDict({"accept": "application/json, text/event-stream", "content-type": "application/json"})
    request.read = blocked_body

    before = asyncio.all_tasks()
    handler = asyncio.create_task(app_builder.streamable_http_handler(request))
    await asyncio.wait_for(body_requested.wait(), 5)
    handler.cancel()
    await asyncio.wait([handler])

    assert await no_task_left(before)


async def test_official_client_gets_a_tool_error_for_a_non_finite_float() -> None:
    """Issue #158: the client used to reject ``"structuredContent": null`` against ``{"type": "number"}``."""
    mcp = AiohttpMCP()

    @mcp.tool()
    async def ratio() -> float:
        return math.nan

    async with run_server(AppBuilder(mcp=mcp, path=PATH)) as url, Client(url) as client:
        version = client.protocol_version
        result = await client.call_tool("ratio", {})

    assert (version, result.is_error, result.structured_content) == ("2026-07-28", True, None)


class CheckedCount(BaseModel):
    model_config = ConfigDict(validate_assignment=True)
    n: int = Field(gt=0)


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_official_client_gets_a_tool_error_for_a_refused_assignment(mode: str) -> None:
    """Issue #160: validate_assignment refuses a change that breaks a constraint inside the tool."""
    mcp = AiohttpMCP()

    @mcp.tool()
    async def count() -> CheckedCount:
        x = CheckedCount(n=1)
        x.n = -1
        return x

    async with run_server(AppBuilder(mcp=mcp, path=PATH)) as url, Client(url, mode=mode) as client:
        result = await client.call_tool("count", {})

    assert (result.is_error, result.structured_content) == (True, None)
