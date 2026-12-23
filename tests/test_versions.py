"""Tests for version-specific protocol serialization.

Verifies that responses to older MCP clients exclude fields
that didn't exist in their protocol version.
"""

from collections.abc import Awaitable, Callable
from typing import Annotated, Any

import pytest
from pydantic import AnyUrl

from aiohttp_mcp.protocol.models import (
    DEFAULT_SERVED_VERSION,
    LEGACY_PROTOCOL_VERSIONS,
    Annotations,
    Content,
    GetPromptResult,
    Icon,
    Implementation,
    Prompt,
    PromptArgument,
    PromptMessage,
    Resource,
    ResourceTemplate,
    TextContent,
    Tool,
    ToolAnnotations,
    ToolExecution,
)
from aiohttp_mcp.protocol.registry import Registry
from aiohttp_mcp.protocol.server import MCPServer
from aiohttp_mcp.protocol.versions import dump_for_version

from .utils import (
    CONTENT_BLOCKS,
    MAYBE_COUNT_SCHEMA,
    NODE_SCHEMA,
    Node,
    content_block_tool,
    content_block_wire,
    request_result,
)

ALL_VERSIONS = ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"]

INPUT_SCHEMA = {"type": "object", "properties": {"x": {"type": "string"}}}
OUTPUT_SCHEMA = {"type": "object", "properties": {"y": {"type": "number"}}}
ICON = Icon(src="https://example.com/icon.png")

# What every 2026-07-28 result of a server with the default name and version carries on top of the legacy one
MODERN_FIELDS: dict[str, Any] = {
    "resultType": "complete",
    "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "aiohttp-mcp", "version": "1.0.0"}},
}


def served(result: dict[str, Any], version: str) -> dict[str, Any]:
    """The legacy ``result`` as a client at ``version`` gets it, for a method without cache hints."""
    return {**result, **MODERN_FIELDS} if version == "2026-07-28" else result


# ---------------------------------------------------------------------------
# Fixtures: models with all fields populated
# ---------------------------------------------------------------------------


@pytest.fixture
def full_tool() -> Tool:
    return Tool(
        name="test_tool",
        title="Test Tool",
        description="A test tool",
        inputSchema=INPUT_SCHEMA,
        outputSchema=OUTPUT_SCHEMA,
        icons=[ICON],
        annotations=ToolAnnotations(readOnlyHint=True),
        execution=ToolExecution(taskSupport="optional"),
    )


@pytest.fixture
def full_implementation() -> Implementation:
    return Implementation(
        name="test-server",
        title="Test Server",
        version="1.0.0",
        websiteUrl="https://example.com",
        icons=[ICON],
    )


@pytest.fixture
def full_resource() -> Resource:
    return Resource(
        name="test_resource",
        title="Test Resource",
        uri=AnyUrl("file:///test"),
        description="A test resource",
        mimeType="text/plain",
        size=42,
        icons=[ICON],
        annotations=Annotations(audience=["user"]),
    )


@pytest.fixture
def full_resource_template() -> ResourceTemplate:
    return ResourceTemplate(
        name="test_template",
        title="Test Template",
        uriTemplate="file:///{path}",
        description="A test template",
        mimeType="text/plain",
        icons=[ICON],
        annotations=Annotations(audience=["assistant"]),
    )


@pytest.fixture
def full_prompt() -> Prompt:
    return Prompt(
        name="test_prompt",
        title="Test Prompt",
        description="A test prompt",
        arguments=[PromptArgument(name="arg1", required=True)],
        icons=[ICON],
    )


# ---------------------------------------------------------------------------
# Tool version tests
# ---------------------------------------------------------------------------


class TestToolVersions:
    def test_2025_03_26(self, full_tool: Tool) -> None:
        assert dump_for_version(full_tool, "2025-03-26") == {
            "name": "test_tool",
            "description": "A test tool",
            "inputSchema": INPUT_SCHEMA,
            "annotations": {"readOnlyHint": True},
        }

    def test_2025_06_18(self, full_tool: Tool) -> None:
        assert dump_for_version(full_tool, "2025-06-18") == {
            "name": "test_tool",
            "title": "Test Tool",
            "description": "A test tool",
            "inputSchema": INPUT_SCHEMA,
            "outputSchema": OUTPUT_SCHEMA,
            "annotations": {"readOnlyHint": True},
        }

    def test_2025_11_25(self, full_tool: Tool) -> None:
        assert dump_for_version(full_tool, "2025-11-25") == {
            "name": "test_tool",
            "title": "Test Tool",
            "description": "A test tool",
            "inputSchema": INPUT_SCHEMA,
            "outputSchema": OUTPUT_SCHEMA,
            "icons": [{"src": "https://example.com/icon.png"}],
            "annotations": {"readOnlyHint": True},
            "execution": {"taskSupport": "optional"},
        }

    def test_minimal_tool_all_versions(self) -> None:
        tool = Tool(name="minimal", inputSchema={"type": "object"})
        for version in ALL_VERSIONS:
            result = dump_for_version(tool, version)
            assert result["name"] == "minimal"
            assert result["inputSchema"] == {"type": "object"}


# ---------------------------------------------------------------------------
# Implementation version tests
# ---------------------------------------------------------------------------


class TestImplementationVersions:
    def test_2025_03_26(self, full_implementation: Implementation) -> None:
        assert dump_for_version(full_implementation, "2025-03-26") == {
            "name": "test-server",
            "version": "1.0.0",
        }

    def test_2025_06_18(self, full_implementation: Implementation) -> None:
        assert dump_for_version(full_implementation, "2025-06-18") == {
            "name": "test-server",
            "title": "Test Server",
            "version": "1.0.0",
            "websiteUrl": "https://example.com",
        }

    def test_2025_11_25(self, full_implementation: Implementation) -> None:
        assert dump_for_version(full_implementation, "2025-11-25") == {
            "name": "test-server",
            "title": "Test Server",
            "version": "1.0.0",
            "websiteUrl": "https://example.com",
            "icons": [{"src": "https://example.com/icon.png"}],
        }


# ---------------------------------------------------------------------------
# Resource version tests
# ---------------------------------------------------------------------------


class TestResourceVersions:
    def test_2025_03_26(self, full_resource: Resource) -> None:
        assert dump_for_version(full_resource, "2025-03-26") == {
            "name": "test_resource",
            "uri": "file:///test",
            "description": "A test resource",
            "mimeType": "text/plain",
            "size": 42,
            "annotations": {"audience": ["user"]},
        }

    def test_2025_06_18(self, full_resource: Resource) -> None:
        assert dump_for_version(full_resource, "2025-06-18") == {
            "name": "test_resource",
            "title": "Test Resource",
            "uri": "file:///test",
            "description": "A test resource",
            "mimeType": "text/plain",
            "size": 42,
            "annotations": {"audience": ["user"]},
        }

    def test_2025_11_25(self, full_resource: Resource) -> None:
        assert dump_for_version(full_resource, "2025-11-25") == {
            "name": "test_resource",
            "title": "Test Resource",
            "uri": "file:///test",
            "description": "A test resource",
            "mimeType": "text/plain",
            "size": 42,
            "icons": [{"src": "https://example.com/icon.png"}],
            "annotations": {"audience": ["user"]},
        }


# ---------------------------------------------------------------------------
# ResourceTemplate version tests
# ---------------------------------------------------------------------------


class TestResourceTemplateVersions:
    def test_2025_03_26(self, full_resource_template: ResourceTemplate) -> None:
        assert dump_for_version(full_resource_template, "2025-03-26") == {
            "name": "test_template",
            "uriTemplate": "file:///{path}",
            "description": "A test template",
            "mimeType": "text/plain",
            "annotations": {"audience": ["assistant"]},
        }

    def test_2025_06_18(self, full_resource_template: ResourceTemplate) -> None:
        assert dump_for_version(full_resource_template, "2025-06-18") == {
            "name": "test_template",
            "title": "Test Template",
            "uriTemplate": "file:///{path}",
            "description": "A test template",
            "mimeType": "text/plain",
            "annotations": {"audience": ["assistant"]},
        }

    def test_2025_11_25(self, full_resource_template: ResourceTemplate) -> None:
        assert dump_for_version(full_resource_template, "2025-11-25") == {
            "name": "test_template",
            "title": "Test Template",
            "uriTemplate": "file:///{path}",
            "description": "A test template",
            "mimeType": "text/plain",
            "icons": [{"src": "https://example.com/icon.png"}],
            "annotations": {"audience": ["assistant"]},
        }


# ---------------------------------------------------------------------------
# Prompt version tests
# ---------------------------------------------------------------------------


class TestPromptVersions:
    def test_2025_03_26(self, full_prompt: Prompt) -> None:
        assert dump_for_version(full_prompt, "2025-03-26") == {
            "name": "test_prompt",
            "description": "A test prompt",
            "arguments": [{"name": "arg1", "required": True}],
        }

    def test_2025_06_18(self, full_prompt: Prompt) -> None:
        assert dump_for_version(full_prompt, "2025-06-18") == {
            "name": "test_prompt",
            "title": "Test Prompt",
            "description": "A test prompt",
            "arguments": [{"name": "arg1", "required": True}],
        }

    def test_2025_11_25(self, full_prompt: Prompt) -> None:
        assert dump_for_version(full_prompt, "2025-11-25") == {
            "name": "test_prompt",
            "title": "Test Prompt",
            "description": "A test prompt",
            "arguments": [{"name": "arg1", "required": True}],
            "icons": [{"src": "https://example.com/icon.png"}],
        }


# ---------------------------------------------------------------------------
# Models without version-specific handling (passthrough)
# ---------------------------------------------------------------------------


class TestPassthroughModels:
    def test_text_content_unchanged(self) -> None:
        content = TextContent(text="hello")
        for version in ALL_VERSIONS:
            assert dump_for_version(content, version) == {"type": "text", "text": "hello"}


# ---------------------------------------------------------------------------
# Tools that return a content block (issue #144)
# ---------------------------------------------------------------------------


@pytest.fixture
def content_block_server() -> MCPServer:
    registry = Registry()
    for name, (block, _) in CONTENT_BLOCKS.items():
        registry.register_tool(content_block_tool(block), name=name)
    return MCPServer(registry=registry)


@pytest.mark.parametrize("version", ALL_VERSIONS)
async def test_content_block_tools_have_no_output_schema(content_block_server: MCPServer, version: str) -> None:
    result = await request_result(content_block_server, "tools/list", {}, version)

    assert [(t["name"], "outputSchema" in t) for t in result["tools"]] == [(name, False) for name in CONTENT_BLOCKS]


@pytest.mark.parametrize("version", ALL_VERSIONS)
@pytest.mark.parametrize("name", list(CONTENT_BLOCKS))
async def test_content_block_tool_returns_the_block_as_content(
    content_block_server: MCPServer, name: str, version: str
) -> None:
    result = await request_result(content_block_server, "tools/call", {"name": name, "arguments": {}}, version)

    assert result == served({"content": [content_block_wire(name, version)], "isError": False}, version)


@pytest.mark.parametrize("version", ALL_VERSIONS)
async def test_resource_link_in_a_list_keeps_its_position(version: str) -> None:
    async def blocks() -> list[Content]:
        return [CONTENT_BLOCKS[name][0] for name in ("text", "resource-link", "image")]

    registry = Registry()
    registry.register_tool(blocks)
    server = MCPServer(registry=registry)

    result = await request_result(server, "tools/call", {"name": "blocks", "arguments": {}}, version)

    assert result["content"] == [content_block_wire(name, version) for name in ("text", "resource-link", "image")]


@pytest.mark.parametrize("version", ALL_VERSIONS)
async def test_prompt_message_with_a_resource_link(version: str) -> None:
    link, _ = CONTENT_BLOCKS["resource-link"]
    prompt = GetPromptResult(
        description="Read the notes",
        messages=[
            PromptMessage(role="user", content=TextContent(text="Summarize these notes")),
            PromptMessage(role="assistant", content=link),
        ],
    )

    async def notes() -> GetPromptResult:
        return prompt

    registry = Registry()
    registry.register_prompt(notes)
    server = MCPServer(registry=registry)

    result = await request_result(server, "prompts/get", {"name": "notes"}, version)

    expected = {
        "description": "Read the notes",
        "messages": [
            {"role": "user", "content": {"type": "text", "text": "Summarize these notes"}},
            {"role": "assistant", "content": content_block_wire("resource-link", version)},
        ],
    }
    assert result == served(expected, version)
    assert prompt.messages[1].content is link


@pytest.mark.parametrize("version", ALL_VERSIONS)
async def test_annotated_content_block_tool_returns_the_block_as_content(version: str) -> None:
    async def block() -> Annotated[TextContent, "note"]:
        return TextContent(text="hi")

    registry = Registry()
    registry.register_tool(block)
    server = MCPServer(registry=registry)

    tools = await request_result(server, "tools/list", {}, version)
    result = await request_result(server, "tools/call", {"name": "block", "arguments": {}}, version)

    assert "outputSchema" not in tools["tools"][0]
    assert result == served({"content": [{"type": "text", "text": "hi"}], "isError": False}, version)


# ---------------------------------------------------------------------------
# Structured results for any return type at 2026-07-28 (issue #101)
# ---------------------------------------------------------------------------


async def maybe_count() -> int | None:
    return None


async def count() -> int:
    return 3


async def tags() -> list[str]:
    return ["a", "b"]


async def tree() -> Node:
    return Node(value=1)


# Tool, outputSchema at 2026-07-28, the text at every version, and structuredContent at 2026-07-28
NON_OBJECT_TOOLS = [
    pytest.param(maybe_count, MAYBE_COUNT_SCHEMA, "null", None, id="none"),
    pytest.param(count, {"type": "integer"}, "3", 3, id="int"),
    pytest.param(tags, {"items": {"type": "string"}, "type": "array"}, '["a","b"]', ["a", "b"], id="list"),
    pytest.param(
        tree,
        NODE_SCHEMA,
        '{"value":1,"children":[]}',
        {"value": 1, "children": []},
        id="recursive-model",
    ),
]


@pytest.mark.parametrize("version", ALL_VERSIONS)
@pytest.mark.parametrize(("fn", "schema", "text", "structured"), NON_OBJECT_TOOLS)
async def test_non_object_return_is_structured_content_only_at_2026_07_28(
    fn: Callable[[], Awaitable[Any]],
    schema: dict[str, Any],
    text: str,
    structured: Any,
    version: str,
) -> None:
    registry = Registry()
    registry.register_tool(fn, name="tool")
    server = MCPServer(registry=registry)

    tools = await request_result(server, "tools/list", {}, version)
    result = await request_result(server, "tools/call", {"name": "tool", "arguments": {}}, version)

    expected: dict[str, Any] = {"content": [{"type": "text", "text": text}], "isError": False}
    if version == "2026-07-28":
        expected["structuredContent"] = structured
    published = schema if version == "2026-07-28" else None
    assert (tools["tools"][0].get("outputSchema"), result) == (published, served(expected, version))


# ---------------------------------------------------------------------------
# 2026-07-28 version tests (issue #93)
# ---------------------------------------------------------------------------


class Test20260728Versions:
    def test_tool_drops_execution(self, full_tool: Tool) -> None:
        expected = dump_for_version(full_tool, "2025-11-25")
        del expected["execution"]
        assert dump_for_version(full_tool, "2026-07-28") == expected

    def test_implementation_matches_latest_shape(self, full_implementation: Implementation) -> None:
        assert dump_for_version(full_implementation, "2026-07-28") == dump_for_version(
            full_implementation, "2025-11-25"
        )

    def test_resource_matches_latest_shape(self, full_resource: Resource) -> None:
        assert dump_for_version(full_resource, "2026-07-28") == dump_for_version(full_resource, "2025-11-25")

    def test_resource_template_matches_latest_shape(self, full_resource_template: ResourceTemplate) -> None:
        assert dump_for_version(full_resource_template, "2026-07-28") == dump_for_version(
            full_resource_template, "2025-11-25"
        )

    def test_prompt_matches_latest_shape(self, full_prompt: Prompt) -> None:
        assert dump_for_version(full_prompt, "2026-07-28") == dump_for_version(full_prompt, "2025-11-25")


# ---------------------------------------------------------------------------
# Initialize handshake version negotiation
# ---------------------------------------------------------------------------


class TestInitializeVersionNegotiation:
    async def test_client_requests_2025_03_26(self) -> None:
        server = MCPServer(name="test")
        result = await request_result(server, "initialize", {"protocolVersion": "2025-03-26"}, DEFAULT_SERVED_VERSION)
        assert result["protocolVersion"] == "2025-03-26"
        assert result["serverInfo"] == {"name": "test", "version": "1.0.0"}

    async def test_client_requests_2025_06_18(self) -> None:
        server = MCPServer(name="test", version="2.0")
        result = await request_result(server, "initialize", {"protocolVersion": "2025-06-18"}, DEFAULT_SERVED_VERSION)
        assert result["protocolVersion"] == "2025-06-18"
        assert result["serverInfo"] == {"name": "test", "version": "2.0"}

    async def test_client_requests_2025_11_25(self) -> None:
        server = MCPServer(name="test")
        result = await request_result(server, "initialize", {"protocolVersion": "2025-11-25"}, DEFAULT_SERVED_VERSION)
        assert result["protocolVersion"] == "2025-11-25"
        assert result["serverInfo"] == {"name": "test", "version": "1.0.0"}

    async def test_client_requests_2026_07_28_gets_latest_handshake_version(self) -> None:
        server = MCPServer(name="test")
        result = await request_result(server, "initialize", {"protocolVersion": "2026-07-28"}, DEFAULT_SERVED_VERSION)
        assert result["protocolVersion"] == "2025-11-25"

    async def test_client_requests_unsupported_version(self) -> None:
        server = MCPServer(name="test")
        result = await request_result(server, "initialize", {"protocolVersion": "2099-01-01"}, DEFAULT_SERVED_VERSION)
        assert result["protocolVersion"] == "2025-11-25"

    async def test_client_requests_no_version(self) -> None:
        server = MCPServer(name="test")
        result = await request_result(server, "initialize", {}, DEFAULT_SERVED_VERSION)
        assert result["protocolVersion"] == "2025-11-25"

    @pytest.mark.parametrize("version", LEGACY_PROTOCOL_VERSIONS)
    async def test_capabilities_present(self, version: str) -> None:
        server = MCPServer(name="test")
        result = await request_result(server, "initialize", {"protocolVersion": version}, DEFAULT_SERVED_VERSION)
        assert result["capabilities"] == {
            # Logging, Capabilities: "Servers that emit log message notifications MUST declare the logging capability"
            "logging": {},
            # No listChanged or subscribe: the server sends no list_changed or resources/updated notification (#145).
            # 2025-03-26 to 2025-11-25, Tools, Capabilities: "`listChanged` indicates whether the server will emit
            # notifications when the list of available tools changes"; Resources, Capabilities: "Both `subscribe` and
            # `listChanged` are optional—servers can support neither"
            "tools": {},
            "resources": {},
            "prompts": {},
        }

    async def test_instructions_included_when_set(self) -> None:
        server = MCPServer(name="test", instructions="Use this server for testing")
        result = await request_result(server, "initialize", {"protocolVersion": "2025-11-25"}, DEFAULT_SERVED_VERSION)
        assert result["instructions"] == "Use this server for testing"

    async def test_instructions_excluded_when_none(self) -> None:
        server = MCPServer(name="test")
        result = await request_result(server, "initialize", {"protocolVersion": "2025-11-25"}, DEFAULT_SERVED_VERSION)
        assert "instructions" not in result
