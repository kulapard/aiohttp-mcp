from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from aiohttp import web
from aiohttp.test_utils import TestClient
from pydantic import AnyUrl, BaseModel

from aiohttp_mcp import AiohttpMCP
from aiohttp_mcp.protocol.models import (
    CLIENT_CAPABILITIES_META_KEY,
    MCP_PROTOCOL_VERSION_HEADER,
    MODERN_PROTOCOL_VERSIONS,
    PROTOCOL_VERSION_META_KEY,
    AudioContent,
    Content,
    EmbeddedResource,
    ImageContent,
    ResourceLink,
    TextContent,
    TextResourceContents,
)

PATH = "/mcp"

# One block of each content type, keyed by test id, with the JSON a client gets for it at 2025-06-18 or later
CONTENT_BLOCKS: dict[str, tuple[Content, dict[str, Any]]] = {
    "text": (TextContent(text="hi"), {"type": "text", "text": "hi"}),
    "image": (
        ImageContent(data="aGk=", mimeType="image/png"),
        {"type": "image", "data": "aGk=", "mimeType": "image/png"},
    ),
    "audio": (
        AudioContent(data="aGk=", mimeType="audio/wav"),
        {"type": "audio", "data": "aGk=", "mimeType": "audio/wav"},
    ),
    "embedded-resource": (
        EmbeddedResource(resource=TextResourceContents(uri=AnyUrl("file:///notes.txt"), text="notes")),
        {"type": "resource", "resource": {"uri": "file:///notes.txt", "text": "notes"}},
    ),
    "resource-link": (
        ResourceLink(name="notes", uri=AnyUrl("file:///notes.txt")),
        {"type": "resource_link", "name": "notes", "uri": "file:///notes.txt"},
    ),
}
# 2025-03-26 has no resource_link block: a client at that version gets the link as a text block (issue #152)
RESOURCE_LINK_AS_TEXT = {"type": "text", "text": "notes: file:///notes.txt"}


def content_block_wire(name: str, protocol_version: str | None) -> dict[str, Any]:
    """The JSON a client at ``protocol_version`` gets for the ``CONTENT_BLOCKS`` entry ``name``.

    ``None`` stands for a request without an ``MCP-Protocol-Version`` header, which is served at 2025-03-26.
    """
    if name == "resource-link" and protocol_version in (None, "2025-03-26"):
        return RESOURCE_LINK_AS_TEXT
    return CONTENT_BLOCKS[name][1]


# A recursive model: its JSON Schema has a $ref at the root. No docstring, which would enter the schema
class Node(BaseModel):
    value: int
    children: list["Node"] = []


NODE_SCHEMA: dict[str, Any] = {
    "$defs": {
        "Node": {
            "properties": {
                "value": {"title": "Value", "type": "integer"},
                "children": {"default": [], "items": {"$ref": "#/$defs/Node"}, "title": "Children", "type": "array"},
            },
            "required": ["value"],
            "title": "Node",
            "type": "object",
        }
    },
    "$ref": "#/$defs/Node",
}
MAYBE_COUNT_SCHEMA: dict[str, Any] = {"anyOf": [{"type": "integer"}, {"type": "null"}]}


def content_block_tool(block: Content) -> Callable[[], Awaitable[Any]]:
    """A tool that returns ``block`` and is annotated with the block's type."""

    async def tool_fn() -> Any:
        return block

    tool_fn.__annotations__["return"] = type(block)
    return tool_fn


def add_content_block_tools(mcp: AiohttpMCP) -> None:
    """Register a content_block_tool for each CONTENT_BLOCKS entry, named by its key."""
    for name, (block, _) in CONTENT_BLOCKS.items():
        mcp.add_tool(content_block_tool(block), name=name)


def rpc_headers(protocol_version: str | None, session_id: str | None = None) -> dict[str, str]:
    headers = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if protocol_version is not None:
        headers[MCP_PROTOCOL_VERSION_HEADER] = protocol_version
    if session_id is not None:
        headers["mcp-session-id"] = session_id
    return headers


def request_meta(protocol_version: Any) -> dict[str, Any]:
    """The params["_meta"] fields every 2026-07-28 request carries."""
    return {"_meta": {PROTOCOL_VERSION_META_KEY: protocol_version, CLIENT_CAPABILITIES_META_KEY: {}}}


def rpc_params(protocol_version: str | None, params: dict[str, Any]) -> dict[str, Any]:
    if protocol_version not in MODERN_PROTOCOL_VERSIONS:
        return params
    return {**params, **request_meta(protocol_version)}


async def initialize_session(http: TestClient[Any, Any], protocol_version: str) -> str:
    response = await http.post(
        PATH,
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": protocol_version,
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1"},
            },
        },
        headers=rpc_headers(None),
    )
    return response.headers["mcp-session-id"]


@asynccontextmanager
async def run_on_default_runner(app: web.Application, path: str) -> AsyncIterator[str]:
    """Serve like production: aiohttp's default runner keeps a handler running after its client disconnects.

    aiohttp's TestServer cancels the handler instead, which hides what a disconnect does to the transport.
    """
    # A failing test can leave a handler waiting on its tool: do not wait the default 60 s for it at cleanup
    runner = web.AppRunner(app, shutdown_timeout=1.0)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    host, port = runner.addresses[0][:2]
    try:
        yield f"http://{host}:{port}{path}"
    finally:
        await runner.cleanup()


def register_mcp_resources(mcp: AiohttpMCP) -> None:
    """Register MCP resources."""

    @mcp.tool()
    def echo_tool(message: str) -> str:
        """Echo a message as a tool"""
        return f"Tool echo: {message}"

    @mcp.resource("echo://{message}", description="Echo a message as a resource. The is template resource")
    def echo_resource(message: str) -> str:
        """Echo a message as a resource. The is template resource"""
        return f"Resource echo: {message}"

    @mcp.resource("config://my-config", description="Return a config resource. This is static resource")
    def config_resource() -> str:
        """Return a config resource. This is static resource"""
        return "This is a config resource"

    @mcp.prompt()
    def echo_prompt(message: str) -> str:
        """Create an echo prompt"""
        return f"Please process this message: {message}"
