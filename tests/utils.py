import asyncio
import contextlib
import json
from collections.abc import AsyncGenerator, Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from aiohttp import ClientResponse, web
from pydantic import AnyUrl, BaseModel

from aiohttp_mcp import AiohttpMCP
from aiohttp_mcp.protocol.models import (
    CLIENT_CAPABILITIES_META_KEY,
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PROTOCOL_VERSION_HEADER,
    MODERN_PROTOCOL_VERSIONS,
    PROTOCOL_VERSION_META_KEY,
    VERSION_RULES,
    AudioContent,
    Content,
    EmbeddedResource,
    ImageContent,
    JSONRPCError,
    JSONRPCRequest,
    ResourceLink,
    TextContent,
    TextResourceContents,
)
from aiohttp_mcp.protocol.server import MCPServer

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


# 2026-07-28, Streamable HTTP, Standard Request Headers: the params field each method copies into Mcp-Name
NAME_PARAMS = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}


def rpc_headers(protocol_version: str | None, message: dict[str, Any] | None = None) -> dict[str, str]:
    """The headers of a POST; at a modern version, with the ``Mcp-Method`` and ``Mcp-Name`` of request ``message``."""
    headers: dict[str, str] = {"Accept": "application/json, text/event-stream", "Content-Type": "application/json"}
    if protocol_version is not None:
        headers[MCP_PROTOCOL_VERSION_HEADER] = protocol_version
    if message is None or "id" not in message or protocol_version not in VERSION_RULES:
        return headers
    if VERSION_RULES[protocol_version].standard_headers:
        headers[MCP_METHOD_HEADER] = message["method"]
        name_param = NAME_PARAMS.get(message["method"])
        if name_param is not None:
            headers[MCP_NAME_HEADER] = message["params"][name_param]
    return headers


def request_meta(protocol_version: Any) -> dict[str, Any]:
    """The params["_meta"] fields every 2026-07-28 request carries."""
    return {"_meta": {PROTOCOL_VERSION_META_KEY: protocol_version, CLIENT_CAPABILITIES_META_KEY: {}}}


def rpc_params(protocol_version: str | None, params: dict[str, Any]) -> dict[str, Any]:
    if protocol_version not in MODERN_PROTOCOL_VERSIONS:
        return params
    return {**params, **request_meta(protocol_version)}


async def request_result(server: MCPServer, method: str, params: dict[str, Any], version: str) -> dict[str, Any]:
    """The result ``server`` gives a request served at ``version``; an error response fails the test."""
    response = await server.handle_request(JSONRPCRequest(id=1, method=method, params=params), version)
    assert not isinstance(response, JSONRPCError), response
    return response.result


@asynccontextmanager
async def run_on_default_runner(
    app: web.Application, path: str, *, handler_cancellation: bool = False
) -> AsyncGenerator[str]:
    """Serve like production: aiohttp's default runner keeps a handler running after its client disconnects.

    aiohttp's TestServer cancels the handler instead, which hides what a disconnect does to the transport;
    ``handler_cancellation=True`` serves the same way, for an application that turns it on.
    """
    # Shutdown tests, and tests that fail, leave a handler waiting on its tool. Cleanup waits this long for it to finish
    # and again once it is cancelled, 60 s each by default
    runner = web.AppRunner(app, shutdown_timeout=0.2, handler_cancellation=handler_cancellation)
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


async def no_task_left(before: set[asyncio.Task[Any]]) -> bool:
    """Every task started since ``before`` was taken has ended, within 2 s: a request leaves nothing running once
    it is answered (GHSA-2xrh-jj4r-4wmm), whatever the coroutine of a leaked task would be."""
    current = asyncio.current_task()
    for _ in range(40):
        if not [task for task in asyncio.all_tasks() if task not in before and task is not current]:
            return True
        await asyncio.sleep(0.05)
    return False


async def response_messages(response: ClientResponse) -> list[dict[str, Any]]:
    """The JSON-RPC messages of a response: the events of an SSE stream, or its one JSON object."""
    if response.content_type == "text/event-stream":
        lines = (await response.text()).splitlines()
        return [json.loads(line.removeprefix("data:")) for line in lines if line.startswith("data:")]
    return [await response.json()]


@web.middleware
async def taskgroup_with_handled_failure(
    request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
) -> web.StreamResponse:
    """Look two things up in a TaskGroup, handle the one that fails, then call the handler.

    On Python 3.11 the TaskGroup leaves the handler's task with a cancel count of 1 (``Task.cancelling()``): a
    cancel that is not the handler's own.
    """

    async def miss() -> None:
        await asyncio.sleep(0)
        raise KeyError("cache miss")

    async def hit() -> None:
        await asyncio.sleep(0)

    try:
        async with asyncio.TaskGroup() as group:
            group.create_task(miss())
            group.create_task(hit())
    except* KeyError:
        pass
    return await handler(request)


@web.middleware
async def swallowed_cancel(
    request: web.Request, handler: Callable[[web.Request], Awaitable[web.StreamResponse]]
) -> web.StreamResponse:
    """Take a cancel of the handler's task without ``uncancel()``, then call the handler: its cancel count stays at
    1 on every Python version, as a TaskGroup leaves it on 3.11."""
    task = asyncio.current_task()
    assert task is not None
    task.cancel()
    with contextlib.suppress(asyncio.CancelledError):
        await asyncio.sleep(0)
    return await handler(request)


# Middlewares after which the handler's task has a cancel count that is not its own
STALE_CANCEL_COUNT_MIDDLEWARES = [taskgroup_with_handled_failure, swallowed_cancel]
