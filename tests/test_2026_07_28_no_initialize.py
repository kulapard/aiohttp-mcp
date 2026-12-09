"""Tests for MCP 2026-07-28 requests without the initialize handshake.

Issue #93: a client pinned to 2026-07-28 carries its protocol version,
client capabilities and client info per request in ``params["_meta"]``,
and the server answers with its ``serverInfo`` in each result's ``_meta``.
A version mismatch on this path is ``UnsupportedProtocolVersionError``
(-32022). The 2025-xx handshake is unchanged.
"""

import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from aiohttp_mcp.protocol.context import Context
from aiohttp_mcp.protocol.messages import ServerMessageMetadata, SessionMessage
from aiohttp_mcp.protocol.models import (
    UNSUPPORTED_PROTOCOL_VERSION,
    Implementation,
    JSONRPCError,
    JSONRPCMessage,
    JSONRPCRequest,
    JSONRPCResponse,
    Tool,
)
from aiohttp_mcp.protocol.registry import Registry
from aiohttp_mcp.protocol.server import MCPServer, _UnsupportedProtocolVersionError
from aiohttp_mcp.protocol.streams import create_memory_stream
from aiohttp_mcp.protocol.versions import dump_for_version

SERVER_INFO = {"name": "test-server", "version": "1.0.0"}


def _meta_2026() -> dict[str, Any]:
    return {
        "_meta": {
            "io.modelcontextprotocol/protocolVersion": "2026-07-28",
            "io.modelcontextprotocol/clientCapabilities": {},
            "io.modelcontextprotocol/clientInfo": {"name": "test-client", "version": "1.0"},
        }
    }


async def _run_request(server: MCPServer, request: JSONRPCRequest, http_request: Any = None) -> dict[str, Any]:
    """Send one request through a fresh server run and return its result/error."""
    read_writer, read_reader = create_memory_stream(0)  # type: ignore[var-annotated]
    write_writer, write_reader = create_memory_stream(0)  # type: ignore[var-annotated]

    metadata = ServerMessageMetadata(request=http_request) if http_request is not None else None
    await read_writer.send(SessionMessage(message=JSONRPCMessage(root=request), metadata=metadata))
    await read_writer.aclose()

    server_task = asyncio.create_task(server.run(read_reader, write_writer))
    result: dict[str, Any] = {}
    try:
        async with asyncio.timeout(5.0):
            async for session_msg in write_reader:
                root = session_msg.message.root
                if isinstance(root, JSONRPCResponse):
                    result = root.result
                    break
                if isinstance(root, JSONRPCError):
                    result = {"_error": root.error.model_dump()}
                    break
    finally:
        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass
    return result


async def _run_requests(server: MCPServer, requests: list[JSONRPCRequest]) -> list[dict[str, Any]]:
    """Send several requests over one server run, in order, and return each result."""
    read_writer, read_reader = create_memory_stream(0)  # type: ignore[var-annotated]
    write_writer, write_reader = create_memory_stream(0)  # type: ignore[var-annotated]

    for request in requests:
        await read_writer.send(SessionMessage(message=JSONRPCMessage(root=request)))
    await read_writer.aclose()

    server_task = asyncio.create_task(server.run(read_reader, write_writer))
    results: list[dict[str, Any]] = []
    try:
        async with asyncio.timeout(5.0):
            async for session_msg in write_reader:
                root = session_msg.message.root
                if isinstance(root, JSONRPCResponse):
                    results.append(root.result)
                elif isinstance(root, JSONRPCError):
                    results.append({"_error": root.error.model_dump()})
                if len(results) == len(requests):
                    break
    finally:
        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass
    return results


@pytest.fixture
def server() -> MCPServer:
    reg = Registry()

    def echo_tool(message: str) -> str:
        """Echo a message back."""
        return f"Echo: {message}"

    async def version_tool(ctx: Context) -> str:
        """A tool that reports the per-request version and client info."""
        return f"version={ctx.protocol_version} client={ctx.client_info}"

    reg.register_tool(echo_tool)
    reg.register_tool(version_tool)
    return MCPServer(name="test-server", version="1.0.0", registry=reg)


class TestInitialize2026:
    def test_initialize_with_2026_07_28(self) -> None:
        server = MCPServer(name="test")
        result, version = server._handle_initialize({"protocolVersion": "2026-07-28"})
        assert version == "2026-07-28"
        assert result["protocolVersion"] == "2026-07-28"
        assert result["serverInfo"] == {"name": "test", "version": "1.0.0"}

    def test_dump_for_version_2026_matches_latest_shape(self) -> None:
        tool = Tool(
            name="t",
            title="T",
            description="d",
            inputSchema={"type": "object"},
            outputSchema={"type": "object"},
        )
        assert dump_for_version(tool, "2026-07-28") == dump_for_version(tool, "2025-11-25")
        impl = Implementation(name="s", title="S", version="1.0.0", websiteUrl="https://example.com")
        assert dump_for_version(impl, "2026-07-28") == dump_for_version(impl, "2025-11-25")


class TestNoInitialize2026:
    async def test_tools_list_without_initialize(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="tools/list", params=_meta_2026()),
        )
        assert {t["name"] for t in result["tools"]} == {"echo_tool", "version_tool"}
        assert result["_meta"]["io.modelcontextprotocol/serverInfo"] == SERVER_INFO

    async def test_tools_call_without_initialize(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(
                id=1,
                method="tools/call",
                params={"name": "echo_tool", "arguments": {"message": "hi"}, **_meta_2026()},
            ),
        )
        assert result["isError"] is False
        assert result["content"][0]["text"] == "Echo: hi"
        assert result["_meta"]["io.modelcontextprotocol/serverInfo"] == SERVER_INFO

    async def test_ping_without_initialize(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="ping", params=_meta_2026()),
        )
        assert result["_meta"]["io.modelcontextprotocol/serverInfo"] == SERVER_INFO

    async def test_client_context_from_meta(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(
                id=1,
                method="tools/call",
                params={"name": "version_tool", "arguments": {}, **_meta_2026()},
            ),
        )
        assert result["content"][0]["text"] == ("version=2026-07-28 client={'name': 'test-client', 'version': '1.0'}")


class TestPerRequestVersionDoesNotLeak:
    async def test_version_resolved_per_request(self, server: MCPServer) -> None:
        results = await _run_requests(
            server,
            [
                JSONRPCRequest(id=1, method="initialize", params={"protocolVersion": "2025-03-26"}),
                JSONRPCRequest(
                    id=2,
                    method="tools/call",
                    params={"name": "version_tool", "arguments": {}, **_meta_2026()},
                ),
                JSONRPCRequest(id=3, method="tools/call", params={"name": "version_tool", "arguments": {}}),
            ],
        )
        assert results[0]["protocolVersion"] == "2025-03-26"
        # The 2026-07-28 request uses its _meta version, with serverInfo.
        assert "version=2026-07-28" in results[1]["content"][0]["text"]
        assert results[1]["_meta"]["io.modelcontextprotocol/serverInfo"] == SERVER_INFO
        # The next request without _meta falls back to the negotiated 2025-03-26.
        assert "version=2025-03-26" in results[2]["content"][0]["text"]
        assert "_meta" not in results[2]

    async def test_server_info_not_added_for_2025(self, server: MCPServer) -> None:
        result = await _run_request(server, JSONRPCRequest(id=1, method="tools/list"))
        assert "_meta" not in result


class TestUnsupportedVersion:
    async def test_unsupported_meta_version_returns_32022(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(
                id=1,
                method="tools/list",
                params={"_meta": {"io.modelcontextprotocol/protocolVersion": "2099-01-01"}},
            ),
        )
        assert result["_error"]["code"] == UNSUPPORTED_PROTOCOL_VERSION
        assert result["_error"]["code"] == -32022
        assert "2099-01-01" in result["_error"]["message"]

    def test_resolve_rejects_header_meta_mismatch(self) -> None:
        server = MCPServer(name="test")
        with pytest.raises(_UnsupportedProtocolVersionError):
            server._resolve_request_version(_meta_2026(), None, "2025-11-25")

    async def test_header_meta_mismatch_returns_32022(self, server: MCPServer) -> None:
        http_request = SimpleNamespace(headers={"mcp-protocol-version": "2025-11-25"})
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="tools/list", params=_meta_2026()),
            http_request=http_request,
        )
        assert result["_error"]["code"] == -32022
