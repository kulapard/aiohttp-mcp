"""Tests for accessing HTTP request context in MCP tools.

These tests verify that HTTP request information (headers, cookies, client IP, etc.)
is properly passed through to MCP tools via the Context parameter.
"""

from collections.abc import AsyncIterator

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from aiohttp_mcp import AiohttpMCP, Context, build_mcp_app, setup_mcp_subapp
from aiohttp_mcp.protocol.models import TextContent

from .utils import rpc_headers


class TestDirectToolCalls:
    """Test calling tools directly to verify context handling."""

    @pytest.fixture
    def mcp_with_simple_tools(self) -> AiohttpMCP:
        """Create MCP with simple context-aware tools."""
        mcp = AiohttpMCP(name="Simple Context Test", debug=True)

        @mcp.tool()
        async def echo_with_context(message: str, ctx: Context) -> str:
            """Echo message with context info."""
            try:
                request = ctx.request
                if request:
                    user = str(request.headers.get("X-User-ID", "unknown"))
                    return f"{message} (from user: {user})"
            except ValueError:
                # Context not available outside of HTTP request
                pass
            return f"{message} (no context)"

        return mcp

    async def test_tool_call_without_http_context(self, mcp_with_simple_tools: AiohttpMCP) -> None:
        """Test that tools work without HTTP request context."""
        result = (await mcp_with_simple_tools.call_tool("echo_with_context", {"message": "hello"})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert "hello" in content.text
        assert "no context" in content.text


class TestRequestContextAccess:
    """Test accessing HTTP request context in MCP tools."""

    @pytest.fixture
    def mcp_with_context_tool(self) -> AiohttpMCP:
        """Create MCP server with tools that access request context."""
        mcp = AiohttpMCP(name="Request Context Test Server", debug=True)

        @mcp.tool()
        async def check_cookie(cookie_name: str, ctx: Context) -> dict[str, object]:
            """Check if a specific cookie exists."""
            request = ctx.request
            if not request:
                return {"error": "No request context"}

            cookie_value = request.cookies.get(cookie_name)
            return {
                "cookie_name": cookie_name,
                "exists": cookie_value is not None,
                "value": cookie_value or "Not found",
            }

        return mcp

    @pytest.mark.parametrize("json_response", [False, True])
    async def test_tool_reads_the_http_request(self, mcp_with_context_tool: AiohttpMCP, json_response: bool) -> None:
        """In SSE and in JSON mode."""
        call = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "check_cookie", "arguments": {"cookie_name": "session"}},
        }
        app = build_mcp_app(mcp_with_context_tool, path="/mcp", json_response=json_response)
        async with TestClient(TestServer(app)) as http:
            headers = {**rpc_headers("2025-11-25", call), "Cookie": "session=abc"}
            response = await http.post("/mcp", json=call, headers=headers)
            message = await response.json()

        assert message["result"]["structuredContent"] == {"cookie_name": "session", "exists": True, "value": "abc"}


class TestAppContextAccess:
    """Test accessing shared state via ctx.app."""

    async def test_parent_state_under_setup_mcp_subapp(self) -> None:
        """State of the parent is read through config_dict; ctx.app is the sub-application (#228)."""
        key = web.AppKey("resource", str)
        mcp = AiohttpMCP()

        @mcp.tool()
        async def read_resource(ctx: Context) -> str:
            assert ctx.request is not None
            assert key not in ctx.app
            return ctx.request.config_dict[key]

        async def resource(app: web.Application) -> AsyncIterator[None]:
            app[key] = "parent resource"
            yield

        parent = web.Application()
        parent.cleanup_ctx.append(resource)
        setup_mcp_subapp(parent, mcp, prefix="/mcp")
        message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_resource"}}

        async with TestClient(TestServer(parent)) as client:
            async with client.post("/mcp", json=message, headers=rpc_headers("2025-11-25", message)) as resp:
                result = (await resp.json())["result"]

        assert result == {"content": [{"type": "text", "text": "parent resource"}], "isError": False}
