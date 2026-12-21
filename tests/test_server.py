"""Tests for MCPServer JSON-RPC dispatch engine.

Tests the full dispatch loop using memory streams — the core of the
native MCP protocol implementation.
"""

import asyncio
import logging
from typing import Any

import pytest

from aiohttp_mcp.protocol.context import Context
from aiohttp_mcp.protocol.messages import ServerMessageMetadata, SessionMessage
from aiohttp_mcp.protocol.models import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    LATEST_PROTOCOL_VERSION,
    METHOD_NOT_FOUND,
    RESOURCE_NOT_FOUND,
    JSONRPCError,
    JSONRPCMessage,
    JSONRPCNotification,
    JSONRPCRequest,
    JSONRPCResponse,
)
from aiohttp_mcp.protocol.registry import Registry
from aiohttp_mcp.protocol.server import MCPServer
from aiohttp_mcp.protocol.streams import create_memory_stream


async def _run_request_with_notifications(
    server: MCPServer, request: JSONRPCRequest
) -> tuple[dict[str, Any], list[JSONRPCNotification]]:
    """Helper: send a request and return (response_result, notifications)."""
    read_writer, read_reader = create_memory_stream(0)  # type: ignore[var-annotated]
    write_writer, write_reader = create_memory_stream(0)  # type: ignore[var-annotated]

    msg = SessionMessage(message=JSONRPCMessage(root=request))
    await read_writer.send(msg)
    await read_writer.aclose()

    server_task = asyncio.create_task(server.run(read_reader, write_writer))

    result: dict[str, Any] = {}
    notifications: list[JSONRPCNotification] = []
    try:
        async with asyncio.timeout(5.0):
            async for session_msg in write_reader:
                root = session_msg.message.root
                if isinstance(root, JSONRPCNotification):
                    notifications.append(root)
                elif isinstance(root, JSONRPCResponse):
                    result = root.result
                    break
                elif isinstance(root, JSONRPCError):
                    result = {"_error": root.error.model_dump()}
                    break
    finally:
        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass

    return result, notifications


async def _run_request(
    server: MCPServer, request: JSONRPCRequest, metadata: ServerMessageMetadata | None = None
) -> dict[str, Any]:
    """Helper: send a single request through the server and return the response result."""
    read_writer, read_reader = create_memory_stream(0)  # type: ignore[var-annotated]
    write_writer, write_reader = create_memory_stream(0)  # type: ignore[var-annotated]

    msg = SessionMessage(message=JSONRPCMessage(root=request), metadata=metadata)
    await read_writer.send(msg)
    await read_writer.aclose()

    server_task = asyncio.create_task(server.run(read_reader, write_writer))

    # Collect the first response/error (with timeout to avoid hangs)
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


@pytest.fixture
def registry() -> Registry:
    reg = Registry()

    def echo_tool(message: str) -> str:
        """Echo a message back."""
        return f"Echo: {message}"

    def failing_tool() -> str:
        """A tool that always fails."""
        raise ValueError("Something went wrong")

    async def context_tool(ctx: Context) -> str:
        """A tool that reads context."""
        return f"request_id={ctx.request_id}"

    reg.register_tool(echo_tool)
    reg.register_tool(failing_tool)
    reg.register_tool(context_tool)

    reg.register_resource(
        lambda: "resource content",
        uri="test://resource",
        name="test_resource",
        description="A test resource",
    )

    reg.register_resource(
        lambda msg: f"echo: {msg}",
        uri="echo://{msg}",
        name="echo_resource",
        description="Echo resource",
    )

    reg.register_prompt(
        lambda topic: f"Write about {topic}",
        name="writer",
        description="Writing prompt",
    )

    return reg


@pytest.fixture
def server(registry: Registry) -> MCPServer:
    return MCPServer(name="test-server", version="1.0.0", registry=registry)


class TestInitialize:
    async def test_initialize_returns_server_info(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="initialize", params={"protocolVersion": LATEST_PROTOCOL_VERSION}),
        )
        assert result["protocolVersion"] == LATEST_PROTOCOL_VERSION
        assert result["serverInfo"]["name"] == "test-server"
        assert result["serverInfo"]["version"] == "1.0.0"
        assert "tools" in result["capabilities"]
        assert "resources" in result["capabilities"]
        assert "prompts" in result["capabilities"]

    async def test_initialize_with_old_version(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="initialize", params={"protocolVersion": "2025-03-26"}),
        )
        assert result["protocolVersion"] == "2025-03-26"

    async def test_initialize_with_unsupported_version(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="initialize", params={"protocolVersion": "9999-01-01"}),
        )
        assert result["protocolVersion"] == LATEST_PROTOCOL_VERSION


class TestPing:
    async def test_ping(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="ping"),
        )
        assert result == {}

    async def test_ping_at_the_served_version_from_metadata(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="ping"),
            ServerMessageMetadata(served_version="2026-07-28"),
        )
        assert result == {
            "resultType": "complete",
            "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "test-server", "version": "1.0.0"}},
        }


class TestToolsList:
    async def test_tools_list(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="tools/list"),
        )
        tools = result["tools"]
        names = {t["name"] for t in tools}
        assert "echo_tool" in names
        assert "failing_tool" in names
        assert "context_tool" in names


class TestToolsCall:
    async def test_call_tool_success(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="tools/call", params={"name": "echo_tool", "arguments": {"message": "hi"}}),
        )
        assert result["isError"] is False
        assert result["content"][0]["text"] == "Echo: hi"

    async def test_call_tool_error(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="tools/call", params={"name": "failing_tool", "arguments": {}}),
        )
        assert result["isError"] is True
        assert "Something went wrong" in result["content"][0]["text"]

    async def test_call_unknown_tool(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="tools/call", params={"name": "nonexistent", "arguments": {}}),
        )
        assert result["isError"] is True
        assert "Unknown tool" in result["content"][0]["text"]

    async def test_call_tool_with_context(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=42, method="tools/call", params={"name": "context_tool", "arguments": {}}),
        )
        assert result["isError"] is False
        assert "request_id=42" in result["content"][0]["text"]


class TestResources:
    async def test_resources_list(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="resources/list"),
        )
        resources = result["resources"]
        assert len(resources) == 1
        assert resources[0]["name"] == "test_resource"

    async def test_resources_read(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="resources/read", params={"uri": "test://resource"}),
        )
        assert result["contents"][0]["text"] == "resource content"

    async def test_resource_templates_list(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="resources/templates/list"),
        )
        templates = result["resourceTemplates"]
        assert len(templates) == 1
        assert templates[0]["uriTemplate"] == "echo://{msg}"

    async def test_resources_read_unknown_uri(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="resources/read", params={"uri": "missing://x"}),
        )
        assert result == {
            "_error": {
                "code": RESOURCE_NOT_FOUND,
                "message": "Unknown resource: missing://x",
                "data": {"uri": "missing://x"},
            }
        }

    @pytest.mark.parametrize("params", [{}, {"uri": None}, {"uri": 1}, {"uri": ["test://resource"]}])
    async def test_resources_read_without_string_uri_is_invalid_params(
        self, server: MCPServer, params: dict[str, Any]
    ) -> None:
        result = await _run_request(server, JSONRPCRequest(id=1, method="resources/read", params=params))

        assert result == {
            "_error": {"code": INVALID_PARAMS, "message": "Invalid params: uri must be a string", "data": None}
        }

    @pytest.mark.parametrize(
        ("uri", "message"),
        [
            ("broken://resource", "Something went wrong"),
            ("nested://resource", "Unknown resource: missing://inner"),
        ],
    )
    async def test_resources_read_failure_inside_resource_is_internal_error(self, uri: str, message: str) -> None:
        reg = Registry()

        def broken() -> str:
            raise ValueError("Something went wrong")

        async def nested(ctx: Context) -> str:
            contents = await ctx.read_resource("missing://inner")
            return str(contents)

        reg.register_resource(broken, uri="broken://resource", name="broken")
        reg.register_resource(nested, uri="nested://resource", name="nested")
        server = MCPServer(name="test-server", version="1.0.0", registry=reg)

        result = await _run_request(server, JSONRPCRequest(id=1, method="resources/read", params={"uri": uri}))

        assert result == {"_error": {"code": INTERNAL_ERROR, "message": message, "data": None}}

    async def test_tool_reading_unknown_resource_returns_tool_error(self) -> None:
        reg = Registry()

        async def reader(ctx: Context) -> str:
            contents = await ctx.read_resource("missing://x")
            return str(contents)

        reg.register_tool(reader)
        server = MCPServer(name="test-server", version="1.0.0", registry=reg)

        result = await _run_request(
            server, JSONRPCRequest(id=1, method="tools/call", params={"name": "reader", "arguments": {}})
        )

        assert (result["isError"], result["content"][0]["text"]) == (True, "Unknown resource: missing://x")


class TestPrompts:
    async def test_prompts_list(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="prompts/list"),
        )
        prompts = result["prompts"]
        assert len(prompts) == 1
        assert prompts[0]["name"] == "writer"

    async def test_prompts_get(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="prompts/get", params={"name": "writer", "arguments": {"topic": "cats"}}),
        )
        assert result["messages"][0]["content"]["text"] == "Write about cats"

    @pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
    @pytest.mark.parametrize(
        ("params", "message"),
        [
            ({"name": "nope"}, "Unknown prompt: nope"),
            ({}, "Invalid params: name must be a string"),
            ({"name": 123}, "Invalid params: name must be a string"),
            ({"name": "writer"}, "Missing required argument for prompt 'writer': topic"),
            ({"name": "writer", "arguments": {}}, "Missing required argument for prompt 'writer': topic"),
            (
                {"name": "writer", "arguments": {"topic": "cats", "zzz": "1"}},
                "Unexpected argument for prompt 'writer': zzz",
            ),
        ],
    )
    async def test_prompts_get_bad_params_is_invalid_params(
        self, server: MCPServer, version: str, params: dict[str, Any], message: str
    ) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="prompts/get", params=params),
            ServerMessageMetadata(served_version=version),
        )
        assert result == {"_error": {"code": INVALID_PARAMS, "message": message, "data": None}}

    @pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
    async def test_prompts_get_type_error_inside_prompt_is_internal_error(self, version: str) -> None:
        reg = Registry()

        def broken(x: str) -> str:
            raise TypeError("inner")

        reg.register_prompt(broken)
        server = MCPServer(name="test-server", version="1.0.0", registry=reg)
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="prompts/get", params={"name": "broken", "arguments": {"x": "a"}}),
            ServerMessageMetadata(served_version=version),
        )
        assert result["_error"]["code"] == INTERNAL_ERROR

    @pytest.mark.parametrize("other", ["missing", "inner"], ids=["unknown prompt", "missing argument"])
    async def test_prompt_getting_another_bad_prompt_is_internal_error(self, other: str) -> None:
        # The client's request is valid; the prompt function's own lookup failing is a server error
        reg = Registry()

        def inner(x: str) -> str:
            return x

        async def outer() -> str:
            await reg.get_prompt(other, {})
            return "unreachable"

        reg.register_prompt(inner)
        reg.register_prompt(outer)
        server = MCPServer(name="test-server", version="1.0.0", registry=reg)
        result = await _run_request(server, JSONRPCRequest(id=1, method="prompts/get", params={"name": "outer"}))
        assert result["_error"]["code"] == INTERNAL_ERROR


class TestMethodNotFound:
    async def test_unknown_method_returns_method_not_found(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="nonexistent/method"),
        )
        assert "_error" in result
        assert result["_error"]["code"] == METHOD_NOT_FOUND


class TestNotifications:
    async def test_initialized_notification_accepted(self, server: MCPServer) -> None:
        """Notifications should not produce a response."""
        read_writer, read_reader = create_memory_stream(0)  # type: ignore[var-annotated]
        write_writer, write_reader = create_memory_stream(0)  # type: ignore[var-annotated]

        notif = JSONRPCNotification(method="notifications/initialized")
        msg = SessionMessage(message=JSONRPCMessage(root=notif))
        await read_writer.send(msg)
        await read_writer.aclose()

        server_task = asyncio.create_task(server.run(read_reader, write_writer))

        # Give the server a moment to process, then cancel
        await asyncio.sleep(0.05)
        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass

        # No response should be produced for notifications
        assert write_reader._queue.empty()


class TestExceptionFromStream:
    async def test_exception_in_stream_is_handled(self, server: MCPServer) -> None:
        """Exceptions received from the read stream should be logged, not crash."""
        read_writer, read_reader = create_memory_stream(0)  # type: ignore[var-annotated]
        write_writer, write_reader = create_memory_stream(0)  # type: ignore[var-annotated]

        await read_writer.send(RuntimeError("stream error"))
        await read_writer.aclose()

        server_task = asyncio.create_task(server.run(read_reader, write_writer))

        await asyncio.sleep(0.05)
        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass

        assert write_reader._queue.empty()


class TestContextNotifications:
    async def test_tool_can_send_log_notification(self, server: MCPServer) -> None:
        """Tools using ctx.info() should produce notifications on the write stream."""
        registry = server.registry

        async def logging_tool(ctx: Context) -> str:
            await ctx.info("Processing request")
            return "done"

        registry.register_tool(logging_tool)

        read_writer, read_reader = create_memory_stream(0)  # type: ignore[var-annotated]
        write_writer, write_reader = create_memory_stream(0)  # type: ignore[var-annotated]

        await read_writer.send(
            SessionMessage(
                message=JSONRPCMessage(
                    root=JSONRPCRequest(id=1, method="tools/call", params={"name": "logging_tool", "arguments": {}})
                )
            )
        )
        await read_writer.aclose()

        server_task = asyncio.create_task(server.run(read_reader, write_writer))

        messages: list[SessionMessage] = []
        got_response = False
        async for session_msg in write_reader:
            messages.append(session_msg)
            if isinstance(session_msg.message.root, JSONRPCResponse):
                got_response = True
                break

        server_task.cancel()
        try:
            await server_task
        except asyncio.CancelledError:
            pass

        assert got_response
        roots = [m.message.root for m in messages]
        notifications = [r for r in roots if isinstance(r, JSONRPCNotification)]
        responses = [r for r in roots if isinstance(r, JSONRPCResponse)]

        assert len(responses) == 1
        assert len(notifications) >= 1
        assert notifications[0].method == "notifications/message"
        assert notifications[0].params is not None
        assert notifications[0].params["level"] == "info"
        assert notifications[0].params["data"] == "Processing request"

    @pytest.mark.parametrize("level", ["debug", "info", "warning", "error"])
    async def test_all_log_levels(self, server: MCPServer, level: str) -> None:
        """Each log level helper sends the correct level."""
        registry = server.registry

        async def level_tool(ctx: Context) -> str:
            method = getattr(ctx, level)
            await method(f"{level} message")
            return "ok"

        registry.register_tool(level_tool, name=f"{level}_tool")

        result, notifications = await _run_request_with_notifications(
            server,
            JSONRPCRequest(id=1, method="tools/call", params={"name": f"{level}_tool", "arguments": {}}),
        )
        assert result.get("isError") is False
        assert len(notifications) == 1
        assert notifications[0].params is not None
        assert notifications[0].params["level"] == level
        assert notifications[0].params["data"] == f"{level} message"

    async def test_log_with_logger_name(self, server: MCPServer) -> None:
        """ctx.log() with logger_name includes it in the notification."""
        registry = server.registry

        async def named_logger_tool(ctx: Context) -> str:
            await ctx.log("info", "hello", logger_name="my.logger")
            return "ok"

        registry.register_tool(named_logger_tool)

        _, notifications = await _run_request_with_notifications(
            server,
            JSONRPCRequest(id=1, method="tools/call", params={"name": "named_logger_tool", "arguments": {}}),
        )
        assert len(notifications) == 1
        assert notifications[0].params is not None
        assert notifications[0].params["logger"] == "my.logger"

    async def test_report_progress(self, server: MCPServer) -> None:
        """ctx.report_progress() sends notifications/progress."""
        registry = server.registry

        async def progress_tool(ctx: Context) -> str:
            await ctx.report_progress(50, total=100, message="Halfway")
            return "ok"

        registry.register_tool(progress_tool)

        _, notifications = await _run_request_with_notifications(
            server,
            JSONRPCRequest(
                id=7,
                method="tools/call",
                params={"name": "progress_tool", "arguments": {}, "_meta": {"progressToken": "tok-abc"}},
            ),
        )
        assert [(n.method, n.params) for n in notifications] == [
            ("notifications/progress", {"progressToken": "tok-abc", "progress": 50, "total": 100, "message": "Halfway"})
        ]

    @pytest.mark.parametrize(
        "meta",
        [
            pytest.param(None, id="no-meta"),
            pytest.param({}, id="no-token"),
            pytest.param({"progressToken": None}, id="null"),
            pytest.param({"progressToken": True}, id="bool"),
            pytest.param({"progressToken": 1.5}, id="float"),
            pytest.param({"progressToken": {"id": 1}}, id="object"),
            pytest.param(["progressToken"], id="meta-not-object"),
        ],
    )
    async def test_report_progress_without_valid_token_sends_nothing(self, server: MCPServer, meta: Any) -> None:
        """Without a string or integer progress token the client asked for no progress."""
        registry = server.registry

        async def progress_tool(ctx: Context) -> str:
            await ctx.report_progress(50, total=100)
            return "ok"

        registry.register_tool(progress_tool)

        params: dict[str, Any] = {"name": "progress_tool", "arguments": {}}
        if meta is not None:
            params["_meta"] = meta
        result, notifications = await _run_request_with_notifications(
            server, JSONRPCRequest(id=1, method="tools/call", params=params)
        )
        assert (result["content"], result["isError"], notifications) == (
            [{"type": "text", "text": "ok"}],
            False,
            [],
        )

    async def test_report_progress_minimal(self, server: MCPServer) -> None:
        """ctx.report_progress() with only progress value."""
        registry = server.registry

        async def minimal_progress_tool(ctx: Context) -> str:
            await ctx.report_progress(75)
            return "ok"

        registry.register_tool(minimal_progress_tool)

        _, notifications = await _run_request_with_notifications(
            server,
            JSONRPCRequest(
                id=1,
                method="tools/call",
                params={"name": "minimal_progress_tool", "arguments": {}, "_meta": {"progressToken": 1}},
            ),
        )
        assert len(notifications) == 1
        assert notifications[0].params is not None
        assert notifications[0].params["progress"] == 75
        assert "total" not in notifications[0].params
        assert "message" not in notifications[0].params

    async def test_tool_runs_to_completion_after_its_write_stream_closes(
        self, server: MCPServer, caplog: pytest.LogCaptureFixture
    ) -> None:
        """Terminating the transport after its request closes the write stream while the tool still runs."""
        entered = asyncio.Event()
        release = asyncio.Event()
        finished: list[str] = []

        async def notifying_tool(ctx: Context) -> str:
            entered.set()
            await release.wait()
            await ctx.info("still working")
            await ctx.report_progress(1, 2)
            finished.append("notifying_tool")
            return "done"

        server.registry.register_tool(notifying_tool)

        read_writer, read_reader = create_memory_stream(0)  # type: ignore[var-annotated]
        write_writer, _write_reader = create_memory_stream(0)  # type: ignore[var-annotated]
        server_task = asyncio.create_task(server.run(read_reader, write_writer))
        await read_writer.send(
            SessionMessage(
                message=JSONRPCMessage(
                    root=JSONRPCRequest(id=1, method="tools/call", params={"name": "notifying_tool", "arguments": {}})
                )
            )
        )
        await entered.wait()
        await write_writer.aclose()
        release.set()
        await read_writer.aclose()
        async with asyncio.timeout(5.0):
            await server_task

        warnings = [record.getMessage() for record in caplog.records if record.levelno >= logging.WARNING]
        assert (finished, warnings) == (["notifying_tool"], [])


class TestListCursor:
    """Pagination, Error Handling (2025-11-25 and 2026-07-28): "Invalid cursors SHOULD result in an error with
    code -32602 (Invalid params)." Lists are not paginated, so the server has issued no cursor it could accept."""

    @pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
    @pytest.mark.parametrize("method", ["tools/list", "prompts/list", "resources/list", "resources/templates/list"])
    @pytest.mark.parametrize("cursor", ["abc", "", None, 123], ids=["string", "empty string", "null", "number"])
    async def test_cursor_is_invalid_params(self, server: MCPServer, version: str, method: str, cursor: Any) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method=method, params={"cursor": cursor}),
            ServerMessageMetadata(served_version=version),
        )
        assert result == {"_error": {"code": INVALID_PARAMS, "message": "Invalid params: invalid cursor", "data": None}}

    @pytest.mark.parametrize("method", ["tools/list", "prompts/list", "resources/list", "resources/templates/list"])
    @pytest.mark.parametrize("params", [None, {}], ids=["no params", "empty params"])
    async def test_list_without_cursor_still_works(
        self, server: MCPServer, method: str, params: dict[str, Any] | None
    ) -> None:
        result = await _run_request(server, JSONRPCRequest(id=1, method=method, params=params))
        assert "_error" not in result
