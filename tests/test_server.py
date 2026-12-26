"""Tests for MCPServer JSON-RPC dispatch engine.

Tests MCPServer.handle_request, which handles one JSON-RPC request and returns its response.
"""

import logging
from collections.abc import Callable, Iterable
from typing import Annotated, Any

import pytest
from pydantic import AfterValidator, AnyUrl, TypeAdapter

from aiohttp_mcp.protocol.context import Context, get_current_context
from aiohttp_mcp.protocol.models import (
    DEFAULT_SERVED_VERSION,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    LATEST_PROTOCOL_VERSION,
    METHOD_NOT_FOUND,
    RESOURCE_NOT_FOUND,
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCRequest,
    JSONRPCResponse,
    ReadResourceContents,
    TextResourceContents,
)
from aiohttp_mcp.protocol.registry import Registry, ResourceNotFoundError, ToolError
from aiohttp_mcp.protocol.server import MCPServer


async def _run_request_with_notifications(
    server: MCPServer, request: JSONRPCRequest, version: str = DEFAULT_SERVED_VERSION
) -> tuple[dict[str, Any], list[JSONRPCNotification]]:
    """Helper: handle a request and return (response_result, notifications)."""
    notifications: list[JSONRPCNotification] = []

    async def send(notification: JSONRPCNotification) -> None:
        notifications.append(notification)

    response = await server.handle_request(request, version, send_notification=send)
    return _result(response), notifications


async def _run_request(
    server: MCPServer, request: JSONRPCRequest, version: str = DEFAULT_SERVED_VERSION
) -> dict[str, Any]:
    """Helper: handle a single request and return the response result."""
    return _result(await server.handle_request(request, version))


def _result(response: JSONRPCResponse | JSONRPCError) -> dict[str, Any]:
    if isinstance(response, JSONRPCError):
        return {"_error": response.error.model_dump()}
    return response.result


# What an exception may hold that a client must not get
SECRET = "postgres://app:secret@db.internal/main"


async def _tool_error_text(fn: Callable[..., Any], arguments: Any) -> str:
    """Helper: register ``fn`` as the tool ``probe``, call it and return the text of the tool error the client gets."""
    reg = Registry()
    reg.register_tool(fn, name="probe")
    params = {"name": "probe", "arguments": arguments}
    result = await _run_request(MCPServer(registry=reg), JSONRPCRequest(id=1, method="tools/call", params=params))
    assert result["isError"] is True
    [block] = result["content"]
    return str(block["text"])


def _assert_traceback_logged(caplog: pytest.LogCaptureFixture, exception: str, frame: str) -> None:
    """The log holds the original exception, with its text and the traceback to where it was raised."""
    for part in ("Traceback (most recent call last)", exception, SECRET, f"in {frame}"):
        assert part in caplog.text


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

    @pytest.mark.parametrize("method", ["ping", "logging/setLevel"])
    async def test_removed_at_2026_07_28(self, server: MCPServer, method: str) -> None:
        """2026-07-28, Key Changes, Major changes, item 5: "Remove `ping`, `logging/setLevel`, and
        `notifications/roots/list_changed`"."""
        result = await _run_request(server, JSONRPCRequest(id=1, method=method), "2026-07-28")
        assert result == {"_error": {"code": -32601, "message": f"Method not found: {method}", "data": None}}


class TestMethodFound:
    """The dispatcher reports that it found the method before it runs it, so the response can wait (ADR 0002)."""

    async def test_reported_before_the_handler_runs(self, registry: Registry) -> None:
        events: list[str] = []

        def noted() -> str:
            """Note that the tool ran"""
            events.append("ran")
            return "done"

        registry.register_tool(noted)
        await MCPServer(registry=registry).handle_request(
            JSONRPCRequest(id=1, method="tools/call", params={"name": "noted", "arguments": {}}),
            DEFAULT_SERVED_VERSION,
            method_found=lambda: events.append("found"),
        )

        assert events == ["found", "ran"]

    @pytest.mark.parametrize(
        ("method", "version"),
        [("no/such/method", DEFAULT_SERVED_VERSION), ("server/discover", "2025-11-25"), ("ping", "2026-07-28")],
    )
    async def test_not_reported_for_an_unknown_method(self, server: MCPServer, method: str, version: str) -> None:
        events: list[str] = []

        response = await server.handle_request(
            JSONRPCRequest(id=1, method=method), version, method_found=lambda: events.append("found")
        )

        assert (events, isinstance(response, JSONRPCError)) == ([], True)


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
        assert result["content"][0]["text"] == "Error executing tool 'failing_tool'"

    async def test_call_unknown_tool(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="tools/call", params={"name": "nonexistent", "arguments": {}}),
        )
        assert result["isError"] is True
        assert result["content"][0]["text"] == "Unknown tool: nonexistent"

    async def test_text_of_a_tool_error_reaches_the_client(self) -> None:
        def refuse() -> str:
            raise ToolError("Pick a date in the future")

        assert await _tool_error_text(refuse, {}) == "Pick a date in the future"

    @pytest.mark.parametrize(
        ("arguments", "problem"),
        [
            pytest.param({"n": "many"}, "valid integer", id="wrong-type"),
            pytest.param({}, "Field required", id="missing"),
            pytest.param([1], "input_value=[1], input_type=list", id="list"),
            pytest.param(None, "valid dictionary", id="null"),
        ],
    )
    async def test_arguments_that_do_not_match_get_the_validation_error(self, arguments: Any, problem: str) -> None:
        def count(n: int) -> int:
            return n

        text = await _tool_error_text(count, arguments)

        assert "validation error" in text
        assert problem in text

    async def test_unexpected_exception_of_a_tool_stays_in_the_log(self, caplog: pytest.LogCaptureFixture) -> None:
        def connect() -> str:
            raise RuntimeError(SECRET)

        assert await _tool_error_text(connect, {}) == "Error executing tool 'probe'"
        _assert_traceback_logged(caplog, "RuntimeError", "connect")

    async def test_validation_error_a_tool_raises_stays_in_the_log(self, caplog: pytest.LogCaptureFixture) -> None:
        """The function's own ValidationError is not one of its arguments."""

        def load(n: int) -> int:
            return TypeAdapter(int).validate_python(SECRET)

        assert await _tool_error_text(load, {"n": 1}) == "Error executing tool 'probe'"
        _assert_traceback_logged(caplog, "ValidationError", "load")

    async def test_unexpected_exception_of_an_argument_validator_stays_in_the_log(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def look_up(value: int) -> int:
            raise RuntimeError(SECRET)

        def find(n: Annotated[int, AfterValidator(look_up)]) -> int:
            return n

        assert await _tool_error_text(find, {"n": 1}) == "Error executing tool 'probe'"
        _assert_traceback_logged(caplog, "RuntimeError", "look_up")

    async def test_output_that_does_not_match_its_schema_stays_in_the_log(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        def count() -> int:
            return SECRET  # ty: ignore[invalid-explicit-return]

        assert await _tool_error_text(count, {}) == "Tool output does not match its output schema"
        _assert_traceback_logged(caplog, "ValidationError", "validate_python")

    async def test_output_that_cannot_be_serialized_stays_in_the_log(self, caplog: pytest.LogCaptureFixture) -> None:
        class Unprintable:
            def __str__(self) -> str:
                raise RuntimeError(SECRET)

        def show() -> Any:
            return Unprintable()

        assert await _tool_error_text(show, {}) == "Failed to serialize tool output"
        _assert_traceback_logged(caplog, SECRET, "__str__")

    async def test_call_tool_with_context(self, server: MCPServer) -> None:
        result = await _run_request(
            server,
            JSONRPCRequest(id=42, method="tools/call", params={"name": "context_tool", "arguments": {}}),
        )
        assert result["isError"] is False
        assert "request_id=42" in result["content"][0]["text"]

    async def test_context_is_unset_after_the_request(self, server: MCPServer) -> None:
        """The request runs in the caller's task: its context must not outlive it there."""
        await _run_request(
            server, JSONRPCRequest(id=42, method="tools/call", params={"name": "context_tool", "arguments": {}})
        )

        with pytest.raises(ValueError, match="No MCP context is currently set"):
            get_current_context()

    @pytest.mark.parametrize("params", [{}, {"name": None}, {"name": 5}, {"name": True}, {"name": ["echo"]}])
    async def test_tools_call_without_string_name_is_invalid_params(
        self, server: MCPServer, params: dict[str, Any]
    ) -> None:
        """Admission leaves such a request's Mcp-Name unchecked (#183) and relies on the method to reject it."""
        result = await _run_request(server, JSONRPCRequest(id=1, method="tools/call", params=params))

        assert result == {
            "_error": {"code": INVALID_PARAMS, "message": "Invalid params: name must be a string", "data": None}
        }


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
        ("uri", "logged"),
        [
            ("broken://resource", "ValueError: Something went wrong"),
            ("nested://resource", "ResourceNotFoundError: Unknown resource: missing://inner"),
            ("nested://record", "ResourceNotFoundError: Unknown resource: record://inner"),
        ],
    )
    async def test_resources_read_failure_inside_resource_is_internal_error(
        self, uri: str, logged: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        reg = Registry()

        def broken() -> str:
            raise ValueError("Something went wrong")

        async def nested(ctx: Context) -> str:
            contents = await ctx.read_resource("missing://inner")
            return str(contents)

        def record() -> str:
            raise ResourceNotFoundError()

        async def nested_record(ctx: Context) -> str:
            contents = await ctx.read_resource("record://inner")
            return str(contents)

        reg.register_resource(broken, uri="broken://resource", name="broken")
        reg.register_resource(record, uri="record://inner", name="record")
        reg.register_resource(nested_record, uri="nested://record", name="nested_record")
        reg.register_resource(nested, uri="nested://resource", name="nested")
        server = MCPServer(name="test-server", version="1.0.0", registry=reg)

        result = await _run_request(server, JSONRPCRequest(id=1, method="resources/read", params={"uri": uri}))

        assert result == {"_error": {"code": INTERNAL_ERROR, "message": "Internal error", "data": None}}
        assert logged in caplog.text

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

        assert (result["isError"], result["content"][0]["text"]) == (True, "Error executing tool 'reader'")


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
            version,
        )
        assert result == {"_error": {"code": INVALID_PARAMS, "message": message, "data": None}}

    @pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"])
    async def test_prompts_get_type_error_inside_prompt_is_internal_error(self, version: str) -> None:
        reg = Registry()

        def broken(x: str) -> str:
            raise TypeError(SECRET)

        reg.register_prompt(broken)
        server = MCPServer(name="test-server", version="1.0.0", registry=reg)
        result = await _run_request(
            server,
            JSONRPCRequest(id=1, method="prompts/get", params={"name": "broken", "arguments": {"x": "a"}}),
            version,
        )
        assert result == {"_error": {"code": INTERNAL_ERROR, "message": "Internal error", "data": None}}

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


class TestContextNotifications:
    async def test_tool_can_send_log_notification(self, server: MCPServer) -> None:
        """Tools using ctx.info() send their notifications before the request's response."""
        registry = server.registry

        async def logging_tool(ctx: Context) -> str:
            await ctx.info("Processing request")
            return "done"

        registry.register_tool(logging_tool)

        result, notifications = await _run_request_with_notifications(
            server, JSONRPCRequest(id=1, method="tools/call", params={"name": "logging_tool", "arguments": {}})
        )

        assert result["content"] == [{"type": "text", "text": "done"}]
        assert [(n.method, n.params) for n in notifications] == [
            ("notifications/message", {"level": "info", "data": "Processing request"})
        ]

    async def test_without_a_sender_notifications_are_dropped(self, server: MCPServer) -> None:
        """A JSON response carries no notifications: the tool's go nowhere and the tool still succeeds."""

        async def logging_tool(ctx: Context) -> str:
            await ctx.info("Processing request")
            await ctx.report_progress(1, 2)
            return "done"

        server.registry.register_tool(logging_tool)

        result = await _run_request(
            server,
            JSONRPCRequest(
                id=1,
                method="tools/call",
                params={"name": "logging_tool", "arguments": {}, "_meta": {"progressToken": 1}},
            ),
        )

        assert (result["content"], result["isError"]) == ([{"type": "text", "text": "done"}], False)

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


LOG_LEVEL_KEY = "io.modelcontextprotocol/logLevel"


class TestRequestLogLevel:
    """2026-07-28, Logging, Per-request log level: "The server MUST NOT emit notifications/message for a request
    that does not include this field", and with it "MAY send notifications/message notifications at or above the
    requested level". Legacy versions have no per-request level: every log message is sent."""

    @pytest.fixture
    def log_server(self, server: MCPServer) -> MCPServer:
        async def chatty(ctx: Context) -> str:
            for level in ("debug", "info", "warning", "error"):
                await ctx.log(level, level)
            return "done"

        server.registry.register_tool(chatty)
        return server

    @staticmethod
    def _call(meta: dict[str, Any]) -> JSONRPCRequest:
        return JSONRPCRequest(id=1, method="tools/call", params={"name": "chatty", "arguments": {}, "_meta": meta})

    @pytest.mark.parametrize(
        ("level", "sent"),
        [
            ("debug", ["debug", "info", "warning", "error"]),
            ("info", ["info", "warning", "error"]),
            ("notice", ["warning", "error"]),
            ("warning", ["warning", "error"]),
            ("critical", []),
        ],
    )
    async def test_modern_request_gets_messages_at_or_above_its_level(
        self, log_server: MCPServer, level: str, sent: list[str]
    ) -> None:
        result, notifications = await _run_request_with_notifications(
            log_server, self._call({LOG_LEVEL_KEY: level}), "2026-07-28"
        )

        assert result["isError"] is False
        assert [n.params["level"] for n in notifications if n.params] == sent

    async def test_modern_request_without_level_gets_no_messages(self, log_server: MCPServer) -> None:
        result, notifications = await _run_request_with_notifications(log_server, self._call({}), "2026-07-28")

        assert (result["content"], notifications) == ([{"type": "text", "text": "done"}], [])

    @pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25"])
    async def test_legacy_request_gets_every_message(self, log_server: MCPServer, version: str) -> None:
        _, notifications = await _run_request_with_notifications(
            log_server, self._call({LOG_LEVEL_KEY: "error"}), version
        )

        assert [n.params["level"] for n in notifications if n.params] == ["debug", "info", "warning", "error"]


class TestSetLevel:
    """2025-11-25, Logging, Setting Log Level: "clients MAY send a logging/setLevel request", and Error Handling:
    "Invalid log level: -32602". Without sessions no later request keeps the level, so it changes nothing.
    2026-07-28 removes the method (Key Changes, Major changes, item 5)."""

    @pytest.mark.parametrize("version", ["2025-03-26", "2025-06-18", "2025-11-25"])
    async def test_known_level_gets_an_empty_result(self, server: MCPServer, version: str) -> None:
        request = JSONRPCRequest(id=1, method="logging/setLevel", params={"level": "notice"})

        assert await _run_request(server, request, version) == {}

    @pytest.mark.parametrize(
        "params",
        [{}, {"level": "verbose"}, {"level": "INFO"}, {"level": None}, {"level": ["info"]}, {"level": {"a": 1}}],
    )
    async def test_unknown_level_gets_invalid_params(self, server: MCPServer, params: dict[str, Any]) -> None:
        request = JSONRPCRequest(id=1, method="logging/setLevel", params=params)

        result = await _run_request(server, request, "2025-11-25")

        assert result["_error"]["code"] == INVALID_PARAMS

    async def test_method_is_unknown_at_2026_07_28(self, server: MCPServer) -> None:
        request = JSONRPCRequest(id=1, method="logging/setLevel", params={"level": "info"})

        result = await _run_request(server, request, "2026-07-28")

        assert result["_error"]["code"] == METHOD_NOT_FOUND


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
            version,
        )
        assert result == {"_error": {"code": INVALID_PARAMS, "message": "Invalid params: invalid cursor", "data": None}}

    @pytest.mark.parametrize("method", ["tools/list", "prompts/list", "resources/list", "resources/templates/list"])
    @pytest.mark.parametrize("params", [None, {}], ids=["no params", "empty params"])
    async def test_list_without_cursor_still_works(
        self, server: MCPServer, method: str, params: dict[str, Any] | None
    ) -> None:
        result = await _run_request(server, JSONRPCRequest(id=1, method=method, params=params))
        assert "_error" not in result


MODERN = "2026-07-28"


class TestResultShapes:
    async def test_initialize_result_has_exactly_the_fields_of_the_spec(self) -> None:
        server = MCPServer(name="test-server", version="2.0.0", instructions="Be kind")
        request = JSONRPCRequest(id=1, method="initialize", params={"protocolVersion": "2025-06-18"})

        assert await _run_request(server, request) == {
            "protocolVersion": "2025-06-18",
            "capabilities": {"logging": {}, "prompts": {}, "resources": {}, "tools": {}},
            "serverInfo": {"name": "test-server", "version": "2.0.0"},
            "instructions": "Be kind",
        }

    async def test_initialize_without_a_version_agrees_on_the_latest(self, server: MCPServer) -> None:
        result = await _run_request(server, JSONRPCRequest(id=1, method="initialize"))

        assert result["protocolVersion"] == LATEST_PROTOCOL_VERSION

    async def test_discover_lists_the_supported_versions_and_capabilities(self) -> None:
        server = MCPServer(instructions="Be kind")

        result = await _run_request(server, JSONRPCRequest(id=1, method="server/discover"), MODERN)

        assert result["supportedVersions"] == server.supported_versions
        assert result["capabilities"] == {"logging": {}, "prompts": {}, "resources": {}, "tools": {}}
        assert result["instructions"] == "Be kind"

    @pytest.mark.parametrize(
        ("method", "field"),
        [
            ("tools/list", "tools"),
            ("resources/list", "resources"),
            ("resources/templates/list", "resourceTemplates"),
            ("prompts/list", "prompts"),
        ],
    )
    async def test_log_names_the_field_a_list_leaves_out(
        self, method: str, field: str, caplog: pytest.LogCaptureFixture
    ) -> None:
        """2025-03-26 has no ``title``: the debug log says where in the result the server left it out."""
        registry = Registry()
        registry.register_tool(lambda: "x", name="t", title="T")
        registry.register_resource(lambda: "x", uri="t://r", name="r", title="R")
        registry.register_resource(lambda m: "x", uri="e://{m}", name="e", title="E")
        registry.register_prompt(lambda: "x", name="p", title="P")

        with caplog.at_level(logging.DEBUG, logger="aiohttp_mcp.protocol.versions"):
            result = await _run_request(MCPServer(registry=registry), JSONRPCRequest(id=1, method=method), "2025-03-26")

        assert "title" not in result[field][0]
        assert [r.getMessage() for r in caplog.records] == [f"Protocol 2025-03-26: removed {field}[0].title"]

    async def test_log_names_the_field_the_contents_of_a_resource_leave_out(
        self, caplog: pytest.LogCaptureFixture
    ) -> None:
        """A registry may return contents with ``_meta``, which 2025-03-26 does not have."""

        class MetaRegistry(Registry):
            async def read_resource(self, uri: AnyUrl | str) -> Iterable[ReadResourceContents]:
                return [TextResourceContents.model_validate({"uri": str(uri), "text": "x", "_meta": {"a": 1}})]

        request = JSONRPCRequest(id=1, method="resources/read", params={"uri": "t://r"})

        with caplog.at_level(logging.DEBUG, logger="aiohttp_mcp.protocol.versions"):
            result = await _run_request(MCPServer(registry=MetaRegistry()), request, "2025-03-26")

        assert result == {"contents": [{"uri": "t://r", "text": "x"}]}
        assert [r.getMessage() for r in caplog.records] == ["Protocol 2025-03-26: removed contents[0]._meta"]


class TestSubscriptionListen:
    def test_without_notifications_is_invalid_params(self, server: MCPServer) -> None:
        request = JSONRPCRequest(id=7, method="subscriptions/listen", params={})

        refusal = server.open_subscription(request, MODERN)

        assert isinstance(refusal, JSONRPCError)
        assert refusal.error.code == INVALID_PARAMS
        assert refusal.error.message == "Invalid params: notifications must be an object"

    def test_acknowledges_and_completes(self, server: MCPServer) -> None:
        request = JSONRPCRequest(id=7, method="subscriptions/listen", params={"notifications": {}})

        subscription = server.open_subscription(request, MODERN)

        assert subscription is not None
        assert not isinstance(subscription, JSONRPCError)
        assert subscription.acknowledgement.method == "notifications/subscriptions/acknowledged"
        assert subscription.completion.id == 7
        assert subscription.completion.result["resultType"] == "complete"
        assert "ttlMs" not in subscription.completion.result


class TestSetLevelMessage:
    async def test_unknown_level_says_so(self, server: MCPServer) -> None:
        request = JSONRPCRequest(id=1, method="logging/setLevel", params={"level": "verbose"})

        result = await _run_request(server, request, "2025-11-25")

        assert result["_error"]["message"] == "Invalid params: unknown log level"
