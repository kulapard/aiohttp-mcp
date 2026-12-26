import logging
import pickle
from collections.abc import Callable
from typing import Any

import pytest
from aiohttp import web
from pydantic import ValidationError

from aiohttp_mcp import AiohttpMCP, Annotations, Icon, ResourceNotFoundError, Tool, ToolAnnotations, ToolError
from aiohttp_mcp.protocol.models import (
    SERVER_INFO_META_KEY,
    JSONRPCRequest,
    JSONRPCResponse,
    TextContent,
    TextResourceContents,
)

from .utils import register_mcp_resources


async def test_list_tools(mcp: AiohttpMCP) -> None:
    register_mcp_resources(mcp)

    tools: list[Tool] = await mcp.list_tools()
    assert len(tools) == 1
    tool: Tool = tools[0]
    assert tool.name == "echo_tool"
    assert tool.description == "Echo a message as a tool"
    assert "message" in tool.inputSchema["properties"]


async def test_tool_with_title() -> None:
    mcp = AiohttpMCP()

    @mcp.tool(name="titled_tool", title="My Tool Title", description="My tool description")
    def my_tool(arg: str) -> str:
        """Tool docstring"""
        return f"Result: {arg}"

    tools = await mcp.list_tools()
    assert len(tools) == 1
    tool = tools[0]
    assert tool.name == "titled_tool"
    assert tool.title == "My Tool Title"
    assert tool.description == "My tool description"


async def test_call_tool(mcp: AiohttpMCP) -> None:
    register_mcp_resources(mcp)

    call_result = (await mcp.call_tool("echo_tool", {"message": "test message"})).content
    assert len(call_result) == 1
    content = call_result[0]
    assert isinstance(content, TextContent)
    assert content.text == "Tool echo: test message"


async def test_list_resources(mcp: AiohttpMCP) -> None:
    register_mcp_resources(mcp)

    resources = await mcp.list_resources()
    assert len(resources) == 1

    static_resource = resources[0]
    assert str(static_resource.uri) == "config://my-config"
    assert static_resource.name == "config_resource"
    assert static_resource.description == "Return a config resource. This is static resource"


async def test_list_resource_templates(mcp: AiohttpMCP) -> None:
    register_mcp_resources(mcp)

    templates = await mcp.list_resource_templates()
    assert len(templates) == 1

    template = templates[0]
    assert template.uriTemplate == "echo://{message}"
    assert template.name == "echo_resource"
    assert template.description == "Echo a message as a resource. The is template resource"


async def test_list_prompts(mcp: AiohttpMCP) -> None:
    register_mcp_resources(mcp)

    prompts = await mcp.list_prompts()
    assert len(prompts) == 1

    prompt = prompts[0]
    assert prompt.name == "echo_prompt"
    assert prompt.description == "Create an echo prompt"
    assert prompt.arguments is not None
    assert len(prompt.arguments) == 1
    assert prompt.arguments[0].name == "message"
    assert prompt.arguments[0].required is True


async def test_read_resource(mcp: AiohttpMCP) -> None:
    register_mcp_resources(mcp)

    static_resource = await mcp.read_resource("config://my-config")
    contents = list(static_resource)
    assert len(contents) == 1
    content = contents[0]
    assert isinstance(content, TextResourceContents)
    assert content.text == "This is a config resource"
    assert content.mimeType == "text/plain"

    template_resource = await mcp.read_resource("echo://test-message")
    contents = list(template_resource)
    assert len(contents) == 1
    content = contents[0]
    assert isinstance(content, TextResourceContents)
    assert content.text == "Resource echo: test-message"
    assert content.mimeType == "text/plain"


async def test_get_prompt(mcp: AiohttpMCP) -> None:
    register_mcp_resources(mcp)

    prompt_result = await mcp.get_prompt("echo_prompt", {"message": "test message"})
    assert len(prompt_result.messages) == 1
    assert prompt_result.messages[0].role == "user"
    assert isinstance(prompt_result.messages[0].content, TextContent)
    assert prompt_result.messages[0].content.text == "Please process this message: test message"


async def test_app_property_error_before_setup() -> None:
    mcp = AiohttpMCP()

    with pytest.raises(RuntimeError, match=r"Application has not been built yet. Call `setup_app\(\)` first."):
        _ = mcp.app


async def test_setup_app_twice_error() -> None:
    mcp = AiohttpMCP()
    app1 = web.Application()
    app2 = web.Application()

    mcp.setup_app(app1)
    assert mcp.app is app1

    with pytest.raises(RuntimeError, match=r"^Application has already been set\. Cannot set it again\.$"):
        mcp.setup_app(app2)


async def test_add_tool() -> None:
    mcp = AiohttpMCP()

    def my_function(message: str) -> str:
        """Process a message."""
        return f"Processed: {message}"

    icon = Icon(src="https://example.com/icon.png")
    annotations = ToolAnnotations(readOnlyHint=True)
    mcp.add_tool(
        my_function,
        name="my_tool",
        title="My Tool",
        description="A test tool",
        annotations=annotations,
        icons=[icon],
    )

    tools = await mcp.list_tools()
    assert len(tools) == 1
    assert tools[0].name == "my_tool"
    assert tools[0].title == "My Tool"
    assert tools[0].description == "A test tool"
    assert tools[0].annotations == annotations
    assert tools[0].icons == [icon]

    result = (await mcp.call_tool("my_tool", {"message": "test"})).content
    assert len(result) == 1


class Forecast:
    def __call__(self) -> str:
        return "sunny"

    def tomorrow(self) -> str:
        return "rain"


async def test_default_name_of_a_callable_that_is_not_a_function() -> None:
    mcp = AiohttpMCP()
    mcp.add_tool(Forecast())
    mcp.add_tool(Forecast().tomorrow)

    assert [tool.name for tool in await mcp.list_tools()] == ["Forecast", "tomorrow"]


async def test_remove_tool() -> None:
    mcp = AiohttpMCP()

    @mcp.tool(name="test_tool")
    def my_tool(arg: str) -> str:
        return f"Result: {arg}"

    tools = await mcp.list_tools()
    assert len(tools) == 1
    assert tools[0].name == "test_tool"

    mcp.remove_tool("test_tool")

    tools = await mcp.list_tools()
    assert len(tools) == 0


async def test_tool_with_enhanced_parameters() -> None:
    mcp = AiohttpMCP()

    icon = Icon(src="https://example.com/icon.png")
    annotations = ToolAnnotations(readOnlyHint=True)

    @mcp.tool(
        name="enhanced_tool",
        title="Enhanced Tool",
        description="Tool with extra parameters",
        annotations=annotations,
        icons=[icon],
    )
    def enhanced_tool(value: int) -> int:
        """Enhanced tool."""
        return value * 2

    tools = await mcp.list_tools()
    assert len(tools) == 1
    tool = tools[0]
    assert tool.name == "enhanced_tool"
    assert tool.title == "Enhanced Tool"
    assert tool.annotations == annotations
    assert tool.icons == [icon]


async def test_resource_with_enhanced_parameters() -> None:
    mcp = AiohttpMCP()

    icon = Icon(src="https://example.com/icon.png")
    annotations = Annotations(audience=["user"])

    @mcp.resource(
        "test://resource",
        name="test_resource",
        title="Test Resource",
        description="Enhanced resource",
        mime_type="text/markdown",
        icons=[icon],
        annotations=annotations,
    )
    def read() -> str:
        """Docstring the description replaces."""
        return "resource content"

    resources = await mcp.list_resources()
    assert len(resources) == 1
    resource = resources[0]
    assert resource.name == "test_resource"
    assert resource.title == "Test Resource"
    assert resource.description == "Enhanced resource"
    assert resource.mimeType == "text/markdown"
    assert resource.icons == [icon]
    assert resource.annotations == annotations


async def test_prompt_with_enhanced_parameters() -> None:
    mcp = AiohttpMCP()

    icon = Icon(src="https://example.com/icon.png")

    @mcp.prompt(
        name="enhanced_prompt",
        title="Enhanced Prompt",
        description="Prompt with icons",
        icons=[icon],
    )
    def ask(value: str) -> str:
        """Docstring the description replaces."""
        return f"Prompt: {value}"

    prompts = await mcp.list_prompts()
    assert len(prompts) == 1
    prompt = prompts[0]
    assert prompt.name == "enhanced_prompt"
    assert prompt.title == "Enhanced Prompt"
    assert prompt.description == "Prompt with icons"
    assert prompt.icons == [icon]


async def test_get_context() -> None:
    mcp = AiohttpMCP()

    # get_context() should raise ValueError when no context is set
    with pytest.raises(ValueError, match="No MCP context"):
        mcp.get_context()


async def test_server_property() -> None:
    mcp = AiohttpMCP()

    server = mcp.server
    assert server is not None


async def test_call_tool_with_nonexistent_tool() -> None:
    mcp = AiohttpMCP()

    with pytest.raises(ToolError, match="Unknown tool"):
        await mcp.call_tool("nonexistent_tool", {})


async def test_get_prompt_with_nonexistent_prompt() -> None:
    mcp = AiohttpMCP()

    with pytest.raises(ValueError, match="Unknown prompt"):
        await mcp.get_prompt("nonexistent_prompt", {})


async def test_get_prompt_with_missing_argument_raises_value_error() -> None:
    # A missing argument used to raise Python's TypeError from the call
    mcp = AiohttpMCP()

    @mcp.prompt()
    def p(x: str) -> str:
        return x

    with pytest.raises(ValueError, match="Missing required argument for prompt 'p': x"):
        await mcp.get_prompt("p", {})


async def test_read_resource_with_invalid_uri() -> None:
    mcp = AiohttpMCP()

    with pytest.raises(ValueError, match="Unknown resource"):
        await mcp.read_resource("invalid://nonexistent")


async def test_read_resource_whose_function_reports_it_missing() -> None:
    mcp = AiohttpMCP()

    @mcp.resource("report://{n}")
    def report(n: int) -> str:
        raise ResourceNotFoundError()

    with pytest.raises(ResourceNotFoundError, match=r"^Unknown resource: report://007$") as raised:
        await mcp.read_resource("report://007")

    assert raised.value.uri == "report://007"


def test_resource_not_found_error_can_be_pickled() -> None:
    """A resource function may do its work in a ``ProcessPoolExecutor``, which pickles what the work raises."""
    error = pickle.loads(pickle.dumps(ResourceNotFoundError()))

    assert (error.uri, str(error)) == (None, "Unknown resource")


async def test_add_resource_directly() -> None:
    mcp = AiohttpMCP()

    async def my_resource() -> str:
        return "resource-data"

    mcp.add_resource(my_resource, uri="res://direct", title="Direct")
    resources = await mcp.list_resources()
    assert len(resources) == 1
    assert str(resources[0].uri) == "res://direct"
    assert resources[0].title == "Direct"

    result = list(await mcp.read_resource("res://direct"))
    assert isinstance(result[0], TextResourceContents)
    assert result[0].text == "resource-data"


async def test_add_prompt_directly() -> None:
    mcp = AiohttpMCP()

    async def my_prompt() -> str:
        return "prompt-text"

    mcp.add_prompt(my_prompt, name="direct_prompt")
    prompts = await mcp.list_prompts()
    assert len(prompts) == 1
    assert prompts[0].name == "direct_prompt"

    result = await mcp.get_prompt("direct_prompt")
    content = result.messages[0].content
    assert isinstance(content, TextContent)
    assert content.text == "prompt-text"


@pytest.mark.parametrize(
    ("method", "served_version", "server_info_of"),
    [
        ("initialize", "2025-03-26", lambda result: result["serverInfo"]),
        ("server/discover", "2026-07-28", lambda result: result["_meta"][SERVER_INFO_META_KEY]),
        ("tools/list", "2026-07-28", lambda result: result["_meta"][SERVER_INFO_META_KEY]),
    ],
)
async def test_server_info_carries_the_version(
    method: str, served_version: str, server_info_of: Callable[[dict[str, Any]], Any]
) -> None:
    """The version given to AiohttpMCP reaches every serverInfo: initialize, server/discover and 2026-07-28 _meta."""
    mcp = AiohttpMCP(name="versioned-server", version="2.3.4")
    params = {"protocolVersion": served_version} if method == "initialize" else None

    response = await mcp.server.handle_request(JSONRPCRequest(id=1, method=method, params=params), served_version)

    assert isinstance(response, JSONRPCResponse)
    assert server_info_of(response.result) == {"name": "versioned-server", "version": "2.3.4"}


@pytest.mark.parametrize(
    "args",
    [
        # 0.7.x: name, instructions, debug, log_level, warn_on_duplicate_resources, warn_on_duplicate_tools,
        # warn_on_duplicate_prompts; 1.0 has no log_level, so the fourth and later arguments would bind one place left
        ("weather", None, False, "INFO"),
        ("weather", None, False, "INFO", False),
        ("weather", None, False, "INFO", False, False),
        ("weather", None, False, "INFO", False, False, False),
    ],
    ids=["four", "five", "six", "seven"],
)
def test_a_0_7_call_with_more_than_three_positionals_raises(args: tuple[Any, ...]) -> None:
    """A 0.7.x call that passes log_level or a later argument positionally raises TypeError (#213)."""
    with pytest.raises(TypeError, match="positional"):
        AiohttpMCP(*args)


def test_version_that_is_not_a_string_raises_at_construction() -> None:
    """A version such as an unset environment variable fails when the server is built, not on each request."""
    version: Any = None
    with pytest.raises(ValidationError, match="version"):
        AiohttpMCP(version=version)


def test_defaults_warn_of_duplicates_and_leave_the_log_level(caplog: pytest.LogCaptureFixture) -> None:
    def forecast() -> str:
        return "sunny"

    with caplog.at_level(logging.WARNING, logger="aiohttp_mcp"):
        mcp = AiohttpMCP()
        assert logging.getLogger("aiohttp_mcp").level == logging.WARNING
        for _ in range(2):
            mcp.add_tool(forecast)
            mcp.add_resource(forecast, "weather://forecast")
            mcp.add_prompt(forecast)

    assert caplog.messages == [
        "Tool 'forecast' is already registered, overwriting",
        "Resource 'weather://forecast' is already registered, overwriting",
        "Prompt 'forecast' is already registered, overwriting",
    ]


@pytest.mark.parametrize(
    ("resources", "tools", "prompts", "warning"),
    [
        (True, False, False, "Resource 'weather://forecast' is already registered, overwriting"),
        (False, True, False, "Tool 'forecast' is already registered, overwriting"),
        (False, False, True, "Prompt 'forecast' is already registered, overwriting"),
    ],
    ids=["resources", "tools", "prompts"],
)
async def test_three_positionals_and_every_keyword(
    caplog: pytest.LogCaptureFixture, resources: bool, tools: bool, prompts: bool, warning: str
) -> None:
    """name, instructions and debug stay positional, at the places 0.7.x had them; the rest are keywords.

    One flag at a time is on, and debug differs from its default, so each one shows where it went."""
    package_logger = logging.getLogger("aiohttp_mcp")
    previous_level = package_logger.level
    # An earlier test may have left the logger at DEBUG, which would hide a debug that does nothing
    package_logger.setLevel(logging.WARNING)
    try:
        mcp = AiohttpMCP(
            "weather",
            "Use the tools",
            True,
            warn_on_duplicate_resources=resources,
            warn_on_duplicate_tools=tools,
            warn_on_duplicate_prompts=prompts,
            version="2.3.4",
        )
        assert package_logger.level == logging.DEBUG
    finally:
        package_logger.setLevel(previous_level)

    def forecast() -> str:
        return "sunny"

    with caplog.at_level(logging.WARNING, logger="aiohttp_mcp"):
        for _ in range(2):
            mcp.add_tool(forecast)
            mcp.add_resource(forecast, "weather://forecast")
            mcp.add_prompt(forecast)
    assert [record.getMessage() for record in caplog.records] == [warning]
    assert (mcp.server.name, mcp.server.version) == ("weather", "2.3.4")

    response = await mcp.server.handle_request(JSONRPCRequest(id=1, method="server/discover"), "2026-07-28")

    assert isinstance(response, JSONRPCResponse)
    assert response.result["_meta"][SERVER_INFO_META_KEY] == {"name": "weather", "version": "2.3.4"}
    assert response.result["instructions"] == "Use the tools"
