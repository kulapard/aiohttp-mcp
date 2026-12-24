"""Tests for aiohttp_mcp.protocol.registry — tool/resource/prompt registration and execution."""

import logging
from collections.abc import Callable
from typing import Any

import pytest

from aiohttp_mcp.protocol.context import Context
from aiohttp_mcp.protocol.contract import ArgModelBase
from aiohttp_mcp.protocol.func_metadata import InvalidSignature
from aiohttp_mcp.protocol.models import (
    Annotations,
    GetPromptResult,
    PromptMessage,
    TextContent,
    TextResourceContents,
    ToolAnnotations,
)
from aiohttp_mcp.protocol.registry import (
    PromptArgumentError,
    Registry,
    ToolError,
    _match_uri,
)

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def registry() -> Registry:
    return Registry()


# ---------------------------------------------------------------------------
# Tool registration & execution
# ---------------------------------------------------------------------------


async def test_register_duplicate_tool_warns(registry: Registry, caplog: pytest.LogCaptureFixture) -> None:
    async def tool_a(x: int) -> str:
        return str(x)

    registry.register_tool(tool_a, name="dup")
    with caplog.at_level(logging.WARNING):
        registry.register_tool(tool_a, name="dup")
    assert "already registered" in caplog.text


async def test_register_duplicate_tool_no_warn() -> None:
    reg = Registry(warn_on_duplicate_tools=False)

    async def tool_a(x: int) -> str:
        return str(x)

    reg.register_tool(tool_a, name="dup")
    # Should not raise or log any warning
    reg.register_tool(tool_a, name="dup")


@pytest.mark.parametrize("kind", ["tool", "prompt"])
async def test_refused_registration_does_not_warn_of_overwriting(
    registry: Registry, caplog: pytest.LogCaptureFixture, kind: str
) -> None:
    def accepted(x: int) -> str:
        return str(x)

    def refused(_x: int) -> str:
        return str(_x)

    register: Callable[..., None] = registry.register_tool if kind == "tool" else registry.register_prompt
    register(accepted, name="dup")
    with caplog.at_level(logging.WARNING), pytest.raises(InvalidSignature):
        register(refused, name="dup")
    assert "already registered" not in caplog.text


async def test_list_tools_does_not_rebuild_the_input_schema(
    registry: Registry, monkeypatch: pytest.MonkeyPatch
) -> None:
    def tool(x: int) -> str:
        return str(x)

    registry.register_tool(tool)

    def rebuilt() -> dict[str, Any]:
        raise AssertionError("the input schema is built at registration")

    monkeypatch.setattr(ArgModelBase, "clean_schema", rebuilt)
    [listed] = await registry.list_tools()
    assert listed.inputSchema["properties"] == {"x": {"title": "X", "type": "integer"}}


async def test_list_tools_carries_the_annotations(registry: Registry) -> None:
    def tool(x: int) -> str:
        return str(x)

    registry.register_tool(tool, annotations=ToolAnnotations(readOnlyHint=True))
    [listed] = await registry.list_tools()
    assert (listed.description, listed.annotations) == ("", ToolAnnotations(readOnlyHint=True))


def test_remove_unknown_tool_raises(registry: Registry) -> None:
    with pytest.raises(ValueError, match=r"^Unknown tool: missing$"):
        registry.remove_tool("missing")


async def test_call_sync_tool(registry: Registry) -> None:
    def sync_tool(x: int) -> str:
        return f"result-{x}"

    registry.register_tool(sync_tool)
    result = (await registry.call_tool("sync_tool", {"x": 42})).content
    assert len(result) == 1
    assert isinstance(result[0], TextContent)
    assert result[0].text == "result-42"


async def test_call_tool_raises_tool_error(registry: Registry) -> None:
    async def failing_tool() -> str:
        raise ToolError("intended failure")

    registry.register_tool(failing_tool)
    with pytest.raises(ToolError, match="intended failure"):
        await registry.call_tool("failing_tool", {})


async def test_call_tool_wraps_generic_error(registry: Registry) -> None:
    async def bad_tool() -> str:
        raise RuntimeError("oops")

    registry.register_tool(bad_tool)
    with pytest.raises(ToolError) as raised:
        await registry.call_tool("bad_tool", {})

    assert str(raised.value) == "Error executing tool 'bad_tool'"
    assert isinstance(raised.value.__cause__, RuntimeError)


async def test_call_tool_with_context_kwarg(registry: Registry) -> None:
    """Tool with ctx: Context parameter gets a fallback context when none is set."""

    async def ctx_tool(x: int, ctx: Context) -> str:
        return f"got-{x}"

    registry.register_tool(ctx_tool)
    result = (await registry.call_tool("ctx_tool", {"x": 1})).content
    assert isinstance(result[0], TextContent)
    assert result[0].text == "got-1"


# ---------------------------------------------------------------------------
# Resource registration & execution
# ---------------------------------------------------------------------------


async def test_register_duplicate_resource_warns(registry: Registry, caplog: pytest.LogCaptureFixture) -> None:
    async def res_fn() -> str:
        return "data"

    with caplog.at_level(logging.WARNING):
        registry.register_resource(res_fn, uri="res://dup")
        assert caplog.messages == []
        registry.register_resource(res_fn, uri="res://dup")
    assert caplog.messages == ["Resource 'res://dup' is already registered, overwriting"]


async def test_list_resources_carries_what_was_registered(registry: Registry) -> None:
    def documented(x: str = "") -> str:
        """From the docstring."""
        return x

    def undocumented(x: str = "") -> str:
        return x

    annotations = Annotations(audience=["user"], priority=0.5)
    registry.register_resource(documented, uri="res://doc", mime_type="text/plain", annotations=annotations)
    registry.register_resource(undocumented, uri="res://described", description="Given")
    registry.register_resource(undocumented, uri="res://bare")
    registry.register_resource(documented, uri="res://{x}", mime_type="text/csv", annotations=annotations)
    registry.register_resource(undocumented, uri="res://described/{x}", description="Given")
    registry.register_resource(undocumented, uri="res://bare/{x}")

    listed = [(str(r.uri), r.description, r.mimeType, r.annotations) for r in await registry.list_resources()]
    templates = [
        (t.uriTemplate, t.description, t.mimeType, t.annotations) for t in await registry.list_resource_templates()
    ]

    assert listed == [
        ("res://doc", "From the docstring.", "text/plain", annotations),
        ("res://described", "Given", None, None),
        ("res://bare", "", None, None),
    ]
    assert templates == [
        ("res://{x}", "From the docstring.", "text/csv", annotations),
        ("res://described/{x}", "Given", None, None),
        ("res://bare/{x}", "", None, None),
    ]


async def test_sync_resource_call(registry: Registry) -> None:
    def sync_resource() -> str:
        return "sync-data"

    registry.register_resource(sync_resource, uri="res://sync")
    result = await registry.read_resource("res://sync")
    contents = list(result)
    assert len(contents) == 1
    assert isinstance(contents[0], TextResourceContents)
    assert contents[0].text == "sync-data"


async def test_resource_with_context_fallback(registry: Registry) -> None:
    """Resource with ctx: Context gets a fallback context when none is active."""

    async def ctx_resource(ctx: Context) -> str:
        return "has-context"

    registry.register_resource(ctx_resource, uri="res://ctx")
    result = await registry.read_resource("res://ctx")
    contents = list(result)
    assert isinstance(contents[0], TextResourceContents)
    assert contents[0].text == "has-context"


async def test_resource_template_matching(registry: Registry) -> None:
    async def template_resource(name: str) -> str:
        return f"hello-{name}"

    registry.register_resource(template_resource, uri="data://{name}")
    result = await registry.read_resource("data://world")
    contents = list(result)
    assert isinstance(contents[0], TextResourceContents)
    assert contents[0].text == "hello-world"


async def test_read_resource_passes_a_template_that_does_not_match(registry: Registry) -> None:
    def item(name: str) -> str:
        return f"item-{name}"

    registry.register_resource(item, uri="other://{name}")
    registry.register_resource(item, uri="data://{name}")
    [contents] = await registry.read_resource("data://x")
    assert isinstance(contents, TextResourceContents)
    assert contents.text == "item-x"


async def test_read_resource_template_matches_before_a_final_newline(registry: Registry) -> None:
    def json_item(name: str) -> str:
        return f"json-{name}"

    def item(name: str) -> str:
        return f"item-{name}"

    registry.register_resource(json_item, uri="data://items/{name}.json")
    registry.register_resource(item, uri="data://items/{name}")
    [contents] = await registry.read_resource("data://items/book.json\n")
    assert isinstance(contents, TextResourceContents)
    assert contents.text == "json-book"


async def test_read_unknown_resource_raises(registry: Registry) -> None:
    with pytest.raises(ValueError, match="Unknown resource"):
        await registry.read_resource("res://nonexistent")


# ---------------------------------------------------------------------------
# Prompt registration & execution
# ---------------------------------------------------------------------------


async def test_register_duplicate_prompt_warns(registry: Registry, caplog: pytest.LogCaptureFixture) -> None:
    async def prompt_fn() -> str:
        return "prompt"

    registry.register_prompt(prompt_fn, name="dup")
    with caplog.at_level(logging.WARNING):
        registry.register_prompt(prompt_fn, name="dup")
    assert "already registered" in caplog.text


async def test_sync_prompt_call(registry: Registry) -> None:
    def sync_prompt() -> str:
        return "sync-prompt"

    registry.register_prompt(sync_prompt)
    result = await registry.get_prompt("sync_prompt")
    assert isinstance(result, GetPromptResult)
    content = result.messages[0].content
    assert isinstance(content, TextContent)
    assert content.text == "sync-prompt"


async def test_prompt_returns_get_prompt_result(registry: Registry) -> None:
    async def structured_prompt() -> GetPromptResult:
        return GetPromptResult(
            messages=[
                PromptMessage(role="user", content=TextContent(text="structured")),
            ]
        )

    registry.register_prompt(structured_prompt)
    result = await registry.get_prompt("structured_prompt")
    content = result.messages[0].content
    assert isinstance(content, TextContent)
    assert content.text == "structured"


async def test_prompt_returns_list(registry: Registry) -> None:
    async def list_prompt() -> list[PromptMessage]:
        return [
            PromptMessage(role="user", content=TextContent(text="from-list")),
        ]

    registry.register_prompt(list_prompt)
    result = await registry.get_prompt("list_prompt")
    content = result.messages[0].content
    assert isinstance(content, TextContent)
    assert content.text == "from-list"


async def test_prompt_returns_string(registry: Registry) -> None:
    async def str_prompt() -> str:
        return "simple text"

    registry.register_prompt(str_prompt)
    result = await registry.get_prompt("str_prompt")
    assert result.messages[0].role == "user"
    content = result.messages[0].content
    assert isinstance(content, TextContent)
    assert content.text == "simple text"


async def test_prompt_with_context_fallback(registry: Registry) -> None:
    async def ctx_prompt(ctx: Context) -> str:
        return "has-context"

    registry.register_prompt(ctx_prompt)
    result = await registry.get_prompt("ctx_prompt")
    content = result.messages[0].content
    assert isinstance(content, TextContent)
    assert content.text == "has-context"


async def test_get_unknown_prompt_raises(registry: Registry) -> None:
    with pytest.raises(ValueError, match="Unknown prompt"):
        await registry.get_prompt("nonexistent")


def _all_kinds(b: str, *args: str, c: str = "c", d: str, ctx: Context, **kwargs: str) -> str:
    return "ok"


async def test_list_prompts_advertises_only_arguments_a_client_can_pass(registry: Registry) -> None:
    # *args, **kwargs and the context parameter cannot be passed by name; positional-only ones are refused (#226)
    registry.register_prompt(_all_kinds)
    (prompt,) = await registry.list_prompts()
    assert prompt.arguments is not None
    assert [(arg.name, arg.required) for arg in prompt.arguments] == [("b", True), ("c", False), ("d", True)]


async def test_get_prompt_names_every_missing_argument(registry: Registry) -> None:
    def p(x: str, y: str, *, k: str) -> str:
        return x + y + k

    registry.register_prompt(p)
    with pytest.raises(PromptArgumentError, match=r"^Missing required argument for prompt 'p': x, y, k$"):
        await registry.get_prompt("p", {})


async def test_list_prompts_of_a_prompt_without_parameters_or_description(registry: Registry) -> None:
    def bare() -> str:
        return ""

    registry.register_prompt(bare)
    [prompt] = await registry.list_prompts()
    assert (prompt.description, prompt.arguments) == ("", None)


async def test_get_prompt_names_each_argument_that_does_not_convert(registry: Registry) -> None:
    def p(n: int, items: list[int]) -> str:
        return ""

    registry.register_prompt(p)
    with pytest.raises(PromptArgumentError) as raised:
        await registry.get_prompt("p", {"n": "x", "items": '[1, "y"]'})
    assert str(raised.value) == (
        "Invalid argument for prompt 'p': n: Input should be a valid integer, unable to parse string as an integer; "
        "items.1: Input should be a valid integer, unable to parse string as an integer"
    )


async def test_get_prompt_rejects_unexpected_argument(registry: Registry) -> None:
    def p(x: str) -> str:
        return x

    registry.register_prompt(p)
    with pytest.raises(PromptArgumentError, match=r"^Unexpected argument for prompt 'p': y, z$"):
        await registry.get_prompt("p", {"x": "1", "y": "2", "z": "3"})


async def test_get_prompt_with_var_keyword_accepts_any_argument(registry: Registry) -> None:
    def p(x: str, **extra: str) -> str:
        return f"{x} {extra}"

    registry.register_prompt(p)
    result = await registry.get_prompt("p", {"x": "1", "y": "2"})
    content = result.messages[0].content
    assert isinstance(content, TextContent)
    assert content.text == "1 {'y': '2'}"


# ---------------------------------------------------------------------------
# URI template matching
# ---------------------------------------------------------------------------


def test_match_uri_success() -> None:
    result = _match_uri("data://{name}", "data://foo")
    assert result == {"name": "foo"}


def test_match_uri_multiple_params() -> None:
    result = _match_uri("data://{org}/{repo}", "data://acme/widgets")
    assert result == {"org": "acme", "repo": "widgets"}


def test_match_uri_no_match() -> None:
    result = _match_uri("data://{name}", "other://foo")
    assert result is None
