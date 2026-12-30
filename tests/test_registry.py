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
    TextContent,
    TextResourceContents,
    ToolAnnotations,
)
from aiohttp_mcp.protocol.registry import (
    PromptArgumentError,
    Registry,
    ToolError,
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


async def test_call_tool_wraps_generic_error(registry: Registry) -> None:
    async def bad_tool() -> str:
        raise RuntimeError("oops")

    registry.register_tool(bad_tool)
    with pytest.raises(ToolError) as raised:
        await registry.call_tool("bad_tool", {})

    assert str(raised.value) == "Error executing tool 'bad_tool'"
    assert isinstance(raised.value.__cause__, RuntimeError)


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


async def test_resource_with_context_fallback(registry: Registry) -> None:
    """Resource with ctx: Context gets a fallback context when none is active."""

    async def ctx_resource(ctx: Context) -> str:
        return "has-context"

    registry.register_resource(ctx_resource, uri="res://ctx")
    result = await registry.read_resource("res://ctx")
    contents = list(result)
    assert isinstance(contents[0], TextResourceContents)
    assert contents[0].text == "has-context"


async def test_every_listed_uri_reads_its_resource(registry: Registry) -> None:
    """The list has each URI as pydantic normalizes it: a client reads that one, an application the one it wrote."""
    listed_as = {
        "res://plain": "res://plain",
        "https://example.com": "https://example.com/",
        "https://Example.com:443/a": "https://example.com/a",
        "file:///my notes.txt": "file:///my%20notes.txt",
        "docs://é": "docs://%C3%A9",
    }

    def by_name(name: str) -> str:
        return f"template {name}"

    # Registered first, and it matches the listed URI of my notes.txt
    registry.register_resource(by_name, uri="file:///{name}")
    for uri in listed_as:
        registry.register_resource(lambda uri=uri: uri, uri=uri, name=uri)

    assert {r.name: str(r.uri) for r in await registry.list_resources()} == listed_as
    for uri, listed in listed_as.items():
        for requested in (uri, listed):
            [contents] = await registry.read_resource(requested)
            assert isinstance(contents, TextResourceContents)
            assert contents.text == uri


async def test_read_resource_passes_a_resource_whose_uri_is_not_a_url(registry: Registry) -> None:
    registry.register_resource(lambda: "notes", uri="notes", name="notes")
    registry.register_resource(lambda: "home", uri="https://example.com", name="home")

    [contents] = await registry.read_resource("https://example.com/")
    assert isinstance(contents, TextResourceContents)
    assert contents.text == "home"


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


async def test_prompt_with_context_fallback(registry: Registry) -> None:
    async def ctx_prompt(ctx: Context) -> str:
        return "has-context"

    registry.register_prompt(ctx_prompt)
    result = await registry.get_prompt("ctx_prompt")
    content = result.messages[0].content
    assert isinstance(content, TextContent)
    assert content.text == "has-context"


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


# ---------------------------------------------------------------------------
# URI template matching
# ---------------------------------------------------------------------------
