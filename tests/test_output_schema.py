"""Tests for structured return types (BaseModel, dataclass) and outputSchema generation."""

import dataclasses
import datetime
import enum
import functools
import inspect
import json
import logging
import math
import pathlib
import sys
from collections.abc import Callable, Iterable, Sequence
from typing import Annotated, Any, Literal, NewType, TypedDict, cast

import pytest
import typing_extensions
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    GetCoreSchemaHandler,
    PlainSerializer,
    RootModel,
    Tag,
    WithJsonSchema,
    field_serializer,
    model_validator,
)
from pydantic_core import CoreSchema

from aiohttp_mcp import AiohttpMCP
from aiohttp_mcp.protocol.func_metadata import InvalidSignature
from aiohttp_mcp.protocol.models import CallToolResult, Content, ImageContent, TextContent
from aiohttp_mcp.protocol.registry import Registry, ToolError
from aiohttp_mcp.protocol.server import MCPServer

from .utils import CONTENT_BLOCKS, MAYBE_COUNT_SCHEMA, NODE_SCHEMA, Node, content_block_tool, request_result

if sys.version_info >= (3, 12):
    from typing import TypeAliasType, TypeVar

# -- Test models --


class UserModel(BaseModel):
    name: str
    email: str


class NestedModel(BaseModel):
    user: UserModel
    role: str


@dataclasses.dataclass
class UserDC:
    name: str
    email: str


@dataclasses.dataclass
class UserDCWithDefaults:
    name: str
    email: str
    age: int = 25


INT_SCHEMA = {"type": "integer"}


# -- What a client at a version gets --


async def published_schema(server: MCPServer, version: str) -> Any:
    """The ``outputSchema`` of the server's one tool in ``tools/list``, or None without one."""
    [tool] = (await request_result(server, "tools/list", {}, version))["tools"]
    return tool.get("outputSchema")


async def sent_result(server: MCPServer, version: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
    """The ``content`` and ``structuredContent`` of a call of the server's one tool."""
    [tool] = (await request_result(server, "tools/list", {}, version))["tools"]
    params = {"name": tool["name"], "arguments": arguments or {}}
    result = await request_result(server, "tools/call", params, version)
    assert result["isError"] is False, result
    return {key: result[key] for key in ("content", "structuredContent") if key in result}


def text_block(text: str) -> dict[str, Any]:
    return {"type": "text", "text": text}


# -- Tests: outputSchema generation --


class TestOutputSchemaGeneration:
    """Test that outputSchema is generated from return type annotations."""

    async def test_basemodel_return_generates_output_schema(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user(user_id: str) -> UserModel:
            return UserModel(name="Alice", email="a@b.com")

        tools = await mcp.list_tools()
        assert len(tools) == 1
        schema = tools[0].outputSchema
        assert schema == {
            "properties": {
                "name": {"title": "Name", "type": "string"},
                "email": {"title": "Email", "type": "string"},
            },
            "required": ["name", "email"],
            "title": "UserModel",
            "type": "object",
        }

    async def test_dataclass_return_generates_output_schema(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user(user_id: str) -> UserDC:
            return UserDC(name="Alice", email="a@b.com")

        tools = await mcp.list_tools()
        assert len(tools) == 1
        schema = tools[0].outputSchema
        assert schema == {
            "properties": {
                "name": {"title": "Name", "type": "string"},
                "email": {"title": "Email", "type": "string"},
            },
            "required": ["name", "email"],
            "title": "UserDC",
            "type": "object",
        }

    async def test_dataclass_with_defaults_in_schema(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserDCWithDefaults:
            return UserDCWithDefaults(name="Alice", email="a@b.com")

        tools = await mcp.list_tools()
        schema = tools[0].outputSchema
        assert schema is not None
        assert schema["properties"]["name"] == {"title": "Name", "type": "string"}
        assert schema["properties"]["email"] == {"title": "Email", "type": "string"}
        assert schema["properties"]["age"] == {"default": 25, "title": "Age", "type": "integer"}
        assert schema["required"] == ["name", "email"]

    async def test_nested_model_generates_output_schema(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_admin() -> NestedModel:
            return NestedModel(user=UserModel(name="Alice", email="a@b.com"), role="admin")

        tools = await mcp.list_tools()
        schema = tools[0].outputSchema
        assert schema is not None
        assert schema["type"] == "object"
        assert schema["required"] == ["user", "role"]
        assert schema["properties"]["role"] == {"title": "Role", "type": "string"}
        assert schema["properties"]["user"] == {"$ref": "#/$defs/UserModel"}
        assert "$defs" in schema
        assert schema["$defs"]["UserModel"] == {
            "properties": {
                "name": {"title": "Name", "type": "string"},
                "email": {"title": "Email", "type": "string"},
            },
            "required": ["name", "email"],
            "title": "UserModel",
            "type": "object",
        }

    @pytest.mark.parametrize("annotation", [str, int, bool, float, list[str], str | None, None])
    async def test_non_object_return_has_no_output_schema_at_2025_11_25(self, annotation: Any) -> None:
        mcp = AiohttpMCP()

        def tool_fn() -> Any:
            return None

        tool_fn.__annotations__["return"] = annotation
        mcp.add_tool(tool_fn)

        assert await published_schema(mcp.server, "2025-11-25") is None

    async def test_dict_return_generates_output_schema(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def data() -> dict[str, int]:
            return {"key": 1}

        tools = await mcp.list_tools()
        assert tools[0].outputSchema == {
            "additionalProperties": {"type": "integer"},
            "type": "object",
        }

    async def test_any_return_no_output_schema(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def anything() -> Any:
            return "whatever"

        tools = await mcp.list_tools()
        assert tools[0].outputSchema is None

    async def test_no_return_annotation_no_output_schema(self) -> None:
        mcp = AiohttpMCP()

        mcp.add_tool(_no_annotation_tool)

        tools = await mcp.list_tools()
        assert tools[0].outputSchema is None


def _no_annotation_tool(msg: str):  # type: ignore[no-untyped-def]
    """Tool without return annotation — defined at module level to avoid mypy error."""
    return msg


# -- Tests: error paths --


class TestErrorPaths:
    """Return types without a schema, and values that do not match theirs."""

    async def test_unsupported_annotation_returns_no_schema(self, caplog: pytest.LogCaptureFixture) -> None:
        """A class pydantic has no schema for gives a tool no outputSchema, with a warning (#217's table)."""

        class Opaque:
            pass

        def tool_fn() -> Opaque:
            return Opaque()

        registry = Registry()
        registry.register_tool(tool_fn)

        [tool] = await registry.list_tools()
        assert tool.outputSchema is None
        assert "Could not generate an output schema for Tool 'tool_fn'" in caplog.text

    async def test_object_that_is_no_model_raises_tool_error(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return object()  # type: ignore[return-value]

        with pytest.raises(ToolError, match="does not match its output schema"):
            await mcp.call_tool("get_user", {})


# -- Tests: serialization --


class TestStructuredReturnSerialization:
    """Test that BaseModel and dataclass return values are serialized to JSON."""

    async def test_basemodel_return_serialized_to_json(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return UserModel(name="Alice", email="a@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Alice", "email": "a@b.com"}

    async def test_dataclass_return_serialized_to_json(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserDC:
            return UserDC(name="Bob", email="b@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Bob", "email": "b@b.com"}

    async def test_dataclass_with_defaults_serialized(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserDCWithDefaults:
            return UserDCWithDefaults(name="Alice", email="a@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Alice", "email": "a@b.com", "age": 25}

    async def test_nested_model_serialized_to_json(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_admin() -> NestedModel:
            return NestedModel(user=UserModel(name="Alice", email="a@b.com"), role="admin")

        result = (await mcp.call_tool("get_admin", {})).content
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {
            "user": {"name": "Alice", "email": "a@b.com"},
            "role": "admin",
        }

    async def test_basemodel_not_str_repr(self) -> None:
        """Ensure BaseModel is not serialized via str() which produces a repr."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return UserModel(name="Alice", email="a@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        content = result[0]
        assert isinstance(content, TextContent)
        # str(UserModel(...)) produces "name='Alice' email='a@b.com'" — must NOT appear
        assert "name='Alice'" not in content.text

    async def test_dataclass_not_str_repr(self) -> None:
        """Ensure dataclass is not serialized via str() which produces a repr."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserDC:
            return UserDC(name="Alice", email="a@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        content = result[0]
        assert isinstance(content, TextContent)
        # str(UserDC(...)) produces "UserDC(name='Alice', email='a@b.com')" — must NOT appear
        assert "UserDC(" not in content.text

    async def test_async_tool_with_basemodel_return(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        async def get_user() -> UserModel:
            return UserModel(name="Async", email="async@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Async", "email": "async@b.com"}

    async def test_async_tool_with_dataclass_return(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        async def get_user() -> UserDC:
            return UserDC(name="Async", email="async@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Async", "email": "async@b.com"}


# -- Tests: backward compatibility --


class TestBackwardCompatibility:
    """Ensure existing return types still work unchanged."""

    async def test_str_return_unchanged(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def echo(msg: str) -> str:
            return msg

        result = (await mcp.call_tool("echo", {"msg": "hello"})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert content.text == "hello"

    async def test_dict_return_unchanged(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def data() -> dict[str, str]:
            return {"key": "value"}

        result = (await mcp.call_tool("data", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"key": "value"}

    async def test_list_return_is_one_json_text(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def items() -> list[str]:
            return ["a", "b"]

        result = await mcp.call_tool("items", {})
        assert result.content == [TextContent(text='["a","b"]')]

    @pytest.mark.parametrize("value", ["raw string", TextContent(text="custom")], ids=["str", "content-block"])
    async def test_value_that_is_not_the_annotated_model_is_a_tool_error(self, value: Any) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return cast("UserModel", value)

        with pytest.raises(ToolError, match="does not match its output schema"):
            await mcp.call_tool("get_user", {})

    async def test_tool_returning_dict_even_with_model_annotation(self) -> None:
        """If the tool has a model annotation but returns a dict, it should still work."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return {"name": "Alice", "email": "a@b.com"}  # type: ignore[return-value]

        result = (await mcp.call_tool("get_user", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Alice", "email": "a@b.com"}

    async def test_optional_basemodel_return_serialized(self) -> None:
        """Optional[BaseModel] should serialize the model to JSON, not str() repr."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel | None:
            return UserModel(name="Alice", email="a@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Alice", "email": "a@b.com"}

    async def test_optional_basemodel_return_none(self) -> None:
        """Optional[BaseModel] returning None should work."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel | None:
            return None

        result = (await mcp.call_tool("get_user", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert content.text == "null"

    async def test_optional_dataclass_return_serialized(self) -> None:
        """Optional[dataclass] should serialize the dataclass to JSON."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserDC | None:
            return UserDC(name="Bob", email="b@b.com")

        result = (await mcp.call_tool("get_user", {})).content
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Bob", "email": "b@b.com"}

    async def test_list_basemodel_return_serialized(self) -> None:
        """list[BaseModel] is one text with a JSON array."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_users() -> list[UserModel]:
            return [UserModel(name="Alice", email="a@b.com"), UserModel(name="Bob", email="b@b.com")]

        result = (await mcp.call_tool("get_users", {})).content
        assert len(result) == 1
        assert isinstance(result[0], TextContent)
        assert json.loads(result[0].text) == [
            {"name": "Alice", "email": "a@b.com"},
            {"name": "Bob", "email": "b@b.com"},
        ]


@pytest.mark.parametrize("block", [block for block, _ in CONTENT_BLOCKS.values()], ids=list(CONTENT_BLOCKS))
async def test_content_block_return_goes_to_content_unchanged(block: Content) -> None:
    registry = Registry()
    registry.register_tool(content_block_tool(block), name="block")

    tools = await registry.list_tools()
    assert tools[0].outputSchema is None
    assert await registry.call_tool("block", {}) == CallToolResult(content=[block])


class CheckedText(TextContent):
    @model_validator(mode="after")
    def check(self) -> "CheckedText":
        return self


# Other ways to annotate a TextContent return
TEXT_CONTENT_ANNOTATIONS = [
    pytest.param(Annotated[TextContent, "note"], id="annotated"),
    pytest.param(Annotated[TextContent, AfterValidator(lambda v: v)], id="annotated-validator"),
    pytest.param(Annotated["TextContent", "note"], id="annotated-forward-ref"),
    # -> "TextContent" under `from __future__ import annotations` is stored quoted twice
    pytest.param("'TextContent'", id="quoted-under-postponed-evaluation"),
    pytest.param(CheckedText, id="subclass-with-validator"),
    pytest.param(
        typing_extensions.TypeAliasType("Checked", CheckedText), id="extensions-alias-of-a-subclass-with-validator"
    ),
    pytest.param(
        typing_extensions.TypeAliasType(
            "Outer", Annotated[typing_extensions.TypeAliasType("Inner", CheckedText), "note"]
        ),
        id="extensions-alias-of-an-annotated-alias",
    ),
]
if sys.version_info >= (3, 12):
    T = TypeVar("T")
    TEXT_CONTENT_ANNOTATIONS += [
        pytest.param(TypeAliasType("Block", TextContent), id="type-alias"),
        pytest.param(TypeAliasType("Block", Annotated["TextContent", "note"]), id="type-alias-forward-ref"),
        pytest.param(TypeAliasType("Noted", Annotated[T, "note"], type_params=(T,))[TextContent], id="generic-alias"),
    ]


@pytest.mark.parametrize("annotation", TEXT_CONTENT_ANNOTATIONS)
async def test_content_block_annotated_otherwise_goes_to_content_unchanged(annotation: Any) -> None:
    async def block() -> Any:
        return TextContent(text="hi")

    block.__annotations__["return"] = annotation
    registry = Registry()
    registry.register_tool(block)

    tools = await registry.list_tools()
    assert tools[0].outputSchema is None
    assert await registry.call_tool("block", {}) == CallToolResult(content=[TextContent(text="hi")])


@pytest.mark.skipif(sys.version_info < (3, 12), reason="type statement needs Python 3.12")
async def test_cyclic_alias_registers_without_output_schema() -> None:
    # An alias of an undefined name is refused (#217): tests/test_annotation_resolution.py
    namespace: dict[str, Any] = {}
    exec("type Alias = Alias", namespace)

    async def tool_fn() -> Any:
        return "hi"

    tool_fn.__annotations__["return"] = namespace["Alias"]
    registry = Registry()
    registry.register_tool(tool_fn, name="alias")

    tools = await registry.list_tools()
    assert tools[0].outputSchema is None
    assert await registry.call_tool("alias", {}) == CallToolResult(content=[TextContent(text="hi")])


async def test_own_class_named_like_a_content_block_is_not_one() -> None:
    # A tool module with its own TextContent, which registry.py's namespace must not override
    namespace: dict[str, Any] = {"Annotated": Annotated, "TypedDict": typing_extensions.TypedDict}
    exec(
        "class TextContent(TypedDict):\n"
        "    text: str\n"
        "\n"
        "async def own() -> Annotated['TextContent', 'note']:\n"
        "    return {'text': 'hi'}\n",
        namespace,
    )
    registry = Registry()
    registry.register_tool(namespace["own"])

    tools = await registry.list_tools()
    result = await registry.call_tool("own", {})
    assert (tools[0].outputSchema is not None, result.structuredContent) == (True, {"text": "hi"})


@pytest.mark.parametrize("first", ["block", "own"])
async def test_same_forward_reference_in_two_modules_resolves_in_each(first: str) -> None:
    # Up to Python 3.13 equal Annotated[...] expressions share one ForwardRef across modules
    source = "async def tool() -> Annotated['TextContent', 'note']:\n    return {result}\n"
    namespaces: dict[str, dict[str, Any]] = {
        "block": {"Annotated": Annotated, "TextContent": TextContent},
        "own": {"Annotated": Annotated, "TypedDict": typing_extensions.TypedDict},
    }
    exec(source.format(result="TextContent(text='hi')"), namespaces["block"])
    exec("class TextContent(TypedDict):\n    text: str\n\n" + source.format(result="{'text': 'hi'}"), namespaces["own"])
    registry = Registry()
    for name in sorted(namespaces, key=lambda name: name != first):
        registry.register_tool(namespaces[name]["tool"], name=name)

    schemas = {tool.name: tool.outputSchema is not None for tool in await registry.list_tools()}
    own_result = await registry.call_tool("own", {})
    assert schemas == {"block": False, "own": True}
    assert await registry.call_tool("block", {}) == CallToolResult(content=[TextContent(text="hi")])
    assert own_result.structuredContent == {"text": "hi"}


# A tool module whose return annotation names its own TypedDict in a forward reference (issue #150).
# The tool modules here use typing_extensions.TypedDict, which pydantic requires before Python 3.12
OWN_TYPED_DICT_TOOLS = [
    # Shares its name with a content block that registry.py imports
    pytest.param("TextContent", "Annotated['TextContent', 'note']", id="named-like-a-content-block"),
    # Defined nowhere but in the tool's module
    pytest.param("OnlyHere", "Annotated['OnlyHere', 'note']", id="defined-only-in-the-tool-module"),
]


def own_typed_dict_tool(
    class_name: str, annotation: str, typed_dict: Any = typing_extensions.TypedDict
) -> Callable[..., Any]:
    namespace: dict[str, Any] = {"Annotated": Annotated, "Field": Field, "TypedDict": typed_dict}
    exec(
        f"class {class_name}(TypedDict):\n"
        "    text: str\n"
        "\n"
        f"async def own() -> {annotation}:\n"
        "    return {'text': 'hi'}\n",
        namespace,
    )
    return cast("Callable[..., Any]", namespace["own"])


def text_schema(title: str) -> dict[str, Any]:
    return {
        "properties": {"text": {"title": "Text", "type": "string"}},
        "required": ["text"],
        "title": title,
        "type": "object",
    }


@pytest.mark.parametrize(("class_name", "annotation"), OWN_TYPED_DICT_TOOLS)
async def test_forward_reference_in_return_type_resolves_in_the_tool_module(
    class_name: str, annotation: str, caplog: pytest.LogCaptureFixture
) -> None:
    registry = Registry()
    registry.register_tool(own_typed_dict_tool(class_name, annotation))

    tools = await registry.list_tools()
    result = await registry.call_tool("own", {})
    assert tools[0].outputSchema == text_schema(class_name)
    assert result == CallToolResult(content=[TextContent(text='{"text":"hi"}')], structuredContent={"text": "hi"})
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


@pytest.mark.parametrize(("class_name", "annotation"), OWN_TYPED_DICT_TOOLS)
async def test_forward_reference_in_return_type_has_no_output_schema_at_2025_03_26(
    class_name: str, annotation: str
) -> None:
    registry = Registry()
    registry.register_tool(own_typed_dict_tool(class_name, annotation))

    server = MCPServer(registry=registry)

    assert await published_schema(server, "2025-03-26") is None
    assert await sent_result(server, "2025-03-26") == {"content": [text_block('{"text":"hi"}')]}


async def test_annotated_metadata_shapes_the_schema_of_a_forward_reference() -> None:
    annotation = "Annotated['OnlyHere', Field(description='A note')]"
    registry = Registry()
    registry.register_tool(own_typed_dict_tool("OnlyHere", annotation))

    tools = await registry.list_tools()
    assert tools[0].outputSchema == {
        "$defs": {"OnlyHere": text_schema("OnlyHere")},
        "$ref": "#/$defs/OnlyHere",
        "description": "A note",
    }


@pytest.mark.skipif(sys.version_info >= (3, 12), reason="pydantic takes typing.TypedDict from Python 3.12")
async def test_forward_reference_to_a_typing_typed_dict_before_python_3_12_has_no_output_schema(
    caplog: pytest.LogCaptureFixture,
) -> None:
    registry = Registry()
    registry.register_tool(own_typed_dict_tool("TextContent", "Annotated['TextContent', 'note']", TypedDict))

    tools = await registry.list_tools()
    assert tools[0].outputSchema is None
    assert await registry.call_tool("own", {}) == CallToolResult(content=[TextContent(text='{"text":"hi"}')])
    assert "typing_extensions.TypedDict" in caplog.text


class Payload(typing_extensions.TypedDict):
    text: str


class ScoredText(TextContent):
    score: int = 5


async def test_data_of_a_tool_that_returns_a_call_result_matches_its_schema() -> None:
    """A block's own field is not in the schema, which allows no other (ADR 0005)."""

    def tool() -> CallToolResult:
        return CallToolResult(content=[ScoredText(text="hi")])

    mcp = AiohttpMCP()
    mcp.add_tool(tool, name="tool")

    [listed] = await mcp.list_tools()
    data = (await mcp.call_tool("tool", {})).structuredContent

    assert listed.outputSchema is not None
    assert listed.outputSchema["$defs"]["TextContent"]["additionalProperties"] is False
    assert data["content"] == [TextContent(text="hi").model_dump(mode="json", by_alias=True)]


SCHEMA_ONLY_RESULT = CallToolResult(content=[TextContent(text='{"text":"hi"}')], structuredContent={"text": "hi"})


async def test_return_type_comes_from_an_explicit_signature() -> None:
    async def tool() -> dict[str, object]:
        return {"text": "hi", "internal": 42}

    tool.__signature__ = inspect.signature(tool).replace(return_annotation=Payload)  # type: ignore[attr-defined]
    registry = Registry()
    registry.register_tool(tool)

    tools = await registry.list_tools()
    assert tools[0].outputSchema == text_schema("Payload")
    assert await registry.call_tool("tool", {}) == SCHEMA_ONLY_RESULT


async def test_return_type_of_a_wrapper_comes_from_the_wrapped_function_module() -> None:
    # The wrapped function's forward reference names a class its own module defines, the wrapper's does not
    original = own_typed_dict_tool("OnlyHere", "Annotated['OnlyHere', 'note']")

    @functools.wraps(original, assigned=())
    async def tool() -> dict[str, object]:
        return {"text": "hi", "internal": 42}

    registry = Registry()
    registry.register_tool(tool, name="tool")

    tools = await registry.list_tools()
    assert tools[0].outputSchema == text_schema("OnlyHere")
    assert await registry.call_tool("tool", {}) == SCHEMA_ONLY_RESULT


# -- Tests: the module a partial or a callable instance resolves its return annotation in (issue #217) --
# A name the tool module does not define is refused: tests/test_annotation_resolution.py


def own_icon_partial() -> Callable[..., Any]:
    return functools.partial(own_typed_dict_tool("Icon", "Annotated['Icon', 'note']"))


def own_icon_callable_instance() -> Callable[..., Any]:
    namespace: dict[str, Any] = {"Annotated": Annotated, "TypedDict": typing_extensions.TypedDict}
    exec(
        "class Icon(TypedDict):\n"
        "    text: str\n"
        "\n"
        "class Own:\n"
        "    def __call__(self) -> Annotated['Icon', 'note']:\n"
        "        return {'text': 'hi'}\n",
        namespace,
    )
    return cast("Callable[..., Any]", namespace["Own"]())


def own_icon_partial_of_a_callable_instance() -> Callable[..., Any]:
    return functools.partial(own_icon_callable_instance())


def own_icon_classmethod_instance() -> Callable[..., Any]:
    namespace: dict[str, Any] = {"Annotated": Annotated, "TypedDict": typing_extensions.TypedDict}
    exec(
        "class Icon(TypedDict):\n"
        "    text: str\n"
        "\n"
        "class Own:\n"
        "    @classmethod\n"
        "    def __call__(cls) -> Annotated['Icon', 'note']:\n"
        "        return {'text': 'hi'}\n",
        namespace,
    )
    return cast("Callable[..., Any]", namespace["Own"]())


@pytest.mark.parametrize(
    "make_tool",
    [
        own_icon_partial,
        own_icon_callable_instance,
        own_icon_partial_of_a_callable_instance,
        own_icon_classmethod_instance,
    ],
    ids=["partial", "callable-instance", "partial-of-a-callable-instance", "classmethod-call"],
)
async def test_forward_reference_resolves_in_the_module_a_partial_or_callable_instance_comes_from(
    make_tool: Callable[[], Callable[..., Any]], caplog: pytest.LogCaptureFixture
) -> None:
    # The tool's module defines its own Icon, which the MCP Icon registry.py imports must not override
    registry = Registry()
    registry.register_tool(make_tool(), name="own")

    tools = await registry.list_tools()
    assert tools[0].outputSchema == text_schema("Icon")
    assert await registry.call_tool("own", {}) == SCHEMA_ONLY_RESULT
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


async def test_partial_with_its_own_signature_whose_function_wraps_it_back_registers() -> None:
    # inspect.signature stops at the partial's explicit __signature__; a walk that goes on from it never ends
    def base() -> Payload:
        return {"text": "hi"}

    tool = functools.partial(base)
    tool.__signature__ = inspect.signature(base)  # type: ignore[attr-defined]
    base.__wrapped__ = tool  # type: ignore[attr-defined]
    registry = Registry()
    registry.register_tool(tool, name="cycle")

    tools = await registry.list_tools()
    assert tools[0].outputSchema == text_schema("Payload")
    assert await registry.call_tool("cycle", {}) == SCHEMA_ONLY_RESULT


async def test_partial_whose_signature_is_none_resolves_in_its_function_module() -> None:
    # inspect.signature goes on to the partial's func when __signature__ is None
    tool = functools.partial(own_typed_dict_tool("OnlyHere", "Annotated['OnlyHere', 'note']"))
    tool.__signature__ = None  # type: ignore[attr-defined]
    registry = Registry()
    registry.register_tool(tool, name="own")

    tools = await registry.list_tools()
    assert tools[0].outputSchema == text_schema("OnlyHere")
    assert await registry.call_tool("own", {}) == SCHEMA_ONLY_RESULT


async def test_wrapper_whose_signature_is_none_resolves_in_its_own_module() -> None:
    # inspect.signature does not go on to __wrapped__ when there is a __signature__, though it is None
    tool = own_typed_dict_tool("OnlyHere", "Annotated['OnlyHere', 'note']")
    tool.__wrapped__ = lambda: None  # type: ignore[attr-defined]
    tool.__signature__ = None  # type: ignore[attr-defined]
    registry = Registry()
    registry.register_tool(tool, name="own")

    tools = await registry.list_tools()
    assert tools[0].outputSchema == text_schema("OnlyHere")
    assert await registry.call_tool("own", {}) == SCHEMA_ONLY_RESULT


@pytest.mark.parametrize("registered", ["partial", "function"])
def test_partial_whose_function_wraps_it_back_is_refused(registered: str) -> None:
    def base() -> int:
        return 1

    tool = functools.partial(base)
    base.__wrapped__ = tool  # type: ignore[attr-defined]

    with pytest.raises(InvalidSignature, match=r"^Tool 'cycle' "):
        Registry().register_tool(tool if registered == "partial" else base, name="cycle")


# -- Tests: structured results for any return type at 2026-07-28 (issue #101) --

LEGACY_VERSIONS = ["2025-03-26", "2025-06-18", "2025-11-25"]
# The versions that send structuredContent
STRUCTURED_VERSIONS = ["2025-06-18", "2025-11-25", "2026-07-28"]


@pytest.mark.parametrize(("version", "expected"), [*[(v, None) for v in LEGACY_VERSIONS], ("2026-07-28", INT_SCHEMA)])
async def test_int_return_has_output_schema_only_at_2026_07_28(version: str, expected: Any) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def count() -> int:
        return 3

    assert await published_schema(mcp.server, version) == expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        *[(v, {"content": [text_block("3")]}) for v in LEGACY_VERSIONS],
        ("2026-07-28", {"content": [text_block("3")], "structuredContent": 3}),
    ],
)
async def test_int_return_is_structured_content_only_at_2026_07_28(version: str, expected: dict[str, Any]) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def count() -> int:
        return 3

    assert await sent_result(mcp.server, version) == expected


def maybe_count(n: int | None = None) -> int | None:
    return n


def tags() -> list[str]:
    return ["a", "b"]


def flag() -> bool:
    return True


def maybe_name(name: str | None = "hi") -> str | None:
    return name


def choice() -> Literal["a", "b"]:
    return "a"


class Color(enum.StrEnum):
    RED = "red"


def color() -> Color:
    return Color.RED


def day() -> datetime.date:
    return datetime.date(2027, 1, 1)


PathId = NewType("PathId", pathlib.PurePosixPath)
Checked = NewType("Checked", Annotated[str, AfterValidator(str.upper)])
Shout = Annotated[int, PlainSerializer(lambda n: "HI" + "!" * n, return_type=str)]


class Label(RootModel[str]):
    pass


class Name(str):
    """A class of its own, though pydantic describes it as ``str``."""

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: GetCoreSchemaHandler) -> CoreSchema:
        return handler(str)


# Types that only go out as a string: they keep their schema, and their serializer is used


def path() -> pathlib.PurePosixPath:
    return pathlib.PurePosixPath("/a")


def path_id() -> PathId:
    return PathId(pathlib.PurePosixPath("/a"))


def shout() -> Shout:
    return 1


def checked() -> Checked:
    return Checked("hi")


def label() -> Label:
    return Label("hi")


def name() -> Name:
    return Name("hi")


def annotated_name() -> Annotated[Name, "note"]:
    return Name("hi")


# Tool, arguments, outputSchema and structuredContent at 2026-07-28, and the JSON text at every version
NON_OBJECT_RESULTS = [
    pytest.param(maybe_count, {}, MAYBE_COUNT_SCHEMA, None, "null", id="none"),
    pytest.param(maybe_count, {"n": 3}, MAYBE_COUNT_SCHEMA, 3, "3", id="int"),
    pytest.param(tags, {}, {"items": {"type": "string"}, "type": "array"}, ["a", "b"], '["a","b"]', id="list"),
    pytest.param(flag, {}, {"type": "boolean"}, True, "true", id="bool"),
    # Only str itself is left without a schema: types whose value is a string get one, and quoted JSON text
    pytest.param(maybe_name, {}, {"anyOf": [{"type": "string"}, {"type": "null"}]}, "hi", '"hi"', id="optional-str"),
    pytest.param(choice, {}, {"enum": ["a", "b"], "type": "string"}, "a", '"a"', id="literal"),
    pytest.param(color, {}, {"enum": ["red"], "title": "Color", "type": "string"}, "red", '"red"', id="str-enum"),
    pytest.param(path, {}, {"format": "path", "type": "string"}, "/a", '"/a"', id="path"),
    pytest.param(path_id, {}, {"format": "path", "type": "string"}, "/a", '"/a"', id="new-type-of-path"),
    pytest.param(shout, {}, {"type": "string"}, "HI!", '"HI!"', id="serializer-to-str"),
    pytest.param(checked, {}, {"type": "string"}, "HI", '"HI"', id="new-type-with-a-validator"),
    pytest.param(label, {}, {"title": "Label", "type": "string"}, "hi", '"hi"', id="root-model-of-str"),
    pytest.param(name, {}, {"type": "string"}, "hi", '"hi"', id="class-described-as-str"),
    pytest.param(annotated_name, {}, {"type": "string"}, "hi", '"hi"', id="annotated-class-described-as-str"),
    pytest.param(day, {}, {"format": "date", "type": "string"}, "2027-01-01", '"2027-01-01"', id="date"),
]


@pytest.mark.parametrize(("fn", "arguments", "schema", "structured", "text"), NON_OBJECT_RESULTS)
async def test_non_object_return_is_structured_only_at_2026_07_28(
    fn: Callable[..., Any], arguments: dict[str, Any], schema: Any, structured: Any, text: str
) -> None:
    mcp = AiohttpMCP()
    mcp.add_tool(fn, name="tool")

    [public] = await mcp.list_tools()
    schemas = [await published_schema(mcp.server, v) for v in [*LEGACY_VERSIONS, "2026-07-28"]]
    legacy = [await sent_result(mcp.server, v, arguments) for v in LEGACY_VERSIONS]
    modern = await sent_result(mcp.server, "2026-07-28", arguments)

    assert (public.outputSchema, schemas) == (schema, [None, None, None, schema])
    assert legacy == [{"content": [text_block(text)]}] * 3
    assert modern == {"content": [text_block(text)], "structuredContent": structured}


async def test_recursive_model_is_structured_only_at_2026_07_28() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def tree() -> Node:
        return Node(value=1, children=[Node(value=2)])

    [public] = await mcp.list_tools()
    schemas = [await published_schema(mcp.server, v) for v in [*LEGACY_VERSIONS, "2026-07-28"]]
    legacy = [await sent_result(mcp.server, v) for v in LEGACY_VERSIONS]
    modern = await sent_result(mcp.server, "2026-07-28")

    value = {"value": 1, "children": [{"value": 2, "children": []}]}
    content = [text_block(json.dumps(value, separators=(",", ":")))]
    assert (public.outputSchema, schemas) == (NODE_SCHEMA, [None, None, None, NODE_SCHEMA])
    assert legacy == [{"content": content}] * 3
    assert modern == {"content": content, "structuredContent": value}


TEXT_LIKE_RETURNS = [
    pytest.param(str, "hi", "hi", id="str"),
    pytest.param(Annotated[str, "note"], "hi", "hi", id="annotated-str"),
    pytest.param(bytes, b"hi", "hi", id="bytes"),
    pytest.param(None, None, "null", id="none"),
    pytest.param(type(None), None, "null", id="none-type"),
    pytest.param(Any, 3, "3", id="any"),
]
TEXT_LIKE_RETURNS += [
    pytest.param(typing_extensions.TypeAliasType("Text", str), "hi", "hi", id="extensions-alias"),
    pytest.param(typing_extensions.TypeAliasType("Raw", bytes), b"hi", "hi", id="alias-of-bytes"),
    # Strings, which only pydantic reads
    pytest.param(typing_extensions.TypeAliasType("Raw", "bytes"), b"hi", "hi", id="alias-of-quoted-bytes"),
    pytest.param(typing_extensions.TypeAliasType("Nothing", "None"), None, "null", id="alias-of-quoted-none"),
    pytest.param(typing_extensions.TypeAliasType("Anything", "Any"), 3, "3", id="alias-of-quoted-any"),
]
if sys.version_info >= (3, 12):
    TEXT_LIKE_RETURNS += [
        pytest.param(TypeAliasType("Text", Annotated[str, "note"]), "hi", "hi", id="type-alias"),
        pytest.param(TypeAliasType("Identity", T, type_params=(T,))[str], "hi", "hi", id="generic-alias"),
    ]


@pytest.mark.parametrize(("annotation", "value", "text"), TEXT_LIKE_RETURNS)
async def test_text_like_return_has_no_structured_content_at_2026_07_28(annotation: Any, value: Any, text: str) -> None:
    async def tool_fn() -> Any:
        return value

    tool_fn.__annotations__["return"] = annotation
    mcp = AiohttpMCP()
    mcp.add_tool(tool_fn, name="tool")

    tools = await mcp.list_tools()
    assert tools[0].outputSchema is None
    assert await mcp.call_tool("tool", {}) == CallToolResult(content=[TextContent(text=text)])


HI = TextContent(text="hi")

# Return annotations that hold a content block in a list, sequence or union
CONTENT_BLOCK_HOLDERS = [
    pytest.param(list[TextContent], [HI], id="list"),
    pytest.param(Sequence[Content], [HI], id="sequence"),
    pytest.param(Iterable[TextContent], [HI], id="iterable"),
    pytest.param(TextContent | None, HI, id="optional"),
    pytest.param(Content, HI, id="union"),
    pytest.param(str | TextContent, HI, id="union-with-str"),
    pytest.param(list[TextContent] | None, [HI], id="optional-list"),
    pytest.param(Annotated[list[TextContent], "note"], [HI], id="annotated-list"),
    pytest.param(list["TextContent"], [HI], id="list-forward-ref"),
]
CONTENT_BLOCK_HOLDERS += [
    pytest.param(typing_extensions.TypeAliasType("Blocks", list[TextContent]), [HI], id="extensions-alias")
]
if sys.version_info >= (3, 12):
    CONTENT_BLOCK_HOLDERS += [
        pytest.param(TypeAliasType("Blocks", list[TextContent]), [HI], id="type-alias"),
        pytest.param(TypeAliasType("Blocks", list[T], type_params=(T,))[TextContent], [HI], id="generic-alias"),
    ]


@pytest.mark.parametrize(("annotation", "value"), CONTENT_BLOCK_HOLDERS)
async def test_content_blocks_in_a_list_or_union_go_to_content_unchanged(annotation: Any, value: Any) -> None:
    async def tool_fn() -> Any:
        return value

    tool_fn.__annotations__["return"] = annotation
    mcp = AiohttpMCP()
    mcp.add_tool(tool_fn, name="blocks")

    [tool] = await mcp.list_tools()

    assert tool.outputSchema is None
    assert await mcp.call_tool("blocks", {}) == CallToolResult(content=[HI])


# pydantic's core schema gives each choice of their union with its tag
TaggedBlock = Annotated[TextContent, Tag("block")]
TaggedCount = Annotated[int, Tag("count")]
# A recursive alias Python 3.11 can spell
NestedBlocks = typing_extensions.TypeAliasType("NestedBlocks", "list[NestedBlocks] | TextContent")


@pytest.mark.parametrize(
    ("annotation", "value"),
    [
        pytest.param(list[Annotated[TextContent, WithJsonSchema({"type": "object"})]], [HI], id="own-json-schema"),
        # A validator wraps the model
        pytest.param(list[Annotated[TextContent, AfterValidator(lambda v: v)]], [HI], id="list-of-annotated"),
        pytest.param(Annotated[TextContent, AfterValidator(lambda v: v)] | None, HI, id="optional-annotated"),
        # The schema refers back to itself
        pytest.param(NestedBlocks, HI, id="recursive-extensions-alias"),
        # Strings, which only pydantic reads
        pytest.param(typing_extensions.TypeAliasType("X", "TextContent | None"), HI, id="quoted-optional"),
        pytest.param(typing_extensions.TypeAliasType("X", "Iterable[TextContent]"), [HI], id="quoted-iterable"),
        pytest.param(typing_extensions.TypeAliasType("X", "TaggedBlock | TaggedCount"), HI, id="quoted-tagged-union"),
    ],
)
async def test_content_block_below_annotated_or_a_reference_goes_to_content_unchanged(
    annotation: Any, value: Any
) -> None:
    async def tool_fn() -> Any:
        return value

    tool_fn.__annotations__["return"] = annotation
    mcp = AiohttpMCP()
    mcp.add_tool(tool_fn, name="blocks")

    [tool] = await mcp.list_tools()

    assert tool.outputSchema is None
    assert await mcp.call_tool("blocks", {}) == CallToolResult(content=[HI])


async def test_value_not_matching_its_schema_is_a_tool_error_at_every_version() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def count() -> int:
        return "many"  # type: ignore[return-value]

    for version in [*LEGACY_VERSIONS, "2026-07-28"]:
        result = await request_result(mcp.server, "tools/call", {"name": "count"}, version)
        assert result["isError"] is True
        assert result["content"] == [text_block("Tool output does not match its output schema")]


class Note(BaseModel):
    body: TextContent


class Blocks(RootModel[list[TextContent]]):
    pass


async def test_root_model_of_content_blocks_is_data() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def blocks() -> Blocks | None:
        return Blocks([HI])

    result = await mcp.call_tool("blocks", {})

    assert result.structuredContent[0]["text"] == "hi"


@pytest.mark.parametrize(
    ("annotation", "value"),
    [
        pytest.param(dict[str, TextContent], {"note": HI}, id="dict"),
        pytest.param(Note, Note(body=HI), id="model-field"),
        pytest.param(dict[str, Blocks], {"notes": Blocks([HI])}, id="root-model-in-a-dict"),
    ],
)
async def test_content_block_inside_an_object_keeps_its_object_schema(annotation: Any, value: Any) -> None:
    async def tool_fn() -> Any:
        return value

    tool_fn.__annotations__["return"] = annotation
    mcp = AiohttpMCP()
    mcp.add_tool(tool_fn, name="tool")

    schemas = [await published_schema(mcp.server, v) for v in STRUCTURED_VERSIONS]
    results = [await sent_result(mcp.server, v) for v in STRUCTURED_VERSIONS]

    assert [schema and schema["type"] for schema in schemas] == ["object"] * 3
    assert ["structuredContent" in result for result in results] == [True] * 3


@pytest.mark.skipif(sys.version_info < (3, 12), reason="type statement needs Python 3.12")
async def test_recursive_type_alias_is_structured_only_at_2026_07_28() -> None:
    namespace: dict[str, Any] = {}
    exec("type Nested = list[Nested] | int", namespace)

    async def nested() -> Any:
        return [1, [2]]

    nested.__annotations__["return"] = namespace["Nested"]
    mcp = AiohttpMCP()
    mcp.add_tool(nested)

    legacy = [await published_schema(mcp.server, v) for v in LEGACY_VERSIONS]

    assert legacy == [None] * 3
    assert await published_schema(mcp.server, "2026-07-28") is not None
    assert await sent_result(mcp.server, "2026-07-28") == {
        "content": [text_block("[1,[2]]")],
        "structuredContent": [1, [2]],
    }


async def test_value_that_is_no_object_breaks_a_hand_written_object_schema() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def items() -> Annotated[list[int], WithJsonSchema({"type": "object"})]:
        return [1]

    with pytest.raises(ToolError) as raised:
        await mcp.call_tool("items", {})

    assert str(raised.value) == "Tool output does not match its output schema"
    assert str(raised.value.__cause__) == "not an object"


# -- Tests: the annotation decides the data at every version (issue #251) --


class Public(BaseModel):
    name: str


class Internal(Public):
    secret: str


INTERNAL = Internal(name="a", secret="s")


@pytest.mark.parametrize("version", [*LEGACY_VERSIONS, "2026-07-28"])
@pytest.mark.parametrize(
    ("annotation", "value", "text"),
    [
        pytest.param(Public, INTERNAL, '{"name":"a"}', id="model"),
        pytest.param(Public | None, INTERNAL, '{"name":"a"}', id="optional-model"),
        pytest.param(list[Public], [INTERNAL], '[{"name":"a"}]', id="list-of-models"),
        pytest.param(dict[str, Public], {"x": INTERNAL}, '{"x":{"name":"a"}}', id="dict-of-models"),
    ],
)
async def test_field_the_annotation_does_not_declare_stays_out(
    annotation: Any, value: Any, text: str, version: str
) -> None:
    def tool_fn() -> Any:
        return value

    tool_fn.__annotations__["return"] = annotation
    mcp = AiohttpMCP()
    mcp.add_tool(tool_fn, name="tool")

    result = await sent_result(mcp.server, version)

    assert result["content"] == [text_block(text)]
    assert "secret" not in json.dumps(result)


@pytest.mark.parametrize(
    ("annotation", "value", "content"),
    [
        # The documented limit: next to a content block a model has no schema, so no field is left out (#239)
        pytest.param(Public | TextContent, INTERNAL, ['{"name":"a","secret":"s"}'], id="model-or-block"),
        pytest.param(list[TextContent], [HI, Public(name="a")], ["hi", '{"name":"a"}'], id="model-in-a-list-of-blocks"),
        pytest.param(TextContent, Public(name="a"), ['{"name":"a"}'], id="model-for-a-block"),
        pytest.param(int | TextContent, "42", ["42"], id="str-for-an-int"),
    ],
)
async def test_value_of_a_tool_that_returns_blocks_goes_out_by_what_it_is(
    annotation: Any, value: Any, content: list[str]
) -> None:
    def tool_fn() -> Any:
        return value

    tool_fn.__annotations__["return"] = annotation
    mcp = AiohttpMCP()
    mcp.add_tool(tool_fn, name="tool")

    assert await mcp.call_tool("tool", {}) == CallToolResult(content=[TextContent(text=text) for text in content])


async def test_block_in_a_nested_list_is_data() -> None:
    """Only a list of blocks is content: one level further down a block is part of the value (review of PR #253)."""
    mcp = AiohttpMCP()

    @mcp.tool()
    def pairs() -> list[tuple[Public, TextContent]]:
        return [(INTERNAL, HI)]

    [tool] = await mcp.list_tools()
    result = await mcp.call_tool("pairs", {})

    assert tool.outputSchema is not None
    assert result.structuredContent == [[{"name": "a"}, HI.model_dump(mode="json", by_alias=True)]]


class Renamed(BaseModel):
    user_id: int = Field(serialization_alias="userId")


class Shown:
    def __str__(self) -> str:
        return "custom-repr"


BLOCK = TextContent(text="block")
IMAGE = ImageContent(data="abc", mimeType="image/png")


@pytest.mark.parametrize(
    ("value", "content"),
    [
        pytest.param("hello", [TextContent(text="hello")], id="str"),
        pytest.param({"key": "\u00e9"}, [TextContent(text='{"key":"\u00e9"}')], id="dict"),
        pytest.param(["hello", 42], [TextContent(text='["hello",42]')], id="list"),
        pytest.param([], [TextContent(text="[]")], id="empty-list"),
        pytest.param(None, [TextContent(text="null")], id="none"),
        pytest.param(True, [TextContent(text="true")], id="bool"),
        pytest.param(b"hi", [TextContent(text="hi")], id="bytes"),
        pytest.param(datetime.date(2027, 1, 1), [TextContent(text='"2027-01-01"')], id="date"),
        pytest.param(INTERNAL, [TextContent(text='{"name":"a","secret":"s"}')], id="model"),
        pytest.param(Renamed(user_id=1), [TextContent(text='{"userId":1}')], id="model-with-an-alias"),
        pytest.param(Shown(), [TextContent(text='"custom-repr"')], id="arbitrary-object"),
        pytest.param(BLOCK, [BLOCK], id="block"),
        pytest.param([BLOCK, IMAGE], [BLOCK, IMAGE], id="blocks"),
        pytest.param((BLOCK, IMAGE), [BLOCK, IMAGE], id="tuple-of-blocks"),
        pytest.param([BLOCK, "x", 1], [BLOCK, TextContent(text="x"), TextContent(text="1")], id="blocks-and-values"),
    ],
)
async def test_content_of_a_tool_without_a_return_annotation(value: Any, content: list[Content]) -> None:
    def tool_fn():  # type: ignore[no-untyped-def]
        return value

    mcp = AiohttpMCP()
    mcp.add_tool(tool_fn, name="tool")

    assert await mcp.call_tool("tool", {}) == CallToolResult(content=content)


async def test_non_finite_float_without_a_return_annotation_is_a_tool_error() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def ratio():  # type: ignore[no-untyped-def]
        return math.nan

    with pytest.raises(ToolError, match=r"^Failed to serialize tool output: "):
        await mcp.call_tool("ratio", {})


@pytest.mark.parametrize(
    ("value", "content"),
    [
        pytest.param([], [], id="no-blocks"),
        pytest.param(["a", BLOCK], [TextContent(text="a"), BLOCK], id="str-and-block"),
        pytest.param(["a", "b"], [TextContent(text="a"), TextContent(text="b")], id="only-str"),
    ],
)
async def test_items_of_a_list_declared_to_hold_blocks_are_one_block_each(value: Any, content: list[Content]) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def parts() -> list[str | TextContent]:
        return cast("list[str | TextContent]", value)

    assert await mcp.call_tool("parts", {}) == CallToolResult(content=content)


# -- Tests: NaN and Infinity in a structured result (issue #158) --
# 2026-07-28, Tools, Output Schema: "Servers **MUST** provide structured results that conform to this schema." JSON
# has no NaN or Infinity, and a tool error for them is the project's choice (#92)


class Reading(BaseModel):
    x: float


async def test_non_finite_float_result_is_a_tool_error() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def ratio() -> float:
        return math.nan

    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("ratio", {})


@pytest.mark.parametrize("value", [math.inf, -math.inf, math.nan])
async def test_non_finite_float_in_a_model_is_a_tool_error(value: float) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def reading() -> Reading:
        return Reading(x=value)

    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("reading", {})


class Rounded(BaseModel):
    x: float

    @field_serializer("x")
    def two_places(self, x: float):  # type: ignore[no-untyped-def]
        return round(x, 2)


class TypedRounded(BaseModel):
    x: float

    @field_serializer("x")
    def two_places(self, x: float) -> float:
        return round(x, 2)


async def test_non_finite_float_under_a_serializer_without_return_type_goes_out_as_null() -> None:
    """The documented limit: pydantic writes the serializer's NaN as null before the server sees it."""
    mcp = AiohttpMCP()

    @mcp.tool()
    def rounded() -> Rounded:
        return Rounded(x=math.nan)

    result = await mcp.call_tool("rounded", {})

    assert result == CallToolResult(content=[TextContent(text='{"x":null}')], structuredContent={"x": None})


async def test_non_finite_float_under_a_serializer_with_return_type_is_a_tool_error() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def rounded() -> TypedRounded:
        return TypedRounded(x=math.nan)

    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("rounded", {})


async def test_integer_too_long_for_json_text_is_a_tool_error() -> None:
    """Python refuses to write an integer of more than 4300 digits, which the JSON text block needs."""
    mcp = AiohttpMCP()

    @mcp.tool()
    def huge() -> int:
        return 10**5000

    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("huge", {})


# -- Tests: a model changed after construction (issue #160) --
# structuredContent is checked when the value is converted, and pydantic does not validate a model instance again;
# ConfigDict(validate_assignment=True) is the documented way to refuse a change that breaks a constraint


class Count(BaseModel):
    n: int = Field(gt=0)


class CheckedCount(BaseModel):
    model_config = ConfigDict(validate_assignment=True)
    n: int = Field(gt=0)


def checked_count() -> CheckedCount:
    x = CheckedCount(n=1)
    x.n = -1
    return x


def checked_counts() -> list[CheckedCount]:
    x = CheckedCount(n=1)
    x.n = -1
    return [CheckedCount(n=2), x]


def changed_count() -> Count:
    x = Count(n=1)
    x.n = -1
    return x


def changed_counts() -> list[Count]:
    x = Count(n=1)
    x.n = -1
    return [Count(n=2), x]


# The tool with validate_assignment, the one without, and what the one without sends
CHANGED_COUNTS = [
    pytest.param(checked_count, changed_count, {"n": -1}, id="model"),
    pytest.param(checked_counts, changed_counts, [{"n": 2}, {"n": -1}], id="list"),
]


@pytest.mark.parametrize(("checked", "changed", "sent"), CHANGED_COUNTS)
async def test_model_that_validates_assignment_refuses_a_change_that_breaks_a_constraint(
    checked: Callable[..., Any], changed: Callable[..., Any], sent: Any
) -> None:
    mcp = AiohttpMCP()
    mcp.add_tool(checked, name="count")

    with pytest.raises(ToolError) as raised:
        await mcp.call_tool("count", {})

    assert str(raised.value) == "Error executing tool 'count'"
    assert "greater than 0" in str(raised.value.__cause__)


@pytest.mark.parametrize(("checked", "changed", "sent"), CHANGED_COUNTS)
async def test_model_changed_after_construction_to_break_a_constraint_goes_out_as_it_is(
    checked: Callable[..., Any], changed: Callable[..., Any], sent: Any
) -> None:
    """The documented limit: without validate_assignment the value is not checked again."""
    mcp = AiohttpMCP()
    mcp.add_tool(changed, name="count")

    result = await mcp.call_tool("count", {})

    assert result == CallToolResult(
        content=[TextContent(text=json.dumps(sent, separators=(",", ":")))], structuredContent=sent
    )
