"""Tests for structured return types (BaseModel, dataclass) and outputSchema generation."""

import builtins
import dataclasses
import datetime
import enum
import functools
import inspect
import json
import logging
import math
import sys
import types
from collections.abc import Callable, Iterable, Sequence
from typing import Annotated, Any, Generic, Literal, TypedDict, TypeVar, cast

import pydantic
import pytest
import typing_extensions
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    GetCoreSchemaHandler,
    TypeAdapter,
    field_serializer,
    model_validator,
)
from pydantic_core import CoreSchema, core_schema

from aiohttp_mcp import AiohttpMCP, CallToolResult
from aiohttp_mcp.protocol import registry as registry_module
from aiohttp_mcp.protocol.func_metadata import InvalidSignature
from aiohttp_mcp.protocol.models import Content, TextContent
from aiohttp_mcp.protocol.registry import Registry, ToolError, _build_output_adapter, _build_structured_content

from .utils import CONTENT_BLOCKS, MAYBE_COUNT_SCHEMA, NODE_SCHEMA, RESOURCE_LINK_AS_TEXT, Node, content_block_tool

if sys.version_info >= (3, 12):
    from typing import TypeAliasType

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
    async def test_non_object_return_has_no_output_schema(self, annotation: Any) -> None:
        mcp = AiohttpMCP()

        def tool_fn() -> Any:
            return None

        tool_fn.__annotations__["return"] = annotation
        mcp.add_tool(tool_fn)

        tools = await mcp.list_tools()
        assert tools[0].outputSchema is None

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
    """Test error/failure paths in _build_output_adapter and call_tool serialization."""

    async def test_uninspectable_function_returns_no_schema(self, monkeypatch: pytest.MonkeyPatch) -> None:
        def uninspectable(*args: Any, **kwargs: Any) -> Any:
            raise ValueError("no signature found")

        monkeypatch.setattr(inspect, "signature", uninspectable)

        assert _build_output_adapter(len, "len") == (None, None, None)

    async def test_unsupported_annotation_returns_no_schema(self) -> None:
        """Annotations that TypeAdapter can't handle should return no schema and no adapters."""

        # Bare Callable without args is not schema-able
        def tool_fn() -> Callable:  # type: ignore[type-arg,empty-body]
            pass

        assert _build_output_adapter(tool_fn, "tool_fn") == (None, None, None)

    async def test_dump_json_failure_raises_tool_error(self) -> None:
        """If dump_json fails at runtime, it should raise ToolError, not internal error."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return object()  # type: ignore[return-value]

        with pytest.raises(ToolError, match="Failed to serialize tool output"):
            await mcp.call_tool("get_user", {})


# -- Tests: serialization --


class TestStructuredReturnSerialization:
    """Test that BaseModel and dataclass return values are serialized to JSON."""

    async def test_basemodel_return_serialized_to_json(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return UserModel(name="Alice", email="a@b.com")

        result = await mcp.call_tool("get_user", {})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Alice", "email": "a@b.com"}

    async def test_dataclass_return_serialized_to_json(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserDC:
            return UserDC(name="Bob", email="b@b.com")

        result = await mcp.call_tool("get_user", {})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Bob", "email": "b@b.com"}

    async def test_dataclass_with_defaults_serialized(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserDCWithDefaults:
            return UserDCWithDefaults(name="Alice", email="a@b.com")

        result = await mcp.call_tool("get_user", {})
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Alice", "email": "a@b.com", "age": 25}

    async def test_nested_model_serialized_to_json(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_admin() -> NestedModel:
            return NestedModel(user=UserModel(name="Alice", email="a@b.com"), role="admin")

        result = await mcp.call_tool("get_admin", {})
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

        result = await mcp.call_tool("get_user", {})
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

        result = await mcp.call_tool("get_user", {})
        content = result[0]
        assert isinstance(content, TextContent)
        # str(UserDC(...)) produces "UserDC(name='Alice', email='a@b.com')" — must NOT appear
        assert "UserDC(" not in content.text

    async def test_async_tool_with_basemodel_return(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        async def get_user() -> UserModel:
            return UserModel(name="Async", email="async@b.com")

        result = await mcp.call_tool("get_user", {})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Async", "email": "async@b.com"}

    async def test_async_tool_with_dataclass_return(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        async def get_user() -> UserDC:
            return UserDC(name="Async", email="async@b.com")

        result = await mcp.call_tool("get_user", {})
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

        result = await mcp.call_tool("echo", {"msg": "hello"})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert content.text == "hello"

    async def test_dict_return_unchanged(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def data() -> dict[str, str]:
            return {"key": "value"}

        result = await mcp.call_tool("data", {})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"key": "value"}

    async def test_list_return_unchanged(self) -> None:
        mcp = AiohttpMCP()

        @mcp.tool()
        def items() -> list[str]:
            return ["a", "b"]

        result = await mcp.call_tool("items", {})
        assert len(result) == 2
        assert all(isinstance(c, TextContent) for c in result)
        assert result[0].text == "a"  # type: ignore[union-attr]
        assert result[1].text == "b"  # type: ignore[union-attr]

    async def test_tool_returning_str_even_with_model_annotation(self) -> None:
        """If the tool has a model annotation but returns a string, it should still work."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return "raw string fallback"  # type: ignore[return-value]

        result = await mcp.call_tool("get_user", {})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert content.text == "raw string fallback"

    async def test_tool_returning_dict_even_with_model_annotation(self) -> None:
        """If the tool has a model annotation but returns a dict, it should still work."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return {"name": "Alice", "email": "a@b.com"}  # type: ignore[return-value]

        result = await mcp.call_tool("get_user", {})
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

        result = await mcp.call_tool("get_user", {})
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

        result = await mcp.call_tool("get_user", {})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert content.text == "None"

    async def test_optional_dataclass_return_serialized(self) -> None:
        """Optional[dataclass] should serialize the dataclass to JSON."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserDC | None:
            return UserDC(name="Bob", email="b@b.com")

        result = await mcp.call_tool("get_user", {})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert json.loads(content.text) == {"name": "Bob", "email": "b@b.com"}

    async def test_list_basemodel_return_serialized(self) -> None:
        """list[BaseModel] should serialize each model to JSON."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_users() -> list[UserModel]:
            return [UserModel(name="Alice", email="a@b.com"), UserModel(name="Bob", email="b@b.com")]

        result = await mcp.call_tool("get_users", {})
        assert len(result) == 2
        assert all(isinstance(c, TextContent) for c in result)
        assert json.loads(result[0].text) == {"name": "Alice", "email": "a@b.com"}  # type: ignore[union-attr]
        assert json.loads(result[1].text) == {"name": "Bob", "email": "b@b.com"}  # type: ignore[union-attr]

    async def test_tool_returning_content_type_with_model_annotation(self) -> None:
        """If the tool has a model annotation but returns a Content type, it should pass through."""
        mcp = AiohttpMCP()

        @mcp.tool()
        def get_user() -> UserModel:
            return TextContent(text="custom")  # type: ignore[return-value]

        result = await mcp.call_tool("get_user", {})
        assert len(result) == 1
        content = result[0]
        assert isinstance(content, TextContent)
        assert content.text == "custom"


@pytest.mark.parametrize("block", [block for block, _ in CONTENT_BLOCKS.values()], ids=list(CONTENT_BLOCKS))
async def test_content_block_return_goes_to_content_unchanged(block: Content) -> None:
    registry = Registry()
    registry.register_tool(content_block_tool(block), name="block")

    tools = await registry.list_tools()
    assert tools[0].outputSchema is None
    assert await registry.call_tool_result("block", {}, "2025-11-25") == {"content": [block]}
    assert await registry.call_tool("block", {}) == [block]


LINK, _ = CONTENT_BLOCKS["resource-link"]


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        (None, [TextContent(text="hi"), LINK]),
        # 2025-03-26 has no resource_link block (issue #152)
        ("2025-03-26", {"content": [TextContent(text="hi"), TextContent.model_validate(RESOURCE_LINK_AS_TEXT)]}),
        ("2025-06-18", {"content": [TextContent(text="hi"), LINK]}),
        ("2025-11-25", {"content": [TextContent(text="hi"), LINK]}),
        ("2026-07-28", {"content": [TextContent(text="hi"), LINK]}),
    ],
)
async def test_call_tool_returns_a_resource_link_as_a_client_at_the_version_gets_it(
    version: str | None, expected: Sequence[Content] | CallToolResult
) -> None:
    blocks: list[Content] = [TextContent(text="hi"), LINK]
    mcp = AiohttpMCP()

    @mcp.tool()
    async def notes() -> list[Content]:
        return blocks

    assert await mcp.call_tool("notes", {}, version=version) == expected
    assert blocks == [TextContent(text="hi"), LINK]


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
    assert await registry.call_tool_result("block", {}, "2025-11-25") == {"content": [TextContent(text="hi")]}


@pytest.mark.skipif(sys.version_info < (3, 12), reason="type statement needs Python 3.12")
async def test_cyclic_alias_registers_without_output_schema() -> None:
    namespace: dict[str, Any] = {}
    exec("type Alias = Alias", namespace)

    async def tool_fn() -> Any:
        return "hi"

    tool_fn.__annotations__["return"] = namespace["Alias"]
    registry = Registry()
    registry.register_tool(tool_fn, name="alias")

    tools = await registry.list_tools()
    assert tools[0].outputSchema is None
    assert await registry.call_tool_result("alias", {}, "2025-11-25") == {"content": [TextContent(text="hi")]}


@pytest.mark.skipif(sys.version_info < (3, 12), reason="type statement needs Python 3.12")
async def test_alias_of_a_name_defined_nowhere_is_refused_at_registration() -> None:
    # Registered without outputSchema until the #217 decision of 2026-12-21: an unresolved name is refused
    namespace: dict[str, Any] = {}
    exec("type Alias = MissingName", namespace)

    async def tool_fn() -> Any:
        return "hi"

    tool_fn.__annotations__["return"] = namespace["Alias"]
    registry = Registry()

    with pytest.raises(InvalidSignature, match="return annotation of 'alias': name 'MissingName' is not defined"):
        registry.register_tool(tool_fn, name="alias")
    assert await registry.list_tools() == []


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
    result = await registry.call_tool_result("own", {}, "2025-11-25")
    assert (tools[0].outputSchema is not None, "structuredContent" in result) == (True, True)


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
    own_result = await registry.call_tool_result("own", {}, "2025-11-25")
    assert schemas == {"block": False, "own": True}
    assert await registry.call_tool_result("block", {}, "2025-11-25") == {"content": [TextContent(text="hi")]}
    assert "structuredContent" in own_result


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


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
@pytest.mark.parametrize(("class_name", "annotation"), OWN_TYPED_DICT_TOOLS)
async def test_forward_reference_in_return_type_resolves_in_the_tool_module(
    class_name: str, annotation: str, version: str, caplog: pytest.LogCaptureFixture
) -> None:
    registry = Registry()
    registry.register_tool(own_typed_dict_tool(class_name, annotation))

    tools = await registry.list_tools(version)
    result = await registry.call_tool_result("own", {}, version)
    assert tools[0].outputSchema == text_schema(class_name)
    assert result == {"content": [TextContent(text='{"text":"hi"}')], "structuredContent": {"text": "hi"}}
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


@pytest.mark.parametrize(("class_name", "annotation"), OWN_TYPED_DICT_TOOLS)
async def test_forward_reference_in_return_type_has_no_output_schema_at_2025_03_26(
    class_name: str, annotation: str
) -> None:
    registry = Registry()
    registry.register_tool(own_typed_dict_tool(class_name, annotation))

    tools = await registry.list_tools("2025-03-26")
    result = await registry.call_tool_result("own", {}, "2025-03-26")
    assert tools[0].outputSchema is None
    assert "structuredContent" not in result


async def test_annotated_metadata_shapes_the_schema_of_a_forward_reference() -> None:
    annotation = "Annotated['OnlyHere', Field(description='A note')]"
    registry = Registry()
    registry.register_tool(own_typed_dict_tool("OnlyHere", annotation))

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema == {
        "$defs": {"OnlyHere": text_schema("OnlyHere")},
        "$ref": "#/$defs/OnlyHere",
        "description": "A note",
    }


@pytest.mark.skipif(sys.version_info >= (3, 12), reason="pydantic takes typing.TypedDict from Python 3.12")
@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
async def test_forward_reference_to_a_typing_typed_dict_before_python_3_12_has_no_output_schema(
    version: str, caplog: pytest.LogCaptureFixture
) -> None:
    registry = Registry()
    registry.register_tool(own_typed_dict_tool("TextContent", "Annotated['TextContent', 'note']", TypedDict))

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema is None
    assert await registry.call_tool_result("own", {}, version) == {"content": [TextContent(text='{"text": "hi"}')]}
    assert "typing_extensions.TypedDict" in caplog.text


class Payload(typing_extensions.TypedDict):
    text: str


SCHEMA_ONLY_RESULT = {"content": [TextContent(text='{"text":"hi"}')], "structuredContent": {"text": "hi"}}


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
async def test_return_type_comes_from_an_explicit_signature(version: str) -> None:
    async def tool() -> dict[str, object]:
        return {"text": "hi", "internal": 42}

    tool.__signature__ = inspect.signature(tool).replace(return_annotation=Payload)  # type: ignore[attr-defined]
    registry = Registry()
    registry.register_tool(tool)

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema == text_schema("Payload")
    assert await registry.call_tool_result("tool", {}, version) == SCHEMA_ONLY_RESULT


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
async def test_return_type_of_a_wrapper_comes_from_the_wrapped_function_module(version: str) -> None:
    # The wrapped function's forward reference names a class its own module defines, the wrapper's does not
    original = own_typed_dict_tool("OnlyHere", "Annotated['OnlyHere', 'note']")

    @functools.wraps(original, assigned=())
    async def tool() -> dict[str, object]:
        return {"text": "hi", "internal": 42}

    registry = Registry()
    registry.register_tool(tool, name="tool")

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema == text_schema("OnlyHere")
    assert await registry.call_tool_result("tool", {}, version) == SCHEMA_ONLY_RESULT


async def test_forward_reference_to_a_name_defined_nowhere_is_refused_at_registration() -> None:
    # Registered without outputSchema until the #217 decision of 2026-12-21: an unresolved name is refused
    namespace: dict[str, Any] = {"Annotated": Annotated}
    exec("async def nowhere() -> Annotated['Nowhere', 'note']:\n    return 'hi'\n", namespace)
    registry = Registry()

    with pytest.raises(InvalidSignature, match="return annotation of 'nowhere': name 'Nowhere' is not defined"):
        registry.register_tool(namespace["nowhere"])
    assert await registry.list_tools() == []


# -- Tests: the module a partial or a callable instance resolves its return annotation in (issue #217) --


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


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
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
    make_tool: Callable[[], Callable[..., Any]], version: str, caplog: pytest.LogCaptureFixture
) -> None:
    # The tool's module defines its own Icon, which the MCP Icon registry.py imports must not override
    registry = Registry()
    registry.register_tool(make_tool(), name="own")

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema == text_schema("Icon")
    assert await registry.call_tool_result("own", {}, version) == SCHEMA_ONLY_RESULT
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
async def test_partial_with_its_own_signature_whose_function_wraps_it_back_registers(version: str) -> None:
    # inspect.signature stops at the partial's explicit __signature__; a walk that goes on from it never ends
    def base() -> Payload:
        return {"text": "hi"}

    tool = functools.partial(base)
    tool.__signature__ = inspect.signature(base)  # type: ignore[attr-defined]
    base.__wrapped__ = tool  # type: ignore[attr-defined]
    registry = Registry()
    registry.register_tool(tool, name="cycle")

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema == text_schema("Payload")
    assert await registry.call_tool_result("cycle", {}, version) == SCHEMA_ONLY_RESULT


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
async def test_partial_whose_signature_is_none_resolves_in_its_function_module(version: str) -> None:
    # inspect.signature goes on to the partial's func when __signature__ is None
    tool = functools.partial(own_typed_dict_tool("OnlyHere", "Annotated['OnlyHere', 'note']"))
    tool.__signature__ = None  # type: ignore[attr-defined]
    registry = Registry()
    registry.register_tool(tool, name="own")

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema == text_schema("OnlyHere")
    assert await registry.call_tool_result("own", {}, version) == SCHEMA_ONLY_RESULT


class Tagged:
    """A generic whose parameter is a tag pydantic does not read, not a type."""

    def __class_getitem__(cls, item: Any) -> types.GenericAlias:
        return types.GenericAlias(cls, item)

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: GetCoreSchemaHandler) -> CoreSchema:
        return handler(int)


class Titled:
    """A generic whose first parameter is data its schema shows."""

    def __class_getitem__(cls, item: Any) -> types.GenericAlias:
        return types.GenericAlias(cls, item)

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: GetCoreSchemaHandler) -> CoreSchema:
        return handler(Literal[repr(source.__args__[0])])


class OnlyTitles(Titled):
    """A ``Titled`` that checks its parameters when it is subscripted: none may be a class."""

    def __class_getitem__(cls, item: Any) -> types.GenericAlias:
        if any(isinstance(title, type) for title in item):
            raise TypeError(f"{item!r} are not titles")
        return types.GenericAlias(cls, item)


class Dangling:
    """A type whose core schema refers to a definition nothing provides, so its adapter never completes."""

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: GetCoreSchemaHandler) -> CoreSchema:
        return core_schema.definition_reference_schema("nowhere")


def tool_module(source: str) -> dict[str, Any]:
    """The namespace of a tool module: ``source`` run next to the names the sources below use."""
    namespace: dict[str, Any] = {
        "Annotated": Annotated,
        "BaseModel": BaseModel,
        "ConfigDict": ConfigDict,
        "Dangling": Dangling,
        "Generic": Generic,
        "OnlyTitles": OnlyTitles,
        "Literal": Literal,
        "T": TypeVar("T"),
        "Tagged": Tagged,
        "Titled": Titled,
        "TypeAliasType": typing_extensions.TypeAliasType,
        "TypedDict": typing_extensions.TypedDict,
        "dataclass": dataclasses.dataclass,
    }
    exec(source, namespace)
    return namespace


@pytest.mark.parametrize("tag", ["blue", "not a name!", "1/0"], ids=["NameError", "SyntaxError", "ZeroDivisionError"])
async def test_string_pydantic_never_reads_keeps_the_schema_whatever_get_type_hints_raises(
    tag: str, caplog: pytest.LogCaptureFixture
) -> None:
    # get_type_hints evaluates the tag and fails; the schema hook of Tagged ignores it
    registry = Registry()
    registry.register_tool(tool_module(f"def tagged() -> Tagged[{tag!r}]:\n    return 3\n")["tagged"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema == {"type": "integer"}
    assert await registry.call_tool_result("tagged", {}, "2026-07-28") == {
        "content": [TextContent(text="3")],
        "structuredContent": 3,
    }
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


# -- Tests: where get_type_hints cannot read the annotation (issue #217, decision of 2026-12-21) --

# Icon and TextContent are names registry.py imports
OWN_ICON = "class Icon(TypedDict):\n    value: int\n\n"
OWN_ICON_SCHEMA = {
    "properties": {"value": {"title": "Value", "type": "integer"}},
    "required": ["value"],
    "title": "Icon",
    "type": "object",
}


def local_names(code: types.CodeType) -> set[str]:
    """The local variables, cells included, of every function compiled into ``code``."""
    nested = [const for const in code.co_consts if isinstance(const, types.CodeType)]
    return {*code.co_varnames, *code.co_cellvars, *code.co_freevars}.union(*map(local_names, nested))


# Every local variable of registry.py, so that a new one is a row, and two that earlier attempts had (#225).
# Not the names the tool modules of these tests or the builtins define, which resolve.
BUILDER_LOCALS = sorted(
    name
    for name in local_names(compile(inspect.getsource(registry_module), "registry.py", "exec"))
    | {"frame", "type_adapter"}
    if name.isidentifier() and name not in tool_module("") and not hasattr(builtins, name)
)


def pair_schema(second: dict[str, Any]) -> dict[str, Any]:
    """The schema of ``tuple[Tagged[...], second]``, ``second`` a class with a definition."""
    return {
        "$defs": {second["title"]: second},
        "maxItems": 2,
        "minItems": 2,
        "prefixItems": [{"type": "integer"}, {"$ref": f"#/$defs/{second['title']}"}],
        "type": "array",
    }


async def test_forward_reference_next_to_a_string_get_type_hints_cannot_read_resolves_in_the_tool_module() -> None:
    # The tag fails get_type_hints for the whole annotation, and registry.py imports another Icon
    source = OWN_ICON + "def own() -> tuple[Tagged['blue!'], 'Icon']:\n    return 3, {'value': 1}\n"
    registry = Registry()
    registry.register_tool(tool_module(source)["own"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema == pair_schema(OWN_ICON_SCHEMA)
    assert await registry.call_tool_result("own", {}, "2026-07-28") == {
        "content": [TextContent(text='[3,{"value":1}]')],
        "structuredContent": [3, {"value": 1}],
    }


@pytest.mark.parametrize("name", BUILDER_LOCALS)
async def test_module_name_spelled_like_a_local_of_the_adapter_builder_resolves_to_the_module_value(name: str) -> None:
    source = (
        OWN_ICON + f"{name} = Icon\n\ndef own() -> tuple[Tagged['blue!'], {name!r}]:\n    return 3, {{'value': 1}}\n"
    )
    registry = Registry()
    registry.register_tool(tool_module(source)["own"])

    tools = await registry.list_tools("2026-07-28")
    result = await registry.call_tool_result("own", {}, "2026-07-28")
    assert tools[0].outputSchema == pair_schema(OWN_ICON_SCHEMA)
    assert result["structuredContent"] == [3, {"value": 1}]


@pytest.mark.parametrize("first", ["value", "text"])
async def test_same_forward_reference_next_to_an_unreadable_string_resolves_in_each_module(first: str) -> None:
    # Up to Python 3.13 equal Annotated[...] expressions share one ForwardRef across modules
    tool = "def own() -> tuple[Tagged['blue!'], Annotated['Icon', 'note']]:\n    return 3, {}\n"
    modules = {
        "value": tool_module(OWN_ICON + tool),
        "text": tool_module("class Icon(TypedDict):\n    text: str\n\n" + tool),
    }
    registry = Registry()
    for name in sorted(modules, key=lambda name: name != first):
        registry.register_tool(modules[name]["own"], name=name)

    schemas = {tool.name: tool.outputSchema for tool in await registry.list_tools("2026-07-28")}
    assert schemas == {"value": pair_schema(OWN_ICON_SCHEMA), "text": pair_schema(text_schema("Icon"))}


UNRESOLVED_NAMES = [
    # The pinned limit of #225: the tool got the schema of the MCP Icon
    pytest.param("def own() -> Annotated['Icon', 'note']:\n    return {}\n", "Icon", id="name-the-registry-imports"),
    pytest.param("def own() -> list['TextContent']:\n    return []\n", "TextContent", id="in-a-generic-alias"),
    pytest.param(
        "def own() -> tuple[Tagged['blue!'], 'Icon']:\n    return 3, {}\n", "Icon", id="next-to-an-unreadable-string"
    ),
    # The annotation is a local variable of the function that builds the adapter, on master and here
    pytest.param(
        "def own() -> tuple[int, 'annotation.__args__[0]']:\n    return 3, 4\n",
        "annotation",
        id="expression-on-a-local",
    ),
    pytest.param(
        "class Lazy(BaseModel):\n"
        "    model_config = ConfigDict(defer_build=True)\n"
        "    value: int\n"
        "\n"
        "def own() -> tuple[Lazy, 'Icon']:\n"
        "    return Lazy(value=1), {}\n",
        "Icon",
        id="next-to-a-deferred-model",
    ),
    pytest.param(
        "class Inner(TypedDict):\n    icon: 'Icon'\n\ndef own() -> Inner:\n    return {}\n",
        "Icon",
        id="in-a-field-of-the-returned-class",
    ),
    # A deferred model is built by a rebuild, which resolves in the locals of the frame that asks for it
    pytest.param(
        "class Lazy(BaseModel):\n"
        "    model_config = ConfigDict(defer_build=True)\n"
        "    value: 'adapter'\n"
        "\n"
        "def own() -> Lazy:\n"
        "    return Lazy(value=1)\n",
        "adapter",
        id="in-a-field-of-a-deferred-model",
    ),
    pytest.param(
        "from typing import TYPE_CHECKING\n"
        "\n"
        "if TYPE_CHECKING:\n"
        "    from decimal import Decimal\n"
        "\n"
        "def own() -> list['Decimal']:\n"
        "    return []\n",
        "Decimal",
        id="imported-for-type-checking-only",
    ),
    pytest.param(
        "class Own:\n"
        "    class Payload(TypedDict):\n"
        "        text: str\n"
        "\n"
        "    def __call__(self) -> list['Payload']:\n"
        "        return []\n"
        "\n"
        "own = Own()\n",
        "Payload",
        id="defined-in-a-class-body",
    ),
    # An annotation that is one string as a whole: a name quoted inside it is a forward reference like any other
    pytest.param("def own() -> \"list['Missing']\":\n    return []\n", "Missing", id="quoted-inside-a-string"),
    pytest.param(
        "from __future__ import annotations\n\ndef own() -> list['Missing']:\n    return []\n",
        "Missing",
        id="quoted-under-future-annotations",
    ),
    *(
        pytest.param(f"def own() -> tuple[Tagged['blue!'], {name!r}]:\n    return 3, 4\n", name, id=f"local-{name}")
        for name in BUILDER_LOCALS
    ),
]


@pytest.mark.parametrize(("source", "unresolved"), UNRESOLVED_NAMES)
async def test_forward_reference_the_tool_module_cannot_resolve_is_refused_at_registration(
    source: str, unresolved: str
) -> None:
    registry = Registry()

    with pytest.raises(InvalidSignature, match=f"return annotation of 'tool': name '{unresolved}' is not defined"):
        registry.register_tool(tool_module(source)["own"], name="tool")
    assert await registry.list_tools() == []


async def test_forward_reference_of_a_callable_without_a_module_is_refused_at_registration() -> None:
    # A partial with its own signature is where inspect.signature stops, and it has no globals to resolve in
    tool: functools.partial[Any] = functools.partial(dict)
    signature = inspect.Signature(return_annotation=Annotated["Icon", "note"])  # noqa: F821
    tool.__signature__ = signature  # type: ignore[attr-defined]
    registry = Registry()

    with pytest.raises(InvalidSignature, match="return annotation of 'tool': name 'Icon' is not defined"):
        registry.register_tool(tool, name="tool")


async def test_forward_reference_to_a_class_defined_inside_a_function_is_refused_at_registration() -> None:
    # The tool's module does not define Local: only the function that defines the tool does
    class Local(typing_extensions.TypedDict):
        text: str

    def tool() -> list["Local"]:
        return [Local(text="hi")]

    registry = Registry()

    with pytest.raises(InvalidSignature, match="return annotation of 'tool': name 'Local' is not defined"):
        registry.register_tool(tool)


async def test_forward_reference_to_a_class_defined_below_the_tool_resolves_only_once_it_is_defined() -> None:
    # A decorator registers the tool before the module reaches the class
    namespace = tool_module("def own() -> list['Later']:\n    return [{'text': 'hi'}]\n")
    registry = Registry()

    with pytest.raises(InvalidSignature, match="return annotation of 'own': name 'Later' is not defined"):
        registry.register_tool(namespace["own"])
    exec("class Later(TypedDict):\n    text: str\n", namespace)
    registry.register_tool(namespace["own"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema == {
        "$defs": {"Later": text_schema("Later")},
        "items": {"$ref": "#/$defs/Later"},
        "type": "array",
    }


def models_module(monkeypatch: pytest.MonkeyPatch, source: str, name: str = "models_of_217") -> types.ModuleType:
    """A module in ``sys.modules`` with ``source`` run in it: ``models_of_217``, which tool modules import."""
    module = types.ModuleType(name)
    vars(module).update(tool_module(""))
    monkeypatch.setitem(sys.modules, module.__name__, module)
    exec(source, vars(module))
    return module


HOLDER = "class Holder(TypedDict):\n    icon: 'Icon'\n"
HOLDER_TOOL = (
    "from models_of_217 import Holder\n"
    "\n"
    "def own() -> tuple[Tagged['blue!'], Holder, 'Icon']:\n"
    "    return 3, {'icon': {'value': 1}}, {'text': 'hi'}\n"
)


async def test_forward_reference_in_a_field_resolves_in_the_module_of_its_class(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Each module has its own Icon: the field of Holder names the one next to Holder, the tool its own
    models = models_module(monkeypatch, OWN_ICON + HOLDER)
    namespace = tool_module("Icon = dict[str, str]\n\n" + HOLDER_TOOL)
    registry = Registry()
    registry.register_tool(namespace["own"])

    tools = await registry.list_tools("2026-07-28")
    result = await registry.call_tool_result("own", {}, "2026-07-28")
    assert models.Holder.__module__ == "models_of_217"
    assert tools[0].outputSchema is not None
    assert tools[0].outputSchema["$defs"]["Holder"]["properties"] == {"icon": {"$ref": "#/$defs/Icon"}}
    assert tools[0].outputSchema["$defs"]["Icon"] == OWN_ICON_SCHEMA
    assert tools[0].outputSchema["prefixItems"][2] == {"additionalProperties": {"type": "string"}, "type": "object"}
    assert result["structuredContent"] == [3, {"icon": {"value": 1}}, {"text": "hi"}]


async def test_forward_reference_in_a_field_does_not_resolve_in_the_tool_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Icon is defined next to the tool, not next to Holder, whose field names it
    models_module(monkeypatch, HOLDER)
    namespace = tool_module(OWN_ICON + HOLDER_TOOL)
    registry = Registry()

    with pytest.raises(InvalidSignature, match="return annotation of 'own': name 'Icon' is not defined"):
        registry.register_tool(namespace["own"])


# A generic another module defines, which the tool's annotation gives a string as its type argument
BOXES = {
    "alias": "Box = TypeAliasType('Box', list[T], type_params=(T,))\n",
    "dataclass": "@dataclass\nclass Box(Generic[T]):\n    item: T\n",
    "model": "class Box(BaseModel, Generic[T]):\n    item: T\n",
}
THEIR_PAYLOAD = "class Payload(TypedDict):\n    theirs: str\n\n"
BOX_TOOL = (
    "from models_of_217 import Box\n"
    "\n"
    "class Payload(TypedDict):\n"
    "    own: int\n"
    "\n"
    "def own() -> {annotation}:\n"
    "    return None\n"
)
OWN_PAYLOAD_SCHEMA = {
    "properties": {"own": {"title": "Own", "type": "integer"}},
    "required": ["own"],
    "title": "Payload",
    "type": "object",
}


BOX_ANNOTATIONS = {
    "alone": "Box['Payload']",
    "next-to-a-tag": "tuple[Tagged['blue!'], Box['Payload']]",
    "optional": "tuple[Tagged['blue!'], Box['Payload'] | None]",
    "annotated": "tuple[Tagged['blue!'], Annotated[Box['Payload'], 'note']]",
}


@pytest.mark.parametrize("annotation", list(BOX_ANNOTATIONS.values()), ids=list(BOX_ANNOTATIONS))
@pytest.mark.parametrize("theirs", ["", THEIR_PAYLOAD], ids=["only-the-tool-has-payload", "both-have-payload"])
@pytest.mark.parametrize("kind", list(BOXES))
async def test_string_argument_of_a_generic_from_another_module_resolves_in_the_tool_module(
    kind: str, theirs: str, annotation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # pydantic alone would resolve the string in the module of the generic, or in the tool's only without the tag
    models_module(monkeypatch, theirs + BOXES[kind])
    registry = Registry()
    registry.register_tool(tool_module(BOX_TOOL.format(annotation=annotation))["own"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema is not None
    assert tools[0].outputSchema["$defs"]["Payload"] == OWN_PAYLOAD_SCHEMA


TITLES = [
    # get_type_hints cannot read the title, and nothing else reads it as a type
    pytest.param("Titled['not a name!']", "'not a name!'", id="unreadable-string"),
    pytest.param("Titled[None]", "None", id="not-a-string"),
    # Icon is a class of the module, which OnlyTitles refuses in place of the string
    pytest.param("OnlyTitles['Icon', 'not a name!']", "'Icon'", id="generic-that-refuses-the-resolved-class"),
]


@pytest.mark.parametrize(("titled", "title"), TITLES)
async def test_argument_left_as_it_was_written_reaches_the_schema_hook_unchanged(titled: str, title: str) -> None:
    tool = f"def own() -> tuple[Tagged['blue!'], {titled}, Literal['Icon']]:\n    return 3, {title!r}, 'Icon'\n"
    registry = Registry()
    registry.register_tool(tool_module(OWN_ICON + tool)["own"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema is not None
    assert tools[0].outputSchema["prefixItems"] == [
        {"type": "integer"},
        {"const": title, "type": "string"},
        {"const": "Icon", "type": "string"},
    ]


@pytest.mark.parametrize(
    "annotation", ["Titled['Icon']", "tuple[Tagged['blue!'], Titled['Icon']]"], ids=["alone", "tag"]
)
async def test_data_string_that_names_a_class_of_the_module_reaches_the_schema_hook_as_that_class(
    annotation: str,
) -> None:
    # Next to a string get_type_hints cannot read, the hook got the string until #217: now the same either way
    registry = Registry()
    registry.register_tool(tool_module(OWN_ICON + f"def own() -> {annotation}:\n    return None\n")["own"])

    tools = await registry.list_tools("2026-07-28")
    assert '"const": "<class \'Icon\'>"' in json.dumps(tools[0].outputSchema)


async def test_annotated_metadata_is_not_evaluated_as_a_forward_reference() -> None:
    tool = "def own() -> tuple[Tagged['blue!'], Annotated['Icon', 'seen.append(1)']]:\n    return 3, {'value': 1}\n"
    namespace = tool_module(OWN_ICON + "seen = []\n\n" + tool)
    registry = Registry()
    registry.register_tool(namespace["own"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema == pair_schema(OWN_ICON_SCHEMA)
    assert namespace["seen"] == []


@pytest.mark.parametrize("name", BUILDER_LOCALS)
async def test_field_of_a_generic_model_does_not_resolve_in_a_local_of_registry(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # pydantic rebuilds a generic model with the local variables of the frame that subscripts it
    models_module(monkeypatch, f"class Pair(BaseModel, Generic[T]):\n    first: T\n    second: {name!r}\n")
    source = BOX_TOOL.replace("import Box", "import Pair").format(annotation="Pair['Payload']")
    registry = Registry()

    with pytest.raises(InvalidSignature, match=f"return annotation of 'own': name '{name}' is not defined"):
        registry.register_tool(tool_module(source)["own"])


RECORDED = (
    "class Recorded(Titled):\n"
    "    items = []\n"
    "\n"
    "    def __class_getitem__(cls, item):\n"
    "        cls.items.append(item)\n"
    "        return super().__class_getitem__(item)\n"
    "\n"
)


def test_generic_is_subscripted_again_with_its_one_resolved_argument_as_the_item() -> None:
    # Neither typing nor the walk can read the whole argument, so the walk alone resolves Icon inside it
    tool = "def own() -> Recorded[tuple['Icon', Tagged['blue!']]]:\n    return None\n"
    namespace = tool_module(OWN_ICON + RECORDED + tool)
    Registry().register_tool(namespace["own"])

    item = namespace["Recorded"].items[-1]
    assert item == types.GenericAlias(tuple, (namespace["Icon"], types.GenericAlias(namespace["Tagged"], "blue!")))


def test_generic_whose_arguments_stay_as_written_is_not_subscripted_again() -> None:
    tool = "def own() -> tuple[Tagged['blue!'], Recorded[None], 'Icon']:\n    return None\n"
    namespace = tool_module(OWN_ICON + RECORDED + tool)
    Registry().register_tool(namespace["own"])

    # typing subscripts it once more, with a tuple
    assert namespace["Recorded"].items.count(None) == 1


SELF_REFERENCES = {
    "union": "Loop = dict[str, 'Loop'] | list['Loop'] | str | None\n",
    "list": "Loop = list['Loop']\n",
}


@pytest.mark.parametrize("tagged", [False, True], ids=["alone", "next-to-a-tag"])
@pytest.mark.parametrize("alias", list(SELF_REFERENCES.values()), ids=list(SELF_REFERENCES))
async def test_name_whose_value_refers_to_it_again_registers_without_output_schema(
    alias: str, tagged: bool, caplog: pytest.LogCaptureFixture
) -> None:
    # typing leaves the inner reference unevaluated, and evaluating what it leaves would never end
    annotation = "tuple[Tagged['blue!'], Loop]" if tagged else "Loop"
    namespace = tool_module(alias + f"\ndef own() -> {annotation}:\n    return None\n")
    registry = Registry()
    registry.register_tool(namespace["own"])

    # Loop as typing evaluates it once
    loop = typing_extensions.get_type_hints(
        types.SimpleNamespace(__annotations__={"loop": namespace["Loop"]}), namespace
    )
    pair = types.GenericAlias(tuple, (types.GenericAlias(namespace["Tagged"], "blue!"), loop["loop"]))
    logged = pair if tagged else loop["loop"]
    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema is None
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == [
        f"Could not generate outputSchema for 'own' with return annotation {logged!r}"
    ]


@pytest.mark.parametrize("annotation", ["Box['Tree']", "tuple[Tagged['blue!'], Box['Tree']]"], ids=["alone", "tag"])
async def test_argument_of_a_generic_model_that_refers_to_itself_stays_the_recursive_type_it_was(
    annotation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The model and the name are of one module, where pydantic follows the string of Box['Tree']
    source = BOXES["model"] + f"Tree = list[Box['Tree']]\n\ndef own() -> {annotation}:\n    return None\n"
    registry = Registry()
    registry.register_tool(vars(models_module(monkeypatch, source))["own"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema is not None
    assert tools[0].outputSchema["$defs"] == {
        "Box_Tree_": {
            "properties": {"item": {"items": {"$ref": "#/$defs/Box_Tree_"}, "title": "Item", "type": "array"}},
            "required": ["item"],
            "title": "Box[Tree]",
            "type": "object",
        }
    }


async def test_same_string_argument_of_a_generic_model_resolves_in_each_tool_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # pydantic makes one class of Box['Payload'], whichever module writes it
    models_module(monkeypatch, BOXES["model"])
    first = tool_module(BOX_TOOL.format(annotation="Box['Payload']"))
    second = tool_module(BOX_TOOL.format(annotation="Box['Payload']").replace("own: int", "second: bool"))
    registry = Registry()
    registry.register_tool(first["own"], name="first")
    registry.register_tool(second["own"], name="second")

    schemas = {tool.name: tool.outputSchema or {} for tool in await registry.list_tools("2026-07-28")}
    assert list(schemas["first"]["$defs"]["Payload"]["properties"]) == ["own"]
    assert list(schemas["second"]["$defs"]["Payload"]["properties"]) == ["second"]


# pydantic 2.14 before Python 3.14 reads the string of a generic model in the module that subscripts it
MODEL_STRING_READ_IN_THE_TOOL_MODULE = sys.version_info < (3, 14) and pydantic.version.version_short() >= "2.14"
ONLY_THEIR_PAYLOAD = [
    pytest.param("alias", True, id="alias"),
    pytest.param("dataclass", True, id="dataclass"),
    pytest.param("model", not MODEL_STRING_READ_IN_THE_TOOL_MODULE, id="model"),
]


@pytest.mark.parametrize(("kind", "resolves"), ONLY_THEIR_PAYLOAD)
async def test_string_argument_only_the_module_of_the_generic_can_resolve_resolves_where_pydantic_reads_it(
    kind: str, resolves: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A limit: the string the tool's module cannot resolve is left to pydantic, which reads it in the module
    # of the generic. The tool's module is a real one: pydantic looks up the module that subscripts a model
    models_module(monkeypatch, THEIR_PAYLOAD + BOXES[kind])
    source = "from models_of_217 import Box\n\ndef own() -> Box['Payload']:\n    return []\n"
    tool = vars(models_module(monkeypatch, source, "tool_of_217"))["own"]
    registry = Registry()

    if not resolves:
        with pytest.raises(InvalidSignature, match="return annotation of 'own': name 'Payload' is not defined"):
            registry.register_tool(tool)
        return
    registry.register_tool(tool)
    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema is not None
    assert list(tools[0].outputSchema["$defs"]["Payload"]["properties"]) == ["theirs"]


async def test_generic_model_is_named_after_the_class_its_string_argument_resolves_to() -> None:
    # pydantic names a model after the string it was given: Page[list[str]], with the key Page_list_str__
    source = (
        "class Item(TypedDict):\n"
        "    n: int\n"
        "\n"
        "class Page(BaseModel, Generic[T]):\n"
        "    items: T\n"
        "\n"
        "def own() -> list[Page[list['Item']]]:\n"
        "    return []\n"
    )
    registry = Registry()
    registry.register_tool(tool_module(source)["own"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema is not None
    assert tools[0].outputSchema["items"] == {"$ref": "#/$defs/Page_list_Item__"}
    assert tools[0].outputSchema["$defs"]["Page_list_Item__"]["title"] == "Page[list[Item]]"


@pytest.mark.parametrize("kind", list(BOXES))
async def test_string_argument_another_module_wrote_resolves_in_the_tool_module_too(
    kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A limit: a generic keeps the string, not the module that wrote it. For a generic model the string
    # resolved in the module of the model until #217, as it still does when the tool's module has no Payload
    models_module(monkeypatch, THEIR_PAYLOAD + BOXES[kind] + "PayloadBox = Box['Payload']\n")
    source = BOX_TOOL.replace("import Box", "import PayloadBox").format(annotation="PayloadBox")
    registry = Registry()
    registry.register_tool(tool_module(source)["own"])

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema is not None
    assert tools[0].outputSchema["$defs"]["Payload"] == OWN_PAYLOAD_SCHEMA


@pytest.mark.parametrize("decorator", ["", "    @classmethod\n"], ids=["method", "classmethod"])
@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
async def test_forward_reference_of_a_partialmethod_call_resolves_in_the_module_of_its_function(
    version: str, decorator: str
) -> None:
    # What partialmethod puts in place of the method is a function defined in functools, or a partial
    source = (
        "import functools\n"
        "\n"
        "class Payload(TypedDict):\n"
        "    text: str\n"
        "\n"
        "class Own:\n" + decorator + "    def result(self, n: int) -> Annotated['Payload', 'note']:\n"
        "        return {'text': 'hi'}\n"
        "\n"
        "    __call__ = functools.partialmethod(result, 1)\n"
    )
    registry = Registry()
    registry.register_tool(tool_module(source)["Own"](), name="own")

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema == text_schema("Payload")
    assert await registry.call_tool_result("own", {}, version) == SCHEMA_ONLY_RESULT


@pytest.mark.skipif(sys.version_info < (3, 12), reason="type parameter syntax needs Python 3.12")
async def test_forward_reference_to_a_type_parameter_of_the_tool_gets_the_schema_of_the_parameter() -> None:
    quoted = tool_module("def own[Item]() -> list['Item']:\n    return [3]\n")["own"]
    plain = tool_module("def own[Item]() -> list[Item]:\n    return [3]\n")["own"]
    registry = Registry()
    registry.register_tool(quoted, name="quoted")
    registry.register_tool(plain, name="plain")

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema == tools[1].outputSchema == {"items": {}, "type": "array"}


async def test_refusal_carries_the_message_of_a_name_error_without_a_name() -> None:
    source = "def boom():\n    raise NameError('boom')\n\ndef own() -> list['boom()']:\n    return []\n"
    registry = Registry()

    with pytest.raises(InvalidSignature, match=r"^Unable to resolve the return annotation of 'own': boom$"):
        registry.register_tool(tool_module(source)["own"])


DEFERRED_BUILDS = {
    "model": "class Lazy(BaseModel):\n    model_config = ConfigDict(defer_build=True)\n    text: str\n",
    "dataclass": "@dataclass\nclass Lazy:\n    __pydantic_config__ = ConfigDict(defer_build=True)\n    text: str\n",
    "typed-dict": "class Lazy(TypedDict):\n    __pydantic_config__ = ConfigDict(defer_build=True)\n    text: str\n",
}


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
@pytest.mark.parametrize("annotation", ["Lazy", "Annotated[Lazy, 'note']"])
@pytest.mark.parametrize("kind", list(DEFERRED_BUILDS))
async def test_type_with_defer_build_keeps_its_schema(
    kind: str, annotation: str, version: str, caplog: pytest.LogCaptureFixture
) -> None:
    result = "{'text': 'hi'}" if kind == "typed-dict" else "Lazy(text='hi')"
    source = DEFERRED_BUILDS[kind] + f"\ndef lazy() -> {annotation}:\n    return {result}\n"
    registry = Registry()
    registry.register_tool(tool_module(source)["lazy"])

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema == text_schema("Lazy")
    assert await registry.call_tool_result("lazy", {}, version) == SCHEMA_ONLY_RESULT
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == []


# The remaining degraded cases of #217: pydantic fails otherwise than on an undefined name
UNBUILDABLE_ANNOTATIONS = [
    pytest.param("import enum as a\n\ndef own() -> list['a.b']:\n    return [3]\n", id="AttributeError"),
    pytest.param("def own() -> list['1/0']:\n    return [3]\n", id="ZeroDivisionError"),
    pytest.param("def own() -> list['blue!']:\n    return [3]\n", id="SyntaxError"),
    pytest.param("def own() -> list[Dangling]:\n    return [3]\n", id="adapter-still-incomplete"),
]


@pytest.mark.parametrize("source", UNBUILDABLE_ANNOTATIONS)
async def test_annotation_pydantic_cannot_build_for_another_reason_registers_without_output_schema(
    source: str, caplog: pytest.LogCaptureFixture
) -> None:
    tool = tool_module(source)["own"]
    registry = Registry()
    registry.register_tool(tool)

    tools = await registry.list_tools("2026-07-28")
    assert tools[0].outputSchema is None
    assert await registry.call_tool_result("own", {}, "2026-07-28") == {"content": [TextContent(text="3")]}
    assert [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING] == [
        f"Could not generate outputSchema for 'own' with return annotation {tool.__annotations__['return']!r}"
    ]


def test_adapter_still_incomplete_after_its_rebuild_is_not_asked_for_a_schema(caplog: pytest.LogCaptureFixture) -> None:
    # Asked for one, it would rebuild itself with the globals and locals of registry.py
    Registry().register_tool(tool_module("def own() -> list[Dangling]:\n    return [3]\n")["own"])

    [record] = [r for r in caplog.records if r.levelno >= logging.WARNING]
    assert isinstance(record.exc_info, tuple)
    assert str(record.exc_info[1]).startswith("pydantic could not build a schema for list[")


# -- Tests: structured results for any return type at 2026-07-28 (issue #101) --

LEGACY_VERSIONS = ["2025-03-26", "2025-06-18", "2025-11-25"]
# The versions that send structuredContent
STRUCTURED_VERSIONS = ["2025-06-18", "2025-11-25", "2026-07-28"]


@pytest.mark.parametrize(
    ("version", "expected"), [*[(v, None) for v in [None, *LEGACY_VERSIONS]], ("2026-07-28", INT_SCHEMA)]
)
async def test_int_return_has_output_schema_only_at_2026_07_28(version: str | None, expected: Any) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def count() -> int:
        return 3

    tools = await mcp.list_tools(version=version)
    assert tools[0].outputSchema == expected


@pytest.mark.parametrize(
    ("version", "expected"),
    [
        *[(v, {"content": [TextContent(text="3")]}) for v in LEGACY_VERSIONS],
        ("2026-07-28", {"content": [TextContent(text="3")], "structuredContent": 3}),
    ],
)
async def test_int_return_is_structured_content_only_at_2026_07_28(version: str, expected: CallToolResult) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def count() -> int:
        return 3

    assert await mcp.call_tool("count", {}, version=version) == expected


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


# Tool, arguments, outputSchema at 2026-07-28, legacy content, structuredContent and its JSON text at 2026-07-28
NON_OBJECT_RESULTS = [
    pytest.param(maybe_count, {}, MAYBE_COUNT_SCHEMA, ["None"], None, "null", id="none"),
    pytest.param(maybe_count, {"n": 3}, MAYBE_COUNT_SCHEMA, ["3"], 3, "3", id="int"),
    pytest.param(
        tags, {}, {"items": {"type": "string"}, "type": "array"}, ["a", "b"], ["a", "b"], '["a","b"]', id="list"
    ),
    pytest.param(flag, {}, {"type": "boolean"}, ["True"], True, "true", id="bool"),
    # Only str itself is left without a schema: types whose value is a string get one, and quoted JSON text
    pytest.param(
        maybe_name, {}, {"anyOf": [{"type": "string"}, {"type": "null"}]}, ["hi"], "hi", '"hi"', id="optional-str"
    ),
    pytest.param(choice, {}, {"enum": ["a", "b"], "type": "string"}, ["a"], "a", '"a"', id="literal"),
    pytest.param(
        color, {}, {"enum": ["red"], "title": "Color", "type": "string"}, ["red"], "red", '"red"', id="str-enum"
    ),
    pytest.param(
        day, {}, {"format": "date", "type": "string"}, ["2027-01-01"], "2027-01-01", '"2027-01-01"', id="date"
    ),
]


@pytest.mark.parametrize(("fn", "arguments", "schema", "legacy_text", "structured", "text"), NON_OBJECT_RESULTS)
async def test_non_object_return_is_structured_only_at_2026_07_28(
    fn: Callable[..., Any], arguments: dict[str, Any], schema: Any, legacy_text: list[str], structured: Any, text: str
) -> None:
    mcp = AiohttpMCP()
    mcp.add_tool(fn, name="tool")

    schemas = [(await mcp.list_tools(version=v))[0].outputSchema for v in [None, *LEGACY_VERSIONS, "2026-07-28"]]
    legacy = [await mcp.call_tool("tool", arguments, version=v) for v in LEGACY_VERSIONS]
    modern = await mcp.call_tool("tool", arguments, version="2026-07-28")

    assert schemas == [None, None, None, None, schema]
    assert legacy == [{"content": [TextContent(text=t) for t in legacy_text]}] * 3
    assert modern == {"content": [TextContent(text=text)], "structuredContent": structured}


async def test_recursive_model_is_structured_only_at_2026_07_28() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def tree() -> Node:
        return Node(value=1, children=[Node(value=2)])

    schemas = [(await mcp.list_tools(version=v))[0].outputSchema for v in [None, *LEGACY_VERSIONS, "2026-07-28"]]
    legacy = [await mcp.call_tool("tree", {}, version=v) for v in LEGACY_VERSIONS]
    modern = await mcp.call_tool("tree", {}, version="2026-07-28")

    value = {"value": 1, "children": [{"value": 2, "children": []}]}
    assert schemas == [None, None, None, None, NODE_SCHEMA]
    assert [json.loads(r["content"][0].text) for r in legacy] == [value] * 3  # type: ignore[union-attr]
    assert ["structuredContent" in r for r in legacy] == [False] * 3
    assert modern == {
        "content": [TextContent(text=json.dumps(value, separators=(",", ":")))],
        "structuredContent": value,
    }


TEXT_LIKE_RETURNS = [
    pytest.param(str, "hi", "hi", id="str"),
    pytest.param(Annotated[str, "note"], "hi", "hi", id="annotated-str"),
    pytest.param(bytes, b"hi", "b'hi'", id="bytes"),
    pytest.param(None, None, "None", id="none"),
    pytest.param(type(None), None, "None", id="none-type"),
    pytest.param(Any, 3, "3", id="any"),
]
TEXT_LIKE_RETURNS += [pytest.param(typing_extensions.TypeAliasType("Text", str), "hi", "hi", id="extensions-alias")]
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

    tools = await mcp.list_tools(version="2026-07-28")
    assert tools[0].outputSchema is None
    assert await mcp.call_tool("tool", {}, version="2026-07-28") == {"content": [TextContent(text=text)]}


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

    versions = [*LEGACY_VERSIONS, "2026-07-28"]
    schemas = [(await mcp.list_tools(version=v))[0].outputSchema for v in versions]
    results = [await mcp.call_tool("blocks", {}, version=v) for v in versions]

    assert schemas == [None] * 4
    assert results == [{"content": [HI]}] * 4


# A recursive alias Python 3.11 can spell: its core schema refers to itself through a definition
NestedBlocks = typing_extensions.TypeAliasType("NestedBlocks", "list[NestedBlocks] | TextContent")


@pytest.mark.parametrize(
    ("annotation", "value"),
    [
        # The validator wraps the model in the core schema, so only reading through Annotated finds the block
        pytest.param(list[Annotated[TextContent, AfterValidator(lambda v: v)]], [HI], id="list-of-annotated"),
        pytest.param(Annotated[TextContent, AfterValidator(lambda v: v)] | None, HI, id="optional-annotated"),
        # Found by following the definition, past the reference back to it
        pytest.param(NestedBlocks, HI, id="recursive-extensions-alias"),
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

    versions = [*LEGACY_VERSIONS, "2026-07-28"]
    schemas = [(await mcp.list_tools(version=v))[0].outputSchema for v in versions]
    results = [await mcp.call_tool("blocks", {}, version=v) for v in versions]

    assert schemas == [None] * 4
    assert results == [{"content": [HI]}] * 4


async def test_value_not_matching_a_non_object_schema_is_a_tool_error_only_at_2026_07_28() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def count() -> int:
        return "many"  # type: ignore[return-value]

    legacy = [await mcp.call_tool("count", {}, version=v) for v in LEGACY_VERSIONS]
    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("count", {}, version="2026-07-28")

    assert legacy == [{"content": [TextContent(text="many")]}] * 3


@pytest.mark.parametrize("method", ["list_tools", "call_tool"])
async def test_unknown_version_is_rejected(method: str) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def count() -> int:
        raise AssertionError("must not run")

    call = mcp.list_tools(version="2099-01-01") if method == "list_tools" else mcp.call_tool("count", {}, "2099-01-01")
    with pytest.raises(ValueError, match=r"Unknown protocol version: 2099-01-01\. Known versions: 2026-07-28, "):
        await call


class Note(BaseModel):
    body: TextContent


@pytest.mark.parametrize(
    ("annotation", "value"),
    [
        pytest.param(dict[str, TextContent], {"note": HI}, id="dict"),
        pytest.param(Note, Note(body=HI), id="model-field"),
    ],
)
async def test_content_block_inside_an_object_keeps_its_object_schema(annotation: Any, value: Any) -> None:
    async def tool_fn() -> Any:
        return value

    tool_fn.__annotations__["return"] = annotation
    mcp = AiohttpMCP()
    mcp.add_tool(tool_fn, name="tool")

    schemas = [(await mcp.list_tools(version=v))[0].outputSchema for v in STRUCTURED_VERSIONS]
    results = [await mcp.call_tool("tool", {}, version=v) for v in STRUCTURED_VERSIONS]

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

    legacy = [(await mcp.list_tools(version=v))[0].outputSchema for v in [None, *LEGACY_VERSIONS]]
    modern = await mcp.call_tool("nested", {}, version="2026-07-28")

    assert legacy == [None] * 4
    assert (await mcp.list_tools(version="2026-07-28"))[0].outputSchema is not None
    assert modern == {"content": [TextContent(text="[1,[2]]")], "structuredContent": [1, [2]]}


def test_structured_content_must_be_an_object() -> None:
    with pytest.raises(ToolError, match="not an object"):
        _build_structured_content(TypeAdapter(list[int]), [1], object_only=True)


# -- Tests: NaN and Infinity in a structured result (issue #158) --
# 2026-07-28, Tools, Output Schema: "Servers **MUST** provide structured results that conform to this schema." JSON
# has no NaN or Infinity, and a tool error for them is the project's choice (#92)


class Reading(BaseModel):
    x: float


async def test_non_finite_float_result_is_a_tool_error_at_2026_07_28() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def ratio() -> float:
        return math.nan

    legacy = [await mcp.call_tool("ratio", {}, version=v) for v in LEGACY_VERSIONS]
    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("ratio", {}, version="2026-07-28")

    assert legacy == [{"content": [TextContent(text="nan")]}] * 3


@pytest.mark.parametrize("version", STRUCTURED_VERSIONS)
@pytest.mark.parametrize("value", [math.inf, -math.inf, math.nan])
async def test_non_finite_float_in_a_model_is_a_tool_error(version: str, value: float) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def reading() -> Reading:
        return Reading(x=value)

    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("reading", {}, version=version)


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


@pytest.mark.parametrize("version", STRUCTURED_VERSIONS)
async def test_non_finite_float_under_a_serializer_without_return_type_goes_out_as_null(version: str) -> None:
    """The documented limit: pydantic writes the serializer's NaN as null before the server sees it."""
    mcp = AiohttpMCP()

    @mcp.tool()
    def rounded() -> Rounded:
        return Rounded(x=math.nan)

    result = await mcp.call_tool("rounded", {}, version=version)

    assert result == {"content": [TextContent(text='{"x":null}')], "structuredContent": {"x": None}}


@pytest.mark.parametrize("version", STRUCTURED_VERSIONS)
async def test_non_finite_float_under_a_serializer_with_return_type_is_a_tool_error(version: str) -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def rounded() -> TypedRounded:
        return TypedRounded(x=math.nan)

    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("rounded", {}, version=version)


async def test_integer_too_long_for_json_text_is_a_tool_error() -> None:
    """Python refuses to write an integer of more than 4300 digits, which the JSON text block needs."""
    mcp = AiohttpMCP()

    @mcp.tool()
    def huge() -> int:
        return 10**5000

    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("huge", {}, version="2026-07-28")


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


# The tool with validate_assignment, the one without, the version, and what the one without sends; a list of models
# has an outputSchema only at 2026-07-28
CHANGED_COUNTS = [
    *[pytest.param(checked_count, changed_count, v, {"n": -1}, id=f"model-{v}") for v in STRUCTURED_VERSIONS],
    pytest.param(checked_counts, changed_counts, "2026-07-28", [{"n": 2}, {"n": -1}], id="list-2026-07-28"),
]


@pytest.mark.parametrize(("checked", "changed", "version", "sent"), CHANGED_COUNTS)
async def test_model_that_validates_assignment_refuses_a_change_that_breaks_a_constraint(
    checked: Callable[..., Any], changed: Callable[..., Any], version: str, sent: Any
) -> None:
    mcp = AiohttpMCP()
    mcp.add_tool(checked, name="count")

    with pytest.raises(ToolError, match="greater than 0"):
        await mcp.call_tool("count", {}, version=version)


@pytest.mark.parametrize(("checked", "changed", "version", "sent"), CHANGED_COUNTS)
async def test_model_changed_after_construction_to_break_a_constraint_goes_out_as_it_is(
    checked: Callable[..., Any], changed: Callable[..., Any], version: str, sent: Any
) -> None:
    """The documented limit: without validate_assignment the value is not checked again."""
    mcp = AiohttpMCP()
    mcp.add_tool(changed, name="count")

    result = await mcp.call_tool("count", {}, version=version)

    assert result == {"content": [TextContent(text=json.dumps(sent, separators=(",", ":")))], "structuredContent": sent}
