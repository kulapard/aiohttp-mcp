"""Tests for structured return types (BaseModel, dataclass) and outputSchema generation."""

import dataclasses
import datetime
import decimal
import enum
import functools
import inspect
import json
import logging
import math
import sys
from collections.abc import Callable, Iterable, Sequence
from typing import Annotated, Any, Literal, TypedDict, cast

import pydantic
import pytest
import typing_extensions
from pydantic import (
    AfterValidator,
    BaseModel,
    ConfigDict,
    Field,
    PlainSerializer,
    TypeAdapter,
    computed_field,
    field_serializer,
    field_validator,
    model_validator,
)

from aiohttp_mcp import AiohttpMCP, CallToolResult
from aiohttp_mcp.protocol.models import Content, TextContent
from aiohttp_mcp.protocol.registry import Registry, ToolError, _build_output_adapter, _build_structured_content

from .utils import CONTENT_BLOCKS, MAYBE_COUNT_SCHEMA, NODE_SCHEMA, RESOURCE_LINK_AS_TEXT, Node, content_block_tool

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

        assert _build_output_adapter(len) == (None, None, None)

    async def test_unsupported_annotation_returns_no_schema(self) -> None:
        """Annotations that TypeAdapter can't handle should return no schema and no adapters."""

        # Bare Callable without args is not schema-able
        def tool_fn() -> Callable:  # type: ignore[type-arg,empty-body]
            pass

        assert _build_output_adapter(tool_fn) == (None, None, None)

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
@pytest.mark.parametrize("statement", ["type Alias = Alias", "type Alias = MissingName"], ids=["cyclic", "unresolved"])
async def test_alias_pydantic_cannot_resolve_registers_without_output_schema(statement: str) -> None:
    namespace: dict[str, Any] = {}
    exec(statement, namespace)

    async def tool_fn() -> Any:
        return "hi"

    tool_fn.__annotations__["return"] = namespace["Alias"]
    registry = Registry()
    registry.register_tool(tool_fn, name="alias")

    tools = await registry.list_tools()
    assert tools[0].outputSchema is None
    assert await registry.call_tool_result("alias", {}, "2025-11-25") == {"content": [TextContent(text="hi")]}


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


@pytest.mark.parametrize("version", ["2025-11-25", "2026-07-28"])
async def test_forward_reference_to_a_name_defined_nowhere_registers_without_output_schema(version: str) -> None:
    namespace: dict[str, Any] = {"Annotated": Annotated}
    exec("async def nowhere() -> Annotated['Nowhere', 'note']:\n    return 'hi'\n", namespace)
    registry = Registry()
    registry.register_tool(namespace["nowhere"])

    tools = await registry.list_tools(version)
    assert tools[0].outputSchema is None
    assert await registry.call_tool_result("nowhere", {}, version) == {"content": [TextContent(text="hi")]}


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
        _build_structured_content(TypeAdapter(list[int]), [1], object_only=True, check_sent_json=True)


# -- Tests: a structured result must conform to its outputSchema (issues #158, #160) --
# 2026-07-28, Tools, Output Schema: "Servers **MUST** provide structured results that conform to this schema."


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


class Count(BaseModel):
    n: int = Field(gt=0)


@dataclasses.dataclass
class CountDC:
    n: Annotated[int, Field(gt=0)]


def changed_count() -> Count:
    x = Count(n=1)
    x.n = -1
    return x


def changed_count_dc() -> CountDC:
    x = CountDC(n=1)
    x.n = -1
    return x


@pytest.mark.parametrize("version", STRUCTURED_VERSIONS)
@pytest.mark.parametrize("fn", [changed_count, changed_count_dc], ids=["model", "dataclass"])
async def test_value_changed_to_break_a_constraint_is_a_tool_error(fn: Callable[..., Any], version: str) -> None:
    mcp = AiohttpMCP()
    mcp.add_tool(fn, name="count")

    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("count", {}, version=version)


async def test_list_of_models_changed_to_break_a_constraint_is_a_tool_error_at_2026_07_28() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def counts() -> list[Count]:
        x = Count(n=1)
        x.n = -1
        return [Count(n=2), x]

    legacy = [await mcp.call_tool("counts", {}, version=v) for v in LEGACY_VERSIONS]
    with pytest.raises(ToolError, match="does not match its output schema"):
        await mcp.call_tool("counts", {}, version="2026-07-28")

    assert legacy == [{"content": [TextContent(text='{"n":2}'), TextContent(text='{"n":-1}')]}] * 3


class Closed(BaseModel):
    model_config = ConfigDict(extra="forbid")
    a: int

    @computed_field  # type: ignore[prop-decorator]
    @property
    def b(self) -> int:
        return self.a + 1


class Derived(BaseModel):
    a: int = Field(gt=0)

    @computed_field  # type: ignore[prop-decorator]
    @property
    def b(self) -> int:
        return self.a + 1


class Priced(BaseModel):
    price: decimal.Decimal


class Renamed(BaseModel):
    value: int = Field(serialization_alias="wireValue")


class Stamped(BaseModel):
    t: datetime.datetime

    @field_serializer("t")
    def show(self, t: datetime.datetime) -> str:
        return t.strftime("%d %b %Y")


def closed() -> Closed:
    return Closed(a=1)


def derived() -> Derived:
    return Derived(a=1)


def priced() -> Priced:
    return Priced(price=decimal.Decimal("1.50"))


def renamed() -> Renamed:
    return Renamed(value=1)


def stamped() -> Stamped:
    return Stamped(t=datetime.datetime(2027, 1, 1))


def called() -> Annotated[Callable[[], int], PlainSerializer(lambda f: f(), return_type=int)]:
    return lambda: 3


class Untyped(BaseModel):
    t: datetime.datetime

    @field_serializer("t")
    def show(self, t: datetime.datetime):  # type: ignore[no-untyped-def]
        return t.strftime("%d %b %Y")


def untyped() -> Untyped:
    return Untyped(t=datetime.datetime(2027, 1, 1))


class Packed(BaseModel):
    s: str

    @field_validator("s", mode="before")
    @classmethod
    def unpack(cls, s: Any) -> str:
        if not isinstance(s, bytes):
            raise ValueError("expected bytes")
        return s.decode()


def packed() -> Packed:
    return Packed(s=b"hi")  # type: ignore[arg-type]


class Tags(BaseModel):
    tags: set[int]


def tags_out_of_order() -> Tags:
    # A set that shrank keeps its large table: it iterates as [1, 8, 33], and a set built from that list as [8, 1, 33]
    s = set(range(100))
    for i in range(100):
        if i not in (1, 8, 33):
            s.discard(i)
    x = Tags(tags=set())
    x.tags = s
    return x


class WireOnly(BaseModel):
    # Validates by name only: at pydantic 2.11 its validation schema still names the field "wire", as the dump does
    model_config = ConfigDict(validate_by_alias=False, validate_by_name=True)
    n: int = Field(alias="wire")


def wire_only() -> WireOnly:
    return WireOnly.model_validate({"n": 1})


class Blob(BaseModel):
    # Serializes bytes as base64, and validation reads a JSON string as UTF-8: b"xyz" goes out as "eHl6", which
    # conforms to maxLength 4, and dumps back as "ZUhsNg=="
    model_config = ConfigDict(ser_json_bytes="base64")
    data: bytes = Field(max_length=4)


def blob() -> Blob:
    return Blob(data=b"xyz")


# Types that keep the check of the Python value: their serialization schema differs from their validation schema, or
# they run code of their own when validated or serialized, which could reject or change a value that conforms (a date
# in a custom format conforms to "format": "date-time", since JSON Schema 2020-12 does not assert formats by default),
# or they hold a set, whose elements a round trip could reorder
@pytest.mark.parametrize(
    ("fn", "versions", "structured", "text"),
    [
        pytest.param(closed, STRUCTURED_VERSIONS, {"a": 1, "b": 2}, '{"a":1,"b":2}', id="computed-field-extra-forbid"),
        pytest.param(derived, STRUCTURED_VERSIONS, {"a": 1, "b": 2}, '{"a":1,"b":2}', id="computed-field"),
        pytest.param(priced, STRUCTURED_VERSIONS, {"price": "1.50"}, '{"price":"1.50"}', id="decimal"),
        pytest.param(renamed, STRUCTURED_VERSIONS, {"wireValue": 1}, '{"wireValue":1}', id="serialization-alias"),
        pytest.param(stamped, STRUCTURED_VERSIONS, {"t": "01 Jan 2027"}, '{"t":"01 Jan 2027"}', id="field-serializer"),
        pytest.param(called, ["2026-07-28"], 3, "3", id="no-validation-schema"),
        pytest.param(
            untyped, STRUCTURED_VERSIONS, {"t": "01 Jan 2027"}, '{"t":"01 Jan 2027"}', id="untyped-field-serializer"
        ),
        pytest.param(packed, STRUCTURED_VERSIONS, {"s": "hi"}, '{"s":"hi"}', id="before-validator"),
        pytest.param(tags_out_of_order, STRUCTURED_VERSIONS, {"tags": [1, 8, 33]}, '{"tags":[1,8,33]}', id="set"),
        pytest.param(wire_only, STRUCTURED_VERSIONS, {"wire": 1}, '{"wire":1}', id="validate-by-name-only"),
        pytest.param(blob, STRUCTURED_VERSIONS, {"data": "eHl6"}, '{"data":"eHl6"}', id="bytes-read-back-differently"),
    ],
)
async def test_result_of_a_type_that_keeps_the_python_value_check_is_unchanged(
    fn: Callable[..., Any], versions: list[str], structured: Any, text: str
) -> None:
    mcp = AiohttpMCP()
    mcp.add_tool(fn, name="tool")

    results = [await mcp.call_tool("tool", {}, version=v) for v in versions]

    assert results == [{"content": [TextContent(text=text)], "structuredContent": structured}] * len(versions)


async def test_model_with_a_computed_field_changed_to_break_a_constraint_is_sent_unchecked() -> None:
    """The limit of the check: a type that keeps only the check of the Python value, which does not look into a model
    instance again, sends a model changed after construction as it is (#160)."""
    mcp = AiohttpMCP()

    @mcp.tool()
    def derived() -> Derived:
        x = Derived(a=1)
        x.a = -1
        return x

    result = await mcp.call_tool("derived", {}, version="2025-11-25")

    assert result == {"content": [TextContent(text='{"a":-1,"b":0}')], "structuredContent": {"a": -1, "b": 0}}


class Letter(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)
    s: str = Field(max_length=1)


def padded_letter() -> Letter:
    # Validation strips the spaces and accepts "x": validating the JSON sent alone would pass " x "
    x = Letter(s="x")
    x.s = " x "
    return x


class Counts(BaseModel):
    cs: Iterable[Count]


def changed_counts_iterable() -> Counts:
    # An Iterable validates its items lazily, when it is read
    x = Count(n=1)
    x.n = -1
    return Counts(cs=[x])


def changed_iterable() -> Iterable[Count]:
    x = Count(n=1)
    x.n = -1
    return [x]


class WireCount(BaseModel):
    n: int = Field(gt=0, alias="wire")


def changed_wire_count() -> WireCount:
    x = WireCount(wire=1)
    x.n = -1
    return x


@pytest.mark.parametrize(
    ("fn", "versions"),
    [
        pytest.param(padded_letter, STRUCTURED_VERSIONS, id="normalized-by-validation"),
        pytest.param(changed_counts_iterable, STRUCTURED_VERSIONS, id="iterable-field"),
        pytest.param(changed_iterable, ["2026-07-28"], id="iterable"),
        pytest.param(changed_wire_count, STRUCTURED_VERSIONS, id="alias"),
    ],
)
async def test_value_that_validation_would_hide_is_a_tool_error(fn: Callable[..., Any], versions: list[str]) -> None:
    mcp = AiohttpMCP()
    mcp.add_tool(fn, name="tool")

    for version in versions:
        with pytest.raises(ToolError, match="does not match its output schema"):
            await mcp.call_tool("tool", {}, version=version)


async def test_valid_result_of_an_aliased_model_is_unchanged() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    def wire_count() -> WireCount:
        return WireCount(wire=2)

    results = [await mcp.call_tool("wire_count", {}, version=v) for v in STRUCTURED_VERSIONS]

    assert results == [{"content": [TextContent(text='{"wire":2}')], "structuredContent": {"wire": 2}}] * 3


@pytest.mark.skipif(
    tuple(int(part) for part in pydantic.VERSION.split(".")[:2]) < (2, 12), reason="ser_json_temporal needs 2.12"
)
async def test_result_of_a_model_that_reads_its_dates_back_differently_is_unchanged() -> None:
    """A date as milliseconds since the epoch, which validation would read back as seconds: its serialization schema
    is a number, so the type keeps the check of the Python value."""

    class Stamp(BaseModel):
        model_config = ConfigDict(ser_json_temporal="milliseconds")
        t: datetime.datetime

    mcp = AiohttpMCP()

    @mcp.tool()
    def stamp() -> Stamp:
        return Stamp(t=datetime.datetime(1970, 1, 2, tzinfo=datetime.UTC))

    result = await mcp.call_tool("stamp", {}, version="2025-11-25")

    assert result == {"content": [TextContent(text='{"t":86400000.0}')], "structuredContent": {"t": 86400000.0}}
