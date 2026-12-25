"""Tests for aiohttp_mcp.protocol.contract: the input schema of a function and the arguments it receives."""

import inspect
from collections.abc import Callable
from typing import Annotated, Any

import pytest
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, Json, ValidationError, WithJsonSchema
from typing_extensions import TypeAliasType

from aiohttp_mcp import AiohttpMCP
from aiohttp_mcp.protocol.contract import Contract
from aiohttp_mcp.protocol.func_metadata import InvalidSignature, call_awaiting, resolved_signature
from aiohttp_mcp.protocol.typedefs import get_fn_name

from .utils import Node

# A tool parameter mirrored into an Mcp-Param-Region header (2026-07-28, Streamable HTTP, Custom Headers from Tool
# Parameters), which the server does not check yet (#191)
REGION = Field(json_schema_extra={"x-mcp-header": "Region"})


class Placement(BaseModel):
    zone: str
    region: Annotated[str, REGION]


class Deployment(BaseModel):
    placement: Placement


def contract(fn: Callable[..., Any], skip_names: tuple[str, ...] = ()) -> Contract:
    """The contract of ``fn`` as registration builds it, with the resolved signature of a tool named after it."""
    label = f"Tool {get_fn_name(fn)!r}"
    return Contract.of(fn, resolved_signature(fn, label), label, skip_names)


class Point(BaseModel):
    x: int


# Recursive aliases: their published schemas are a $ref that leads back to itself
Tree = TypeAliasType("Tree", "list[Tree] | int")
Loop = TypeAliasType("Loop", "Loop | str")  # pydantic accepts it  # ty: ignore[cyclic-type-alias-definition]
# Its published schema is a $ref to a definition that holds another $ref
TreeOrText = TypeAliasType("TreeOrText", Tree | str)
# Its published schema is a $ref to another document, which no $defs of the input schema holds
Elsewhere = Annotated[Any, WithJsonSchema({"$ref": "https://example.com/schema.json"})]


async def received(annotation: Any, value: Any) -> Any:
    """What a tool whose one parameter has ``annotation`` receives when the client sends ``value``."""

    def f(x: Any) -> Any:
        return x

    f.__annotations__["x"] = annotation
    return f(**contract(f).arguments({"x": value}))


async def test_basic_function_metadata() -> None:
    def f(x: int, y: str) -> str:
        return f"{x}-{y}"

    meta = contract(f)
    schema = meta.input_schema
    assert "x" in schema["properties"]
    assert "y" in schema["properties"]
    assert schema["properties"]["x"]["type"] == "integer"
    assert schema["properties"]["y"]["type"] == "string"
    assert set(schema["required"]) == {"x", "y"}


async def test_skip_names() -> None:
    def f(x: int, ctx: str) -> str:
        return ""

    meta = contract(f, ("ctx",))
    schema = meta.input_schema
    assert "x" in schema["properties"]
    assert "ctx" not in schema["properties"]


async def test_unannotated_parameter() -> None:
    def f(x) -> str:  # noqa: ANN001
        return str(x)

    meta = contract(f)
    schema = meta.input_schema
    assert "x" in schema["properties"]
    # Unannotated params get a string-typed fallback schema
    assert schema["properties"]["x"] == {"title": "x", "type": "string"}


async def test_parameter_starting_with_underscore_raises() -> None:
    def f(_private: int) -> int:
        return _private

    with pytest.raises(InvalidSignature, match=r"^Parameter _private of f cannot start with '_'$"):
        contract(f)


async def test_validation_error_names_the_function() -> None:
    """A client reads the message in the tool error."""

    def add(x: int) -> int:
        return x

    with pytest.raises(ValidationError, match=r"^1 validation error for addArguments\n"):
        contract(add).arguments({"x": "one"})


def json_first(json: int, field_json: int) -> None: ...


def json_last(field_json: int, json: int) -> None: ...


@pytest.mark.parametrize("fn", [json_first, json_last])
async def test_parameter_that_would_replace_another_is_refused(fn: Callable[..., None]) -> None:
    """``json`` is the field ``field_json`` of the argument model: one of the two values was lost (PR #254)."""
    with pytest.raises(InvalidSignature, match="rename field_json"):
        contract(fn)


async def test_alias_for_basemodel_attribute() -> None:
    """Parameters named after BaseModel methods (like 'json') get aliased."""

    def f(json: str) -> str:
        return json

    meta = contract(f)
    schema = meta.input_schema
    # The schema should still expose the original name "json"
    assert "json" in schema["properties"]


async def test_pre_parse_json_list_string() -> None:
    """String '["a","b"]' is pre-parsed to a list when the param expects list[str]."""

    def f(items: list[str]) -> list[str]:
        return items

    meta = contract(f)
    result = f(**meta.arguments({"items": '["a", "b"]'}))
    assert result == ["a", "b"]


async def test_pre_parse_json_ignores_plain_string() -> None:
    """String values for str params are not JSON-parsed."""

    def f(name: str) -> str:
        return name

    meta = contract(f)
    result = f(**meta.arguments({"name": "hello"}))
    assert result == "hello"


async def test_pre_parse_json_ignores_scalar() -> None:
    """JSON-parseable scalar '42' for int param is left as string (pydantic coerces it)."""

    def f(count: int) -> int:
        return count

    meta = contract(f)
    result = f(**meta.arguments({"count": "42"}))
    assert result == 42


async def test_default_parameter_values() -> None:
    def f(x: int, y: str = "default") -> str:
        return f"{x}-{y}"

    meta = contract(f)
    schema = meta.input_schema
    assert schema["required"] == ["x"]
    assert "y" not in schema.get("required", [])


async def test_call_async_function() -> None:
    async def f(x: int) -> int:
        return x * 2

    meta = contract(f)
    result = await call_awaiting(f, meta.arguments({"x": 5}))
    assert result == 10


async def test_call_with_extra_args() -> None:
    def f(x: int, extra: str) -> str:
        return f"{x}-{extra}"

    meta = contract(f, ("extra",))
    assert meta.arguments({"x": 1}) == {"x": 1}
    assert f(**meta.arguments({"x": 1}), extra="injected") == "1-injected"


async def test_pre_parse_json_dict_string() -> None:
    """String '{"a": 1}' is pre-parsed to a dict when the param expects dict."""

    def f(data: dict[str, Any]) -> dict[str, Any]:
        return data

    meta = contract(f)
    result = f(**meta.arguments({"data": '{"a": 1}'}))
    assert result == {"a": 1}


async def test_clean_schema_strips_title_and_description() -> None:
    def f(x: int) -> int:
        """Some docstring."""
        return x

    meta = contract(f)
    schema = meta.input_schema
    assert "title" not in schema
    assert "description" not in schema


class RegionByPattern(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={"patternProperties": {"^region": {"type": "string", "x-mcp-header": "Region"}}}
    )


def region_in_pattern_properties(placement: RegionByPattern) -> None: ...


class RegionAfterExamples(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={"examples": [{}], "patternProperties": {"^region": {"x-mcp-header": "Region"}}}
    )


def region_after_examples(placement: RegionAfterExamples) -> None: ...


def region_in_signature(region: Annotated[str, REGION], query: str) -> None: ...


def region_as_default(query: str, region: str = REGION) -> None: ...


def region_in_nested_model(query: str, deployment: Deployment) -> None: ...


def region_in_list_of_models(placements: list[Placement]) -> None: ...


def region_in_optional_model(placement: Placement | None = None) -> None: ...


@pytest.mark.parametrize(
    ("fn", "parameter"),
    [
        pytest.param(region_in_signature, "region", id="annotated-parameter"),
        pytest.param(region_as_default, "region", id="field-as-default"),
        pytest.param(region_in_nested_model, "deployment", id="model-inside-a-model"),
        pytest.param(region_in_list_of_models, "placements", id="list-of-models"),
        pytest.param(region_in_optional_model, "placement", id="optional-model"),
        pytest.param(region_in_pattern_properties, "placement", id="pattern-properties"),
        pytest.param(region_after_examples, "placement", id="after-instance-data"),
    ],
)
async def test_x_mcp_header_is_refused_until_it_is_supported(fn: Callable[..., None], parameter: str) -> None:
    """Until #191 checks the Mcp-Param header against the arguments, a tool that asks clients to send one is refused:
    the server "MUST validate that encoded header values [...] match the corresponding values in the request body"
    (2026-07-28, Streamable HTTP, Server Behavior for Custom Headers)."""
    with pytest.raises(InvalidSignature) as error:
        AiohttpMCP().add_tool(fn)

    assert str(error.value) == (
        f"Parameter {parameter} of {get_fn_name(fn)} has x-mcp-header in its input schema, which is not supported"
    )


async def test_recursive_model_without_x_mcp_header_is_accepted() -> None:
    def walk(tree: Node, depth: int) -> None: ...

    mcp = AiohttpMCP()
    mcp.add_tool(walk)

    [tool] = await mcp.list_tools()
    assert set(tool.inputSchema["properties"]) == {"tree", "depth"}


async def test_tool_with_x_mcp_header_is_not_registered() -> None:
    mcp = AiohttpMCP()

    with pytest.raises(InvalidSignature):
        mcp.tool()(region_in_signature)

    assert await mcp.list_tools() == []


class Aliased(BaseModel):
    value: str = Field(alias="x-mcp-header")


def key_in_property_name(item: Aliased) -> None: ...


def key_in_default(options: dict[str, int] = {"x-mcp-header": 1}) -> None: ...  # noqa: B006


def key_in_examples(region: Annotated[str, Field(examples=[{"x-mcp-header": "Region"}])]) -> None: ...


class NamedByPattern(BaseModel):
    model_config = ConfigDict(json_schema_extra={"patternProperties": {"x-mcp-header": {"type": "string"}}})


class NamedByDependency(BaseModel):
    model_config = ConfigDict(
        json_schema_extra={
            "dependentRequired": {"x-mcp-header": ["a"]},
            "dependentSchemas": {"x-mcp-header": {"type": "object"}},
        }
    )


def key_in_pattern_properties(item: NamedByPattern) -> None: ...


def key_in_dependencies(item: NamedByDependency) -> None: ...


@pytest.mark.parametrize(
    "fn", [key_in_property_name, key_in_default, key_in_examples, key_in_pattern_properties, key_in_dependencies]
)
async def test_x_mcp_header_as_data_is_accepted(fn: Callable[..., None]) -> None:
    """Only the ``x-mcp-header`` keyword of a schema asks for a header, not a property or a value of that name."""
    AiohttpMCP().add_tool(fn)


async def test_unresolvable_annotation_raises() -> None:
    def f(x: int) -> None: ...

    f.__annotations__["x"] = "Missing"

    with pytest.raises(InvalidSignature, match=r"^Tool 'f' has an annotation that does not resolve: name 'Missing'"):
        contract(f)


@pytest.mark.parametrize(
    ("annotation", "text", "expected"),
    [
        pytest.param(list[str], '["a", "b"]', ["a", "b"], id="list"),
        pytest.param(dict[str, int], '{"a":1}', {"a": 1}, id="dict"),
        pytest.param(Point, '{"x":1}', Point(x=1), id="model"),
    ],
)
async def test_pre_parse_json_aliased_parameter(annotation: Any, text: str, expected: Any) -> None:
    """A parameter named after a BaseModel method is found by its alias and pre-parsed."""

    def f(json: Any) -> Any:
        return json

    f.__annotations__["json"] = annotation
    result = f(**contract(f).arguments({"json": text}))
    assert result == expected


async def test_pre_parse_json_ignores_text_that_is_not_json() -> None:
    """A string that is not JSON is passed on as is, also when its type allows ``null``."""

    def f(name: str | None) -> str | None:
        return name

    meta = contract(f)
    result = f(**meta.arguments({"name": "hello"}))
    assert result == "hello"


@pytest.mark.parametrize(
    ("annotation", "text", "expected"),
    [
        pytest.param(Json[list[int]], "[1,2]", [1, 2], id="type-json-list"),
        pytest.param(Json[Point], '{"x":1}', Point(x=1), id="type-json-model"),
        pytest.param(Json[int | None], "null", None, id="type-json-null"),
        pytest.param(Json[list[int]] | None, "[1,2]", [1, 2], id="anyOf-json-list"),
        pytest.param(str | None, '{"a":1}', '{"a":1}', id="anyOf-object"),
        pytest.param(str | dict[str, int], "[1]", "[1]", id="anyOf-array"),
        pytest.param(str | list[int], "null", "null", id="anyOf-null"),
        pytest.param(Tree | str, '{"a":1}', '{"a":1}', id="ref"),
        pytest.param(Loop, "[1]", "[1]", id="ref-to-itself"),
        pytest.param(TreeOrText, '{"a":1}', '{"a":1}', id="ref-to-ref"),
        pytest.param(
            Annotated[Any, WithJsonSchema({"oneOf": [{"type": "string"}, {"type": "array"}]})],
            '{"a":1}',
            '{"a":1}',
            id="oneOf",
        ),
    ],
)
async def test_json_string_of_a_type_the_schema_does_not_allow_stays_a_string(
    annotation: Any, text: str, expected: Any
) -> None:
    """The parameter gets the string as sent, which ``Json[...]`` then decodes itself (#244)."""
    assert await received(annotation, text) == expected


@pytest.mark.parametrize(
    ("annotation", "text", "expected"),
    [
        pytest.param(list[int], "[1,2]", [1, 2], id="type"),
        pytest.param(
            Annotated[Any, WithJsonSchema({"type": ["array", "null"]})], "[1,2]", [1, 2], id="type-list-of-types"
        ),
        pytest.param(list[int] | None, "[1,2]", [1, 2], id="anyOf-array"),
        pytest.param(str | dict[str, int], '{"a":1}', {"a": 1}, id="anyOf-object"),
        pytest.param(str | None, "null", None, id="anyOf-null"),
        pytest.param(
            Annotated[Any, WithJsonSchema({"oneOf": [{"type": "string"}, {"type": "array"}]})], "[1]", [1], id="oneOf"
        ),
        pytest.param(Point, '{"x":1}', Point(x=1), id="ref"),
        pytest.param(Point | str, '{"x":1}', Point(x=1), id="anyOf-ref"),
        pytest.param(Tree, "[1,[2]]", [1, [2]], id="ref-to-anyOf"),
        pytest.param(TreeOrText, "[1,[2]]", [1, [2]], id="ref-to-ref"),
        pytest.param(Elsewhere, "[1]", [1], id="ref-to-another-document"),
        pytest.param(Any, "[1]", [1], id="no-restriction"),
        pytest.param(
            Annotated[Any, WithJsonSchema({"anyOf": [{"type": "string"}, True]})], "[1]", [1], id="boolean-schema"
        ),
    ],
)
async def test_json_string_of_a_type_the_schema_allows_is_parsed(annotation: Any, text: str, expected: Any) -> None:
    assert await received(annotation, text) == expected


async def test_json_string_for_an_unannotated_parameter_stays_a_string() -> None:
    """Its published schema is ``"type": "string"``."""

    def f(x):  # noqa: ANN001, ANN202
        return x

    assert contract(f).arguments({"x": "[1]"}) == {"x": "[1]"}


@pytest.mark.parametrize(
    ("annotation", "text", "expected"),
    [
        pytest.param(list[int], "[1]", [1], id="type"),
        pytest.param(str | list[int], '{"a":1}', '{"a":1}', id="type-not-allowed"),
        pytest.param(TreeOrText, "[1]", [1], id="ref"),
        pytest.param(TreeOrText, '{"a":1}', '{"a":1}', id="ref-type-not-allowed"),
        pytest.param(Elsewhere, "[1]", [1], id="ref-to-another-document"),
        pytest.param(Any, "[1]", "[1]", id="any"),
        pytest.param(inspect.Parameter.empty, "[1]", "[1]", id="unannotated"),
    ],
)
async def test_json_string_in_var_keyword_is_parsed_if_its_annotation_allows(
    annotation: Any, text: str, expected: Any
) -> None:
    def f(**rest: Any) -> None: ...

    if annotation is inspect.Parameter.empty:
        del f.__annotations__["rest"]
    else:
        f.__annotations__["rest"] = annotation
    assert contract(f).arguments({"x": text}) == {"x": expected}


async def test_tool_whose_schema_refers_to_another_document_is_registered() -> None:
    def tool(x: Elsewhere) -> None: ...

    mcp = AiohttpMCP()
    mcp.add_tool(tool)

    [registered] = await mcp.list_tools()
    assert registered.inputSchema["properties"]["x"]["$ref"] == "https://example.com/schema.json"


async def test_json_string_argument_is_validated_once() -> None:
    seen: list[Any] = []

    def record(value: Any) -> Any:
        seen.append(value)
        return value

    await received(Annotated[str | list[int], AfterValidator(record)], "[1]")
    assert seen == [[1]]


async def test_unknown_argument_is_dropped() -> None:

    def f(items: list[str]) -> None: ...

    meta = contract(f)
    assert meta.arguments({"items": '["a"]', "other": '["b"]'}) == {"items": ["a"]}


async def test_deeply_nested_schema_is_accepted() -> None:
    """A hand-written schema 600 levels deep registers: the x-mcp-header walk takes one frame per level."""
    schema: dict[str, Any] = {}
    for _ in range(600):
        schema = {"items": schema}

    def deep(x: Annotated[list[Any], WithJsonSchema(schema)]) -> None: ...

    mcp = AiohttpMCP()
    mcp.add_tool(deep)

    [tool] = await mcp.list_tools()
    assert set(tool.inputSchema["properties"]) == {"x"}
