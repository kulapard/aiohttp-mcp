"""Function introspection for generating tool parameter schemas.

Inspects function signatures and builds Pydantic models to generate
JSON Schema for MCP tool inputSchema. Ported from FastMCP's func_metadata.
"""

import inspect
import json
from collections.abc import Callable, Iterator, Sequence
from typing import Annotated, Any

from pydantic import BaseModel, ConfigDict, Field, WithJsonSchema, create_model
from pydantic.fields import FieldInfo
from pydantic.json_schema import GenerateJsonSchema, JsonSchemaMode

from .typedefs import get_fn_name


class InvalidSignature(Exception):
    """Raised when a callable cannot be registered as a tool, resource or prompt."""


class _CleanSchemaGenerator(GenerateJsonSchema):
    """JSON Schema generator that omits the root 'title' added by pydantic."""

    def generate(self, schema: Any, mode: JsonSchemaMode = "validation") -> dict[str, Any]:
        json_schema = super().generate(schema, mode=mode)
        json_schema.pop("title", None)
        json_schema.pop("description", None)
        return json_schema


class ArgModelBase(BaseModel):
    """Base model for dynamically generated argument models."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    @classmethod
    def clean_schema(cls) -> dict[str, Any]:
        """Generate JSON Schema without pydantic artifacts (title, description)."""
        return cls.model_json_schema(schema_generator=_CleanSchemaGenerator)

    def model_dump_one_level(self) -> dict[str, Any]:
        """Return a dict of the model's fields, one level deep.

        Sub-models are kept as pydantic models, not recursively dumped.
        """
        kwargs: dict[str, Any] = {}
        for field_name, field_info in self.__class__.model_fields.items():
            value = getattr(self, field_name)
            output_name = field_info.alias if field_info.alias else field_name
            kwargs[output_name] = value
        return kwargs


class FuncMetadata(BaseModel):
    """Metadata about a function including its argument model for validation."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    arg_model: Annotated[type[ArgModelBase], WithJsonSchema(None)]

    async def call_fn_with_arg_validation(
        self,
        fn: Callable[..., Any],
        arguments_to_validate: dict[str, Any],
        arguments_to_pass_directly: dict[str, Any] | None,
    ) -> Any:
        """Call the function with validated arguments."""
        arguments_pre_parsed = self._pre_parse_json(arguments_to_validate)
        arguments_parsed_model = self.arg_model.model_validate(arguments_pre_parsed)
        arguments_parsed_dict = arguments_parsed_model.model_dump_one_level()
        arguments_parsed_dict |= arguments_to_pass_directly or {}
        return await call_awaiting(fn, arguments_parsed_dict)

    def _pre_parse_json(self, data: dict[str, Any]) -> dict[str, Any]:
        """Pre-parse string values that should be JSON.

        Handles cases like '["a", "b"]' being passed as a string instead of a list.
        """
        new_data = data.copy()

        key_to_field_info = self._field_info_by_key()
        for data_key, data_value in data.items():
            if data_key not in key_to_field_info:
                continue
            field_info = key_to_field_info[data_key]
            if isinstance(data_value, str) and field_info.annotation is not str:
                new_data[data_key] = _pre_parsed(data_value)

        return new_data

    def _field_info_by_key(self) -> dict[str, FieldInfo]:
        """Each field of the argument model by its name and, if it has one, by its alias."""
        key_to_field_info: dict[str, FieldInfo] = {}
        for field_name, field_info in self.arg_model.model_fields.items():
            key_to_field_info[field_name] = field_info
            if field_info.alias:
                key_to_field_info[field_info.alias] = field_info
        return key_to_field_info


def _pre_parsed(value: str) -> Any:
    """``value`` parsed if it is a JSON array, object or null.

    A JSON string, number or boolean, or text that is not JSON, gives ``value`` itself.
    """
    try:
        pre_parsed = json.loads(value)
    except json.JSONDecodeError:
        return value
    if isinstance(pre_parsed, str | int | float):
        return value
    return pre_parsed


async def call_awaiting(fn: Callable[..., Any], kwargs: dict[str, Any]) -> Any:
    """Call ``fn`` with ``kwargs``, await what it returns for as long as that is awaitable, and list a generator.

    The result decides, not ``fn``: a callable instance with ``async def __call__``, or a sync wrapper that
    returns a coroutine, is not a coroutine function but returns one, and an ``async def`` may return another
    coroutine. A generator or async generator, from a generator function or returned, becomes the list of what
    it yields, as if ``fn`` had returned that list (#226).
    """
    result = fn(**kwargs)
    while inspect.isawaitable(result):
        awaited = await result
        # A Tortoise ORM model awaits to itself: awaiting it again would never end, nor yield to the event loop
        if awaited is result:
            break
        result = awaited
    if inspect.isasyncgen(result):
        return [item async for item in result]
    if inspect.isgenerator(result):
        return list(result)
    return result


def func_metadata(
    func: Callable[..., Any],
    skip_names: Sequence[str] = (),
) -> FuncMetadata:
    """Extract metadata from a function, including a pydantic model for its parameters.

    Args:
        func: The function to introspect.
        skip_names: Parameter names to exclude (e.g., context parameters).

    Returns:
        FuncMetadata with arg_model for validation and schema generation.
    """
    try:
        sig = inspect.signature(func, eval_str=True)
    except NameError as e:
        raise InvalidSignature(f"Unable to evaluate type annotations for {get_fn_name(func)!r}") from e

    dynamic_pydantic_model_params: dict[str, Any] = {}

    for param in sig.parameters.values():
        if param.name.startswith("_"):
            raise InvalidSignature(f"Parameter {param.name} of {get_fn_name(func)} cannot start with '_'")
        if param.name in skip_names:
            continue
        field_name, field_definition = _field_definition(param)
        dynamic_pydantic_model_params[field_name] = field_definition

    arguments_model = create_model(
        f"{get_fn_name(func)}Arguments",
        __base__=ArgModelBase,
        **dynamic_pydantic_model_params,
    )

    _refuse_x_mcp_header(arguments_model, get_fn_name(func))
    return FuncMetadata(arg_model=arguments_model)


def _field_definition(param: inspect.Parameter) -> tuple[str, Any]:
    """The name of the argument model's field for ``param`` and its definition for ``create_model``."""
    annotation = param.annotation if param.annotation is not inspect.Parameter.empty else Any
    field_name = param.name
    field_kwargs: dict[str, Any] = {}
    field_metadata: list[Any] = []

    if param.annotation is inspect.Parameter.empty:
        field_metadata.append(WithJsonSchema({"title": param.name, "type": "string"}))

    # Avoid shadowing BaseModel attributes
    if hasattr(BaseModel, field_name) and callable(getattr(BaseModel, field_name)):
        field_kwargs["alias"] = field_name
        field_name = f"field_{field_name}"

    annotated_type = Annotated[(annotation, *field_metadata, Field(**field_kwargs))]  # type: ignore[valid-type]

    if param.default is not inspect.Parameter.empty:
        return field_name, (annotated_type, param.default)
    return field_name, annotated_type


def _refuse_x_mcp_header(arguments_model: type[ArgModelBase], fn_name: str) -> None:
    """Refuse a parameter whose input schema asks clients to mirror a value into an ``Mcp-Param-{Name}`` header.

    2026-07-28, Streamable HTTP, Server Behavior for Custom Headers: the server "MUST validate that encoded header
    values [...] match the corresponding values in the request body". Until the server does (#191), a tool that
    asks for such a header would let a gateway route on a value the tool never sees.
    """
    schema = arguments_model.clean_schema()
    definitions = schema.get("$defs", {})
    for parameter, parameter_schema in schema.get("properties", {}).items():
        if _has_x_mcp_header(parameter_schema, definitions, set()):
            raise InvalidSignature(
                f"Parameter {parameter} of {fn_name} has x-mcp-header in its input schema, which is not supported"
            )


# Schema keywords whose values are instance data, not schemas: an x-mcp-header key in them asks for no header
_DATA_KEYWORDS = frozenset({"default", "examples", "const", "enum"})
_NAME_KEYWORDS = frozenset({"properties", "patternProperties", "dependentSchemas", "dependentRequired"})


def _has_x_mcp_header(node: Any, definitions: dict[str, Any], seen: set[str]) -> bool:
    """True if a schema in ``node`` has the ``x-mcp-header`` keyword, reading each ``$ref`` once."""
    if isinstance(node, list):
        return any(_has_x_mcp_header(item, definitions, seen) for item in node)
    if not isinstance(node, dict):
        return False
    if "x-mcp-header" in node:
        return True
    # One frame per level: the generator stays suspended while the walk goes down
    for value in _subschemas(node, definitions, seen):
        if _has_x_mcp_header(value, definitions, seen):
            return True
    return False


def _subschemas(node: dict[str, Any], definitions: dict[str, Any], seen: set[str]) -> Iterator[Any]:
    """The values of ``node`` that may hold schemas, in order: the definition its ``$ref`` names, then its keywords.

    A ``$ref`` that is not a string or that was read before names none, which ends a cycle of references. The values
    of ``_DATA_KEYWORDS`` are left out.
    """
    ref = node.get("$ref")
    if isinstance(ref, str) and ref not in seen:
        seen.add(ref)
        yield definitions.get(ref.removeprefix("#/$defs/"))
    for keyword, value in node.items():
        if keyword in _DATA_KEYWORDS:
            continue
        # The keys of these keywords are property names or patterns: only their values are schemas or name lists
        if keyword in _NAME_KEYWORDS and isinstance(value, dict):
            value = list(value.values())
        yield value
