"""What the annotations of a registered function promise: the values it receives and the data a client gets (ADR 0005).

pydantic builds the schemas, validates, converts and serializes. This module tells it what it cannot know: which JSON a
client may send as a string, which return types are content blocks and not data, and that JSON has no NaN.
"""

import inspect
import json
import logging
import warnings
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass
from typing import Annotated, Any, get_args, get_origin

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, WithJsonSchema, create_model
from pydantic.errors import PydanticUndefinedAnnotation
from pydantic.json_schema import GenerateJsonSchema, JsonSchemaMode

from .func_metadata import InvalidSignature
from .models import AudioContent, Content, EmbeddedResource, ImageContent, ResourceLink, TextContent
from .typedefs import get_fn_name

logger = logging.getLogger(__name__)

_CONTENT_TYPES = (TextContent, ImageContent, AudioContent, EmbeddedResource, ResourceLink)
# Serializes a value by what it is, for a function whose return type says nothing. NaN stays one, for _json to refuse
_ANY = TypeAdapter[Any](Any, config=ConfigDict(ser_json_inf_nan="constants"))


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


@dataclass(frozen=True)
class Result:
    """What a function returned, as a client gets it at any version."""

    # Data is one text block with its JSON; content blocks are the function's own
    content: list[Content]
    # The value the JSON holds, for a function with an output schema
    data: Any = None


@dataclass(frozen=True)
class Contract:
    """The annotations of a function, applied to its arguments and to what it returns. Built once, at registration.

    It knows neither what the function is registered as nor the served version, so neither changes the data.
    """

    arg_model: type[ArgModelBase]
    # Of array, object and null, the types the published schema of each parameter allows, by the parameter's name there
    json_types: dict[str, frozenset[str]]
    # The JSON Schema of the serialized return value, whatever its root; None if there is nothing to describe
    output_schema: dict[str, Any] | None
    # The adapter of the return type, or of Any without an output schema
    output_adapter: TypeAdapter[Any]
    # The return type is a content block, or a list or union that holds one
    returns_blocks: bool

    @classmethod
    def of(
        cls, fn: Callable[..., Any], signature: inspect.Signature, label: str, skip_names: Sequence[str] = ()
    ) -> "Contract":
        """The contract of ``fn`` with ``signature``, resolved (``resolved_signature``).

        ``label`` names what is registered in a refusal, as ``Tool 'name'``. ``skip_names`` are parameters a client
        does not pass, such as the ``Context``.
        """
        arg_model = _argument_model(fn, signature, label, skip_names)
        schema = arg_model.clean_schema()
        _refuse_x_mcp_header(schema, get_fn_name(fn))
        definitions = schema.get("$defs", {})
        json_types = {
            name: _allowed_json_types(parameter_schema, definitions, set())
            for name, parameter_schema in schema.get("properties", {}).items()
        }
        return cls(arg_model, json_types, *_output(signature, label))

    @property
    def input_schema(self) -> dict[str, Any]:
        return self.arg_model.clean_schema()

    def arguments(self, raw: dict[str, Any]) -> dict[str, Any]:
        """The arguments a client sent, validated and converted to what the parameters declare.

        Some clients send '["a", "b"]' for a list: a string that holds a JSON array, object or null is parsed first,
        if the parameter's schema allows that type. A parameter whose schema does not, such as ``Json[list[str]]`` or,
        for an object, ``str | None``, needs the string itself (#244).
        """
        parsed = {
            key: _pre_parsed(value, self.json_types.get(key, frozenset())) if isinstance(value, str) else value
            for key, value in raw.items()
        }
        return self.arg_model.model_validate(parsed).model_dump_one_level()

    def result(self, value: Any) -> Result:
        """What the function returned, as a client gets it; raises if it does not match the return type.

        With an output schema the value is data: validated and serialized as the return type declares it, so a field
        the type does not declare stays out. Without one, content blocks go out as they are, and anything else as data.
        """
        if self.output_schema is not None:
            data = self._data(value)
            # A schema a type writes itself may say object for a value that is none
            if self.output_schema.get("type") == "object" and not isinstance(data, dict):
                raise ValueError("not an object")
            return Result([TextContent(text=_json(data))], data)
        if isinstance(value, list | tuple) and (self.returns_blocks or _has_block(value)):
            return Result([self._block(item) for item in value])
        return Result([self._block(value)])

    def _block(self, value: Any) -> Content:
        """A content block as it is, a string as its text and any other value as its JSON."""
        if isinstance(value, _CONTENT_TYPES):
            return value
        data = self._data(value)
        return TextContent(text=data if isinstance(data, str) else _json(data))

    def _data(self, value: Any) -> Any:
        """``value`` checked against the return type and converted to what JSON holds.

        An instance of a model or dataclass is not validated again: a model changed after construction, or a stdlib
        dataclass built with a value that breaks a field constraint, goes out with that value (#160).
        ``ConfigDict(validate_assignment=True)`` makes an assignment to a model's own fields raise inside the function;
        it does not cover ``model_construct()``, ``model_copy(update=...)``, a change inside a container field or a
        nested model without the setting.
        """
        validated = self.output_adapter.validate_python(value)
        # Without a schema nothing says what the value holds: an object pydantic cannot serialize becomes its str()
        fallback = str if self.output_schema is None else None
        # Pydantic only warns when a model was mutated into a value its schema forbids
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            return self.output_adapter.dump_python(validated, mode="json", by_alias=True, fallback=fallback)


def _has_block(items: Sequence[Any]) -> bool:
    return any(isinstance(item, _CONTENT_TYPES) for item in items)


def _json(data: Any) -> str:
    """The JSON text of ``data``. NaN and infinity raise: JSON has neither, and the transport would send null (#158).

    Only a float pydantic leaves one is seen here: under a serializer without a return type it writes ``None``.
    """
    return json.dumps(data, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


# -- The return type -------------------------------------------------------

# Return types whose structuredContent would only repeat the text
_TEXT_TYPES = (str, bytes, None, type(None), Any)
# Marks what _KindGenerator finds in a schema it generates only to be read here, never published
_KIND = "x-aiohttp-mcp-kind"


class _KindGenerator(GenerateJsonSchema):
    """Marks the schemas of content blocks, of other models and of the types in ``_TEXT_TYPES``.

    pydantic has then read through every alias, ``Annotated`` and forward reference, in the way it validates.
    """

    def ser_schema(self, schema: Any) -> dict[str, Any] | None:
        """No serializer counts: a type that only goes out as a string is not text."""
        return None

    def model_schema(self, schema: Any) -> dict[str, Any]:
        kind = "block" if issubclass(schema["cls"], _CONTENT_TYPES) else "data"
        return {**super().model_schema(schema), _KIND: kind}

    def str_schema(self, schema: Any) -> dict[str, Any]:
        return {**super().str_schema(schema), _KIND: "text"}

    def bytes_schema(self, schema: Any) -> dict[str, Any]:
        return {**super().bytes_schema(schema), _KIND: "text"}

    def none_schema(self, schema: Any) -> dict[str, Any]:
        return {**super().none_schema(schema), _KIND: "text"}

    def any_schema(self, schema: Any) -> dict[str, Any]:
        return {**super().any_schema(schema), _KIND: "text"}


def _output(signature: inspect.Signature, label: str) -> tuple[dict[str, Any] | None, TypeAdapter[Any], bool]:
    """The output schema of the return annotation of ``signature``, the adapter, and whether it returns blocks.

    ``str``, ``bytes``, ``None`` and ``Any`` get no schema, since ``structuredContent`` would only repeat the text, and
    neither does a content block, alone or in a list or union: it is content, not data to describe.

    A name pydantic finds undefined in a type the annotation names, such as a field of a ``TypedDict``, raises
    ``InvalidSignature`` (#217). Any other failure to build a schema leaves the function without one, with a warning.
    """
    no_schema = None, _ANY, False
    annotation = signature.return_annotation
    declared = get_args(annotation)[0] if get_origin(annotation) is Annotated else annotation
    if annotation is inspect.Parameter.empty or declared in _TEXT_TYPES:
        return no_schema
    try:
        adapter = TypeAdapter[Any](annotation)
        adapter.rebuild()  # builds what is deferred, and raises for a name a type leaves undefined
        schema = adapter.json_schema(mode="serialization")
        kind = _kind(declared, adapter)
    except PydanticUndefinedAnnotation as e:
        raise InvalidSignature(
            f"{label} return annotation names a type whose annotation does not resolve: {e.message}"
        ) from e
    except Exception:
        logger.warning(
            "Could not generate outputSchema for %s with return annotation %r", label, annotation, exc_info=True
        )
        return no_schema
    if kind == "data":
        return schema, adapter, False
    return None, _ANY, kind == "block"


def _kind(declared: Any, adapter: TypeAdapter[Any]) -> str:
    """Whether a return type is a ``block``, ``text`` that JSON would only repeat, or ``data`` to describe.

    A class decides by itself; pydantic reads through anything else, such as a union, a list or a type alias.
    """
    if isinstance(declared, type):
        return "block" if issubclass(declared, _CONTENT_TYPES) else "data"
    marked = adapter.json_schema(mode="serialization", schema_generator=_KindGenerator)
    if _holds_block(marked):
        return "block"
    root = _followed(marked, marked, set())
    # A type pydantic reads as a string of a format, such as Path, is not text; bytes have the format binary
    return "text" if root.get(_KIND) == "text" and root.get("format", "binary") == "binary" else "data"


def _followed(schema: dict[str, Any], root: dict[str, Any], seen: set[str]) -> dict[str, Any]:
    """The definition in ``root`` a chain of ``$ref`` leads to; an empty schema for one read before or not there."""
    while (ref := schema.get("$ref")) is not None:
        if ref in seen:
            return {}
        seen.add(ref)
        schema = root.get("$defs", {}).get(ref.removeprefix("#/$defs/"), {})
    return schema


def _holds_block(root: dict[str, Any]) -> bool:
    """Whether a schema of ``_KindGenerator`` is a content block, or an array or union that holds one."""
    seen: set[str] = set()
    pending: list[Any] = [root]
    while pending:
        part = pending.pop()
        if not isinstance(part, dict):  # a boolean schema, which only a hand-written schema has
            continue
        schema = _followed(part, root, seen)
        if schema.get(_KIND) == "block":
            return True
        if schema.get(_KIND) == "data":  # the blocks in a RootModel are its data
            continue
        for keyword in ("anyOf", "oneOf", "prefixItems"):
            pending.extend(schema.get(keyword, ()))
        pending.append(schema.get("items"))
    return False


# -- The parameters --------------------------------------------------------


def _argument_model(
    fn: Callable[..., Any], signature: inspect.Signature, label: str, skip_names: Sequence[str]
) -> type[ArgModelBase]:
    """The pydantic model of the parameters of ``fn``, without ``skip_names``."""
    fields: dict[str, Any] = {}
    for param in signature.parameters.values():
        if param.name.startswith("_"):
            raise InvalidSignature(f"Parameter {param.name} of {get_fn_name(fn)} cannot start with '_'")
        if param.name in skip_names:
            continue
        field_name, field_definition = _field_definition(param)
        fields[field_name] = field_definition

    model = create_model(f"{get_fn_name(fn)}Arguments", __base__=ArgModelBase, **fields)
    try:
        # Builds what is deferred; a name a type's own annotations leave undefined refuses the function (#217)
        model.model_rebuild()
    except PydanticUndefinedAnnotation as e:
        raise InvalidSignature(
            f"{label} parameter annotations name a type whose annotation does not resolve: {e.message}"
        ) from e
    return model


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


def _refuse_x_mcp_header(schema: dict[str, Any], fn_name: str) -> None:
    """Refuse a parameter whose input schema asks clients to mirror a value into an ``Mcp-Param-{Name}`` header.

    2026-07-28, Streamable HTTP, Server Behavior for Custom Headers: the server "MUST validate that encoded header
    values [...] match the corresponding values in the request body". Until the server does (#191), a tool that
    asks for such a header would let a gateway route on a value the tool never sees.
    """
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


def _pre_parsed(value: str, allowed: frozenset[str]) -> Any:
    """``value`` parsed if it is a JSON array, object or null and ``allowed`` has that type, else ``value`` itself."""
    if not allowed:
        return value
    try:
        pre_parsed = json.loads(value)
    except json.JSONDecodeError:
        return value
    return pre_parsed if _PRE_PARSED_TYPES.get(type(pre_parsed)) in allowed else value


# The JSON types a string argument is parsed to, by the Python type json.loads gives
_PRE_PARSED_TYPES = {list: "array", dict: "object", type(None): "null"}


def _allowed_json_types(schema: Any, definitions: dict[str, Any], seen: set[str]) -> frozenset[str]:
    """The types of ``_PRE_PARSED_TYPES`` that ``schema`` allows: all of them if it does not restrict the type.

    ``contentSchema`` does not count: it describes the text inside a string. A ``$ref`` that was read before adds
    nothing, which ends a cycle of references.
    """
    every_type = frozenset(_PRE_PARSED_TYPES.values())
    if not isinstance(schema, dict):  # a boolean schema, which only a hand-written schema has
        return every_type
    if "type" in schema:
        named = schema["type"]
        return every_type.intersection([named] if isinstance(named, str) else named)
    if "$ref" in schema:
        ref = schema["$ref"]
        if ref in seen:
            return frozenset()
        seen.add(ref)
        return _allowed_json_types(definitions.get(ref.removeprefix("#/$defs/"), {}), definitions, seen)
    branches = schema.get("anyOf", schema.get("oneOf"))
    if branches is None:
        return every_type
    return frozenset().union(*(_allowed_json_types(branch, definitions, seen) for branch in branches))
