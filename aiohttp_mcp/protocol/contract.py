"""What the annotations of a registered function promise: the values it receives and the data a client gets (ADR 0005).

pydantic builds the schemas, validates, converts and serializes. This module tells it what it cannot know: which JSON a
client may send as a string, which return types are content blocks and not data, and that JSON has no NaN.
"""

import contextlib
import inspect
import json
import logging
import sys
import types
import warnings
from collections.abc import (
    AsyncGenerator,
    AsyncIterable,
    AsyncIterator,
    Callable,
    Iterable,
    Iterator,
    Mapping,
    Sequence,
)
from dataclasses import dataclass
from types import GenericAlias
from typing import Annotated, Any, TypeVar, Union, get_args, get_origin, get_type_hints

from pydantic import BaseModel, ConfigDict, Field, TypeAdapter, WithJsonSchema, create_model
from pydantic.errors import PydanticUndefinedAnnotation, PydanticUserError
from typing_extensions import TypeAliasType  # not declared: see func_metadata

from .func_metadata import TYPE_ALIASES, InvalidSignature
from .models import (
    AudioContent,
    BinaryContent,
    Content,
    EmbeddedResource,
    GetPromptResult,
    ImageContent,
    ResourceLink,
    TextContent,
)
from .typedefs import get_fn_name

logger = logging.getLogger(__name__)

_CONTENT_TYPES = (TextContent, ImageContent, AudioContent, EmbeddedResource, ResourceLink)
# Serializes a value by what it is, for a function whose return type says nothing. NaN stays one, for _json to refuse
_ANY = TypeAdapter[Any](Any, config=ConfigDict(ser_json_inf_nan="constants"))


class ArgModelBase(BaseModel):
    """Base model for dynamically generated argument models."""

    model_config = ConfigDict(arbitrary_types_allowed=True)

    @classmethod
    def clean_schema(cls) -> dict[str, Any]:
        """The JSON Schema without the root ``title``, which is the name of the generated model."""
        schema = cls.model_json_schema()
        schema.pop("title")
        return schema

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
    """What a function returned, in the public classes: ``MCPServer`` converts it for the client's version."""

    # Data is one text block with its JSON; content blocks are the function's own
    content: list[Content]
    # The value the JSON holds, for a function with an output schema
    data: Any = None


@dataclass(frozen=True)
class Contract:
    """The annotations of a function, applied to its arguments and to what it returns. Built once, at registration.

    It does not know the served version, so the version does not change the data.
    """

    arg_model: type[ArgModelBase]
    # The JSON Schema a tool publishes for its arguments
    input_schema: dict[str, Any]
    # Of array, object and null, the types the published schema of each parameter allows, by the parameter's name there
    json_types: dict[str, frozenset[str]]
    # Converts what ``**kwargs`` collects, by its annotation, and the JSON types of one such argument; None without it
    extra_arguments: tuple[TypeAdapter[dict[str, Any]], frozenset[str]] | None
    # The JSON Schema of the serialized return value, whatever its root; None if there is nothing to describe
    output_schema: dict[str, Any] | None
    # The adapter of the return type; of Any without an output schema
    output_adapter: TypeAdapter[Any]
    # The return type is a content block (or a prompt's message), or a list, sequence or union that holds one
    returns_blocks: bool

    @classmethod
    def of(
        cls,
        fn: Callable[..., Any],
        signature: inspect.Signature,
        label: str,
        skip_names: Sequence[str] = (),
        ready: tuple[type, ...] = (),
    ) -> "Contract":
        """The contract of ``fn`` with ``signature``, resolved (``resolved_signature``).

        ``label`` names what is registered in a refusal, as ``Tool 'name'``. ``skip_names`` are parameters a client
        does not pass, such as the ``Context``. ``ready`` are types that are no data, next to content blocks: the
        messages of a prompt, and the ``BinaryContent`` of a tool, which nothing else may return.
        """
        try:
            arg_model = _argument_model(fn, signature, label, skip_names)
            schema = arg_model.clean_schema()
        except PydanticUserError as e:
            raise InvalidSignature(f"{label} has a parameter pydantic cannot describe: {e}") from e
        definitions = schema.get("$defs", {})
        json_types = {
            name: _allowed_json_types(parameter_schema, definitions, set())
            for name, parameter_schema in schema["properties"].items()
        }
        return cls(
            arg_model,
            schema,
            json_types,
            _extra_arguments(signature, label),
            *_output(signature, label, _CONTENT_TYPES + ready),
        )

    def hides_name(self, parameter: str) -> bool:
        """Whether an alias of ``parameter`` differs from its name, so that a value sent by the name misses it."""
        fields = self.arg_model.model_fields
        # A parameter named as a method of BaseModel has a field of another name, with its own as the alias
        field = fields[parameter] if parameter in fields else fields[f"field_{parameter}"]
        return any(alias not in (None, parameter) for alias in (field.alias, field.validation_alias))

    def arguments(self, raw: dict[str, Any]) -> dict[str, Any]:
        """The arguments a client sent, validated and converted to what the parameters declare.

        Some clients send '["a", "b"]' for a list: a string that holds a JSON array, object or null is parsed first,
        if the parameter's schema allows that type. A parameter whose schema does not, such as ``Json[list[str]]`` or,
        for an object, ``str | None``, needs the string itself (#244).

        An argument no parameter names goes to ``**kwargs``, and is dropped without it.
        """
        if not isinstance(raw, dict):  # a client may send anything as the arguments of a tool
            self.arg_model.model_validate(raw)  # raises
        adapter, extra_types = self.extra_arguments or (None, frozenset[str]())
        parsed = {
            key: _pre_parsed(value, self.json_types.get(key, extra_types)) if isinstance(value, str) else value
            for key, value in raw.items()
        }
        arguments = self.arg_model.model_validate(parsed).model_dump_one_level()
        if adapter is not None:
            arguments |= adapter.validate_python({key: v for key, v in parsed.items() if key not in arguments})
        return arguments

    def result(self, value: Any) -> Result:
        """What the function returned, as the result of a tool; raises if it does not match the output schema.

        With an output schema the value is data: validated and serialized as the return type declares it, so a field
        the type does not declare stays out. Without one no value is wrong, and nothing is left out: a model declared
        next to a content block goes out with every field it has (#239).
        """
        checked = self.checked(value)
        if self.output_schema is None:
            return Result(self._blocks(_encoded(checked)))
        data = self._data(checked)
        return Result([TextContent(text=_json(data))], data)

    def checked(self, value: Any) -> Any:
        """What the function returned, validated and converted to what the return type declares.

        Without an output schema the adapter is of Any, which gives the value itself. ``content`` and ``body`` package
        what this returns, so that a validator runs once and the packaging follows the declared type: ``Json[date]``
        gives a date, not a string.

        An instance of a model or dataclass is not validated again: a model changed after construction, or a stdlib
        dataclass built with a value that breaks a field constraint, goes out with that value (#160).
        ``ConfigDict(validate_assignment=True)`` makes an assignment to a model's own fields raise inside the function;
        it does not cover ``model_construct()``, ``model_copy(update=...)``, a change inside a container field or a
        nested model without the setting.
        """
        return self.output_adapter.validate_python(value)

    def content(self, checked: Any) -> list[Content]:
        """The ``checked`` value as content blocks, for a client that gets no structured data: a string stays bare."""
        return self._blocks(checked) if self.output_schema is None else [TextContent(text=self._text(checked)[0])]

    def body(self, checked: Any) -> tuple[str | bytes, str]:
        """The ``checked`` value as bytes or as one text, and its MIME type."""
        return (checked, "application/octet-stream") if isinstance(checked, bytes) else self._text(checked)

    def _text(self, checked: Any) -> tuple[str, str]:
        """The ``checked`` value as one text and its MIME type: a string or bytes as text, anything else as its JSON."""
        data = self._data(checked)
        if isinstance(checked, str | bytes) and isinstance(data, str):
            return data, "text/plain"
        return _json(data), "application/json"

    def _blocks(self, value: Any) -> list[Content]:
        """A value no schema describes as content blocks."""
        if isinstance(value, list | tuple) and (
            self.returns_blocks or any(isinstance(item, _CONTENT_TYPES) for item in value)
        ):
            return [_block(item) for item in value]
        return [_block(value)]

    def _data(self, checked: Any) -> Any:
        """The ``checked`` value converted to what JSON holds."""
        if self.output_schema is None:
            return _serialized(checked)
        # Pydantic only warns when a model was mutated into a value its schema forbids
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            data = self.output_adapter.dump_python(checked, mode="json", by_alias=True)
        # A schema a type writes itself may say object for a value that is none
        if self.output_schema.get("type") == "object" and not isinstance(data, dict):
            raise ValueError("not an object")
        return data


def _encoded(value: Any) -> Any:
    """What a tool returned, with each ``BinaryContent``, alone or in a list or tuple, as its content block."""
    if isinstance(value, BinaryContent):
        return value.block()
    if isinstance(value, list | tuple) and any(isinstance(item, BinaryContent) for item in value):
        return [item.block() if isinstance(item, BinaryContent) else item for item in value]
    return value


def _block(value: Any) -> Content:
    """The content block for a value no schema describes: a block or text as it is, anything else as its JSON."""
    if isinstance(value, _CONTENT_TYPES):
        return value
    data = _serialized(value)
    return TextContent(text=data if isinstance(value, str | bytes) else _json(data))


def _serialized(value: Any) -> Any:
    """What JSON holds for a value no schema describes.

    The value goes out by what it is, whatever the return type says, and an object pydantic cannot serialize as its
    ``str()``.
    """
    return _ANY.dump_python(value, mode="json", by_alias=True, fallback=str)


def _json(data: Any) -> str:
    """The JSON text of ``data``. NaN and infinity raise: JSON has neither, and the transport would send null (#158).

    Only a float pydantic leaves one is seen here: under a serializer without a return type it writes ``None``.
    """
    # json treats None as False, so the mutants that pass None for a flag change nothing. The pragma covers this line
    # only: the values below are still mutated
    return json.dumps(  # pragma: no mutate
        data,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


# -- The return type -------------------------------------------------------

# Return types whose structuredContent would only repeat the text
_TEXT_LIKE_TYPES = (str, bytes, None, type(None), Any)
# What a generator may be annotated with and pydantic has no schema for: it has one for Iterable and Generator
_ITERATORS = (Iterator, AsyncIterator, AsyncIterable, AsyncGenerator)


def _output(
    signature: inspect.Signature, label: str, ready: tuple[type, ...]
) -> tuple[dict[str, Any] | None, TypeAdapter[Any], bool]:
    """The output schema of the return annotation of ``signature``, the adapter, and whether it returns blocks.

    ``str``, ``bytes``, ``None`` and ``Any`` get no schema, since ``structuredContent`` would only repeat the text, and
    neither does a type of ``ready``, such as a content block, alone or in a list, sequence or union: it is content, not
    data to describe. An iterator of ``T`` is read as ``list[T]``, which is what ``call_awaiting`` makes of a generator.

    A name pydantic finds undefined in a type the annotation names, such as a field of a ``TypedDict``, raises
    ``InvalidSignature`` (#217), and so does ``BinaryContent`` outside ``ready``. Any other failure to build a schema
    leaves the function without one, with a warning.
    """
    text = None, _ANY, False
    listed = _iterator_as_list(signature.return_annotation)
    annotation = signature.return_annotation if listed is None else listed
    declared = get_args(annotation)[0] if get_origin(annotation) is Annotated else annotation
    if annotation is inspect.Parameter.empty or _read_through(declared, set()) in _TEXT_LIKE_TYPES:
        return text
    try:
        adapter = TypeAdapter[Any](annotation)
        adapter.rebuild()  # builds what is deferred, and raises for a name a type leaves undefined
        schema = adapter.json_schema(mode="serialization")
    except PydanticUndefinedAnnotation as e:
        raise InvalidSignature(
            f"{label} return annotation names a type whose annotation does not resolve: {e.message}"
        ) from e
    except Exception:
        logger.warning(
            "Could not generate an output schema for %s with return annotation %r",
            label,
            signature.return_annotation,
            exc_info=True,
        )
        return text
    returned = declared if listed is None else _unparametrized(declared)
    _refuse_binary_content(returned, adapter.core_schema, label, ready)
    returns_blocks = _returns_ready(returned, adapter.core_schema, ready)
    # A text-like type the annotation does not show, such as a generic alias of str
    if returns_blocks or (not isinstance(declared, type) and _is_text_like_core_schema(adapter.core_schema)):
        return None, _ANY, returns_blocks
    return schema, adapter, returns_blocks


def _refuse_binary_content(
    return_type: Any, core_schema: Mapping[str, Any], label: str, ready: tuple[type, ...]
) -> None:
    """Refuse a return type that holds a ``BinaryContent``, unless it is one of ``ready``."""
    if BinaryContent not in ready and _returns_ready(return_type, core_schema, (BinaryContent,)):
        raise InvalidSignature(f"{label} returns PNG or WAV, which only a tool can return")


def _iterator_as_list(tp: Any, scopes: tuple[tuple[Any, tuple[Any, ...]], ...] = ()) -> Any:
    """``list[T]`` for a type of ``_ITERATORS`` that yields ``T``, and None for any other type.

    Reads through ``Annotated``, whose metadata then applies to the list, and type aliases. ``scopes`` are the aliases
    ``tp`` is inside, the innermost last, each with its type arguments. An iterator without a type argument says
    nothing of what it yields, and gives None.
    """
    origin, args = get_origin(tp), get_args(tp)
    if isinstance(tp, TypeVar):  # only an alias holds one: registration refuses it elsewhere
        return _iterator_as_list(_given(*scopes[-1]).get(tp), scopes[:-1])
    if origin is Annotated:
        listed = _iterator_as_list(args[0], scopes)
        return None if listed is None else Annotated[(listed, *args[1:])]
    if origin in _ITERATORS and args:
        return _parametrized(GenericAlias(list, args[0]), scopes)
    alias = origin or tp
    if not isinstance(alias, TYPE_ALIASES):
        return None
    # An alias inside itself never ends. Without this the recursion limit ends it in _resolved_value, also with None
    if alias in dict(scopes):  # pragma: no mutate
        return None
    return _iterator_as_list(_resolved_value(alias), (*scopes, (alias, args)))


def _parametrized(tp: Any, scopes: tuple[tuple[Any, tuple[Any, ...]], ...]) -> Any:
    """``tp`` as the value of each alias of ``scopes`` that has type arguments, for pydantic to put them in."""
    for alias, arguments in reversed(scopes):
        if arguments:
            name, parameters = alias.__name__, alias.__type_params__
            # ty: made at runtime, no type checker reads it
            generic: Any = TypeAliasType(name, tp, type_params=parameters)  # ty: ignore[invalid-type-alias-type]
            tp = generic[arguments]
    return tp


def _unparametrized(tp: Any) -> Any:
    """The ``list[T]`` inside the aliases of ``_parametrized``, with their type arguments in it.

    Only to find content blocks: pydantic's core schema does not show each one, such as those of a tagged union. The
    adapter needs the aliases, since only pydantic puts a type argument in a generic model.
    """
    while isinstance(alias := get_origin(tp), TYPE_ALIASES):
        given, tp = _given(alias, get_args(tp)), alias.__value__
        if tp.__parameters__:
            tp = tp[tuple(map(given.get, tp.__parameters__))]
    return tp


def _given(alias: Any, arguments: tuple[Any, ...]) -> dict[Any, Any]:
    """The type argument of each type parameter of ``alias`` that has one."""
    # Not strict: an alias may be used without type arguments. The mutants of False that are false change nothing
    return dict(zip(alias.__type_params__, arguments, strict=False))  # pragma: no mutate


def _resolved_value(alias: Any) -> Any:
    """The value of a type alias with the strings inside it evaluated in the module of the alias.

    None if one does not resolve: pydantic then gets the alias itself, and reports it.
    """
    namespace = getattr(sys.modules.get(alias.__module__), "__dict__", None)
    type_params = {p.__name__: p for p in alias.__type_params__}
    with contextlib.suppress(Exception):  # any exception a string raises
        holder = types.SimpleNamespace(__annotations__={"value": alias.__value__})
        return get_type_hints(holder, namespace, type_params, include_extras=True)["value"]
    return None


def _returns_ready(return_type: Any, core_schema: Mapping[str, Any], ready: tuple[type, ...]) -> bool:
    """Whether a return type is one of ``ready``, or a list, sequence or union that holds one, however spelled.

    The resolved return type decides where it can be read, and a class always decides: that holds
    when a validator or a pydantic release before 2.4 wraps the model in its core schema. Anything
    else, such as a generic type alias or a forward reference inside an alias, is settled by
    pydantic's core schema.
    """
    if _holds_ready(return_type, ready, set()):
        return True
    if isinstance(return_type, type):
        return False
    return _core_holds_ready(core_schema, ready, {}, set())


def _read_through(tp: Any, seen_aliases: set[int]) -> Any:
    """A type with ``Annotated`` and type aliases (``type X = ...``) read through.

    Stops at an alias ``_alias_value`` does not read.
    """
    if (value := _alias_value(tp, seen_aliases)) is not tp:
        return _read_through(value, seen_aliases)
    if get_origin(tp) is Annotated:
        return _read_through(get_args(tp)[0], seen_aliases)
    return tp


def _alias_value(tp: Any, seen_aliases: set[int]) -> Any:
    """The value of a type alias (``type X = ...`` or ``TypeAliasType``), adding it to ``seen_aliases``.

    ``tp`` itself if it is not a type alias, if it is one already in ``seen_aliases``, which a recursive alias
    such as ``type X = list[X] | int`` reaches again, or if it names a missing type (``type X = Missing``).
    """
    if not isinstance(tp, TYPE_ALIASES) or id(tp) in seen_aliases:
        return tp
    seen_aliases.add(id(tp))
    with contextlib.suppress(NameError):
        return tp.__value__
    return tp


def _as_items(ready: tuple[type, ...]) -> tuple[type, ...]:
    """The types of ``ready`` that go out as they are in a list too: not the whole result of a prompt."""
    return tuple(tp for tp in ready if not issubclass(tp, GetPromptResult))


def _holds_ready(tp: Any, ready: tuple[type, ...], seen_aliases: set[int]) -> bool:
    """Whether a type is one of ``ready``, or a list, sequence or union that holds one.

    Reads through ``Annotated`` and type aliases, each alias once.
    """
    tp = _read_through(tp, seen_aliases)
    origin = get_origin(tp)
    if origin in (Union, types.UnionType):
        return any(_holds_ready(arg, ready, seen_aliases) for arg in get_args(tp))
    if origin in (list, Sequence, Iterable):
        args = get_args(tp)
        return bool(args) and _holds_ready(args[0], _as_items(ready), seen_aliases)
    return isinstance(tp, type) and issubclass(tp, ready)


def _core_holds_ready(
    schema: Mapping[str, Any],
    ready: tuple[type, ...],
    definitions: dict[str, Mapping[str, Any]],
    seen_refs: set[str],
) -> bool:
    """Whether a pydantic core schema is a model of ``ready``, or a list, optional or union that holds one."""
    schema, definitions = _core_followed(schema, definitions, seen_refs)
    match schema["type"]:
        case "model":
            return issubclass(schema["cls"], ready)
        case "list" | "generator":
            items = schema.get("items_schema")
            return items is not None and _core_holds_ready(items, _as_items(ready), definitions, seen_refs)
        case "nullable":
            return _core_holds_ready(schema["schema"], ready, definitions, seen_refs)
        case "union":
            choices = [choice[0] if isinstance(choice, tuple) else choice for choice in schema["choices"]]
            return any(_core_holds_ready(choice, ready, definitions, seen_refs) for choice in choices)
    return False


def _is_text_like_core_schema(schema: Mapping[str, Any]) -> bool:
    """Whether a pydantic core schema stands for ``str``, ``bytes``, ``None`` or ``Any``."""
    return _core_followed(schema, {}, set())[0]["type"] in ("str", "bytes", "none", "any")


def _core_followed(
    schema: Mapping[str, Any], definitions: dict[str, Mapping[str, Any]], seen_refs: set[str]
) -> tuple[Mapping[str, Any], dict[str, Mapping[str, Any]]]:
    """A core schema with ``definitions`` wrappers and references followed, each reference once.

    Returns the schema reached and the definitions in scope there; a reference already followed stays one.
    """
    while True:
        if schema["type"] == "definitions":
            definitions = {**definitions, **{d["ref"]: d for d in schema["definitions"]}}
            schema = schema["schema"]
        elif schema["type"] == "definition-ref" and schema["schema_ref"] in definitions:
            if schema["schema_ref"] in seen_refs:
                return schema, definitions
            seen_refs.add(schema["schema_ref"])
            schema = definitions[schema["schema_ref"]]
        else:
            return schema, definitions


# -- The parameters --------------------------------------------------------


def _argument_model(
    fn: Callable[..., Any], signature: inspect.Signature, label: str, skip_names: Sequence[str]
) -> type[ArgModelBase]:
    """The pydantic model of the parameters of ``fn``, without ``skip_names``."""
    fields: dict[str, Any] = {}
    for param in signature.parameters.values():
        if param.name in skip_names or param.kind in (param.VAR_POSITIONAL, param.VAR_KEYWORD):
            continue
        if param.name.startswith("_"):
            raise InvalidSignature(f"Parameter {param.name} of {get_fn_name(fn)} cannot start with '_'")
        field_name, field_definition = _field_definition(param)
        # ``json`` has the field ``field_json``, which would replace that of a parameter ``field_json``
        if field_name in fields:
            raise InvalidSignature(f"{label} parameter {param.name} collides with another one: rename {field_name}")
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


def _extra_arguments(
    signature: inspect.Signature, label: str
) -> tuple[TypeAdapter[dict[str, Any]], frozenset[str]] | None:
    """The adapter of what ``**kwargs`` collects and the JSON types of one such argument, or None without it."""
    for param in signature.parameters.values():
        if param.kind is param.VAR_KEYWORD:
            collected: Any = GenericAlias(dict, (str, Any if param.annotation is param.empty else param.annotation))
            try:
                adapter = TypeAdapter[dict[str, Any]](collected)
                schema = adapter.json_schema()
            except (PydanticUserError, PydanticUndefinedAnnotation) as e:
                raise InvalidSignature(f"{label} has an unsupported annotation of **{param.name}: {e}") from e
            item = schema["additionalProperties"]  # True for Any
            types = _allowed_json_types(item, schema.get("$defs", {}), set()) if isinstance(item, dict) else frozenset()
            return adapter, types
    return None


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

    annotated_type = Annotated[(annotation, *field_metadata, Field(**field_kwargs))]

    if param.default is not inspect.Parameter.empty:
        return field_name, (annotated_type, param.default)
    return field_name, annotated_type


def refuse_x_mcp_header(schema: dict[str, Any], fn_name: str) -> None:
    """Refuse a parameter whose input schema asks clients to mirror a value into an ``Mcp-Param-{Name}`` header.

    2026-07-28, Streamable HTTP, Server Behavior for Custom Headers: the server "MUST validate that encoded header
    values [...] match the corresponding values in the request body". Until the server does (#191), a tool that
    asks for such a header would let a gateway route on a value the tool never sees.
    """
    definitions = schema.get("$defs", {})
    for parameter, parameter_schema in schema["properties"].items():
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
    except (ValueError, RecursionError):  # not JSON, or JSON with an integer too long or nesting too deep for Python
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
    # Only a hand-written schema has a boolean schema, or a $ref to another document, which gives None here
    if not isinstance(schema, dict):
        return every_type
    if "type" in schema:
        named = schema["type"]
        return every_type.intersection([named] if isinstance(named, str) else named)
    if "$ref" in schema:
        ref = schema["$ref"]
        if ref in seen:
            return frozenset()
        seen.add(ref)
        return _allowed_json_types(definitions.get(ref.removeprefix("#/$defs/")), definitions, seen)
    branches = schema.get("anyOf", schema.get("oneOf"))
    if branches is None:
        return every_type
    return frozenset[str]().union(*(_allowed_json_types(branch, definitions, seen) for branch in branches))
