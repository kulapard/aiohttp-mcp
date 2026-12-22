"""Function introspection for generating tool parameter schemas.

Inspects function signatures and builds Pydantic models to generate
JSON Schema for MCP tool inputSchema. Ported from FastMCP's func_metadata.
"""

import functools
import inspect
import json
import types
import typing
from collections.abc import Callable, Iterator, Sequence
from typing import Annotated, Any, ForwardRef, Literal, Union, get_args, get_origin, get_type_hints

import typing_extensions  # not declared: every pydantic>=2.11.0,<3 requires it (2.11.0: >=4.12.2)
from pydantic import BaseModel, ConfigDict, Field, WithJsonSchema, create_model
from pydantic.errors import PydanticUndefinedAnnotation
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

    @functools.cached_property
    def _json_types_by_key(self) -> dict[str, frozenset[str]]:
        """Container JSON types accepted by each parameter's published schema, including aliases."""
        schema = self.arg_model.clean_schema()
        properties = schema.get("properties", {})
        definitions = schema.get("$defs", {})
        return {
            key: _schema_json_types(properties.get(info.alias or key, False), definitions, frozenset())
            for key, info in self._field_info_by_key().items()
        }

    def _pre_parse_json(self, data: dict[str, Any]) -> dict[str, Any]:
        """Pre-parse string containers only when the parameter's schema accepts their type."""
        new_data = data.copy()
        for key, value in data.items():
            allowed = self._json_types_by_key.get(key)
            if isinstance(value, str) and allowed:
                new_data[key] = _pre_parsed(value, allowed)
        return new_data

    def _field_info_by_key(self) -> dict[str, FieldInfo]:
        """Each field of the argument model by its name and, if it has one, by its alias."""
        key_to_field_info: dict[str, FieldInfo] = {}
        for field_name, field_info in self.arg_model.model_fields.items():
            key_to_field_info[field_name] = field_info
            if field_info.alias:
                key_to_field_info[field_info.alias] = field_info
        return key_to_field_info


_JSON_CONTAINER_TYPES = frozenset({"array", "object", "null"})


def _declared_json_types(value: Any) -> frozenset[str]:
    """The container types in a schema's ``type`` string or list."""
    if isinstance(value, str):
        return _JSON_CONTAINER_TYPES.intersection({value})
    if isinstance(value, list):
        return _JSON_CONTAINER_TYPES.intersection(value)
    return frozenset()


def _referenced_json_types(ref: str, definitions: dict[str, Any], seen: frozenset[str]) -> frozenset[str]:
    """Read a local definition at most once along a branch, ending recursive references."""
    if ref in seen or not ref.startswith("#/$defs/"):
        return frozenset()
    name = ref.removeprefix("#/$defs/").replace("~1", "/").replace("~0", "~")
    return _schema_json_types(definitions.get(name, False), definitions, seen | {ref})


def _schema_json_types(schema: Any, definitions: dict[str, Any], seen: frozenset[str]) -> frozenset[str]:
    """Container types described by the top-level input schema, not its ``contentSchema``."""
    if not isinstance(schema, dict):
        return _JSON_CONTAINER_TYPES if schema is True else frozenset()
    if "type" in schema:
        return _declared_json_types(schema["type"])
    if isinstance(ref := schema.get("$ref"), str):
        return _referenced_json_types(ref, definitions, seen)
    branches = schema.get("anyOf", schema.get("oneOf"))
    if branches is not None:
        return frozenset().union(*(_schema_json_types(branch, definitions, seen) for branch in branches))
    return _JSON_CONTAINER_TYPES


def _json_container_type(value: Any) -> str | None:
    if isinstance(value, list):
        return "array"
    if isinstance(value, dict):
        return "object"
    if value is None:
        return "null"
    return None


def _pre_parsed(value: str, allowed: frozenset[str]) -> Any:
    """Parse an allowed array, object or null; leave other JSON or text unchanged."""
    try:
        parsed = json.loads(value)
    except json.JSONDecodeError:
        return value
    return parsed if _json_container_type(parsed) in allowed else value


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


# Rule 3 of #217: typing (Python 3.12+) and typing_extensions each have their own type alias class
_TYPE_ALIASES = (typing_extensions.TypeAliasType, getattr(typing, "TypeAliasType", typing_extensions.TypeAliasType))
# Rule 5 of #217: what rule 3 supports, and how to write what a string left in a type position stood for
_SUPPORTED = (
    "annotate with a class, None, Any, a generic of a class such as list[X], a union, Annotated, Literal, a type "
    "alias or a NewType"
)
_FIXES = (
    'pass the class itself, as in Box[Payload] for a generic pydantic model and NewType("UserId", UUID), and '
    "define a recursive alias as type JSON = ... (Python 3.12+) or "
    'JSON = TypeAliasType("JSON", "dict[str, JSON] | list[JSON] | str")'
)


def resolved_signature(fn: Callable[..., Any], label: str) -> inspect.Signature:
    """The signature of ``fn`` with every annotation resolved in its tool module, or ``InvalidSignature`` (#217).

    ``inspect.signature`` evaluates an annotation that is one string as a whole in the function it reaches; a
    callable it cannot read has no signature (#226). The strings left inside an annotation, such as the one of
    ``list["Payload"]``, are then evaluated in the globals of the tool module, the module of the function the
    signature comes from (``_signature_owner``), with the function's own type parameters (PEP 695). Whatever does
    not resolve refuses ``fn``, and so does an annotation rule 3 of #217 does not support in a type position
    (``_unsupported``). ``label`` names what is registered in the error, as ``Tool 'name'``.
    """
    try:
        signature = inspect.signature(fn, eval_str=True)
    except (ValueError, TypeError) as e:
        raise InvalidSignature(f"{label} has no signature: {e}") from e
    except Exception as e:  # any exception an annotation raises
        raise InvalidSignature(f"{label} has an annotation that does not resolve: {e}") from e
    owner = _signature_owner(fn)
    namespace = getattr(owner, "__globals__", {}), {p.__name__: p for p in getattr(owner, "__type_params__", ())}
    parameters = [
        p.replace(annotation=_resolved(p.annotation, f"{label} parameter {p.name} annotation", *namespace))
        for p in signature.parameters.values()
    ]
    return_annotation = _resolved(signature.return_annotation, f"{label} return annotation", *namespace)
    return signature.replace(parameters=parameters, return_annotation=return_annotation)


def _resolved(annotation: Any, place: str, globalns: dict[str, Any], type_params: dict[str, Any]) -> Any:
    """``annotation`` with the strings inside it evaluated in ``globalns`` and ``type_params``, metadata kept.

    Up to Python 3.13 equal ``Annotated[...]`` expressions in different modules share one ``ForwardRef``, which keeps
    the value it was first evaluated to unless the ``localns`` is not the ``globalns``: a new dict of the type
    parameters, even an empty one, makes ``get_type_hints`` evaluate it again, in this module.
    """
    if annotation is inspect.Parameter.empty:
        return annotation
    holder = types.SimpleNamespace(__annotations__={"annotation": annotation})
    try:
        resolved = get_type_hints(holder, globalns, dict(type_params), include_extras=True)["annotation"]
    except Exception as e:  # any exception a string inside the annotation raises
        raise InvalidSignature(f"{place} {annotation!r} does not resolve in its tool module: {e}") from e
    if (unsupported := _unsupported(resolved)) is None:
        return resolved
    if isinstance(unsupported, str | ForwardRef):
        name = unsupported.__forward_arg__ if isinstance(unsupported, ForwardRef) else unsupported
        raise InvalidSignature(f"{place} keeps {name!r} as a string: {_FIXES}")
    raise InvalidSignature(f"{place} holds the unsupported annotation {unsupported!r}: {_SUPPORTED}")


def _unsupported(annotation: Any) -> Any:
    """The first annotation in a type position of ``annotation`` that rule 3 of #217 does not support, or None.

    Anything outside the list of ``_supported`` is refused without looking into it: a ``TypeVar`` is refused, not
    checked through its bound. ``get_type_hints`` leaves a string in a recursive alias such as
    ``JSON = dict[str, "JSON"] | str``, in the parameters of a generic pydantic model, a class it does not look into,
    and in the supertype of a ``NewType``; none is supported.
    """
    if not _supported(annotation):
        return annotation
    return next((found for arg in _type_arguments(annotation) if (found := _unsupported(arg)) is not None), None)


def _supported(annotation: Any) -> bool:
    """Whether rule 3 of #217 supports ``annotation`` itself, its type arguments aside.

    A class, ``None`` or ``Any``; a generic whose origin is a class; a union, ``Annotated`` or ``Literal``; a type
    alias or its parametrization; a ``NewType``. ``collections.abc.Callable`` is a class, but no ``Callable`` is
    supported.
    """
    origin = get_origin(annotation)
    return (
        annotation is None
        or annotation is Any
        or _is_class(annotation)
        or _is_class(origin)
        or origin in (Annotated, Literal, Union)
        or isinstance(annotation, typing.NewType)
        or isinstance(annotation, _TYPE_ALIASES)
        or isinstance(origin, _TYPE_ALIASES)
    )


def _is_class(form: Any) -> bool:
    return isinstance(form, type) and form is not Callable


def _type_arguments(annotation: Any) -> tuple[Any, ...]:
    """The arguments of ``annotation`` in type positions: not ``Literal`` values, ``Annotated`` metadata or the
    ``...`` of ``tuple[X, ...]``, but the supertype of a ``NewType``.

    A generic pydantic model, such as ``Box["Payload"]``, keeps the parameters it was given as written, and a
    ``NewType`` its supertype, as in ``NewType("UserId", "UUID")``.
    """
    if isinstance(annotation, typing.NewType):
        return (annotation.__supertype__,)
    model = getattr(annotation, "__pydantic_generic_metadata__", None) if isinstance(annotation, type) else None
    if model and model["origin"] is not None:
        return tuple(model["args"])
    origin = get_origin(annotation)
    if origin is Literal:
        return ()
    if origin is Annotated:
        return get_args(annotation)[:1]
    return tuple(arg for arg in get_args(annotation) if not (origin is tuple and arg is Ellipsis))


def _signature_owner(fn: Callable[..., Any]) -> Any:
    """The callable whose signature ``inspect.signature(fn)`` gives, so its module is the tool module.

    It follows what ``inspect.signature`` follows, in any order: ``__wrapped__``, the ``func`` of a
    ``functools.partial``, and the ``__call__`` of a callable instance's class, a classmethod's function
    included. Like ``inspect.signature`` it stops at an explicit ``__signature__``, and an object with a
    ``__signature__`` of ``None`` ends only its ``__wrapped__`` chain. It also stops at an object it has
    already passed, since ``__wrapped__`` may lead back to a partial it came from.
    """
    owner: Any = fn
    seen: set[int] = set()  # ids of objects fn holds, so none is freed and reused during the walk
    while id(owner) not in seen and not isinstance(getattr(owner, "__signature__", None), inspect.Signature):
        seen.add(id(owner))
        if hasattr(owner, "__wrapped__") and not hasattr(owner, "__signature__"):
            owner = owner.__wrapped__
        elif isinstance(owner, functools.partial):
            owner = owner.func
        elif inspect.isfunction(call := type(owner).__call__):
            owner = call
        elif inspect.ismethod(call):  # a classmethod __call__, bound to the class
            owner = call.__func__
        else:
            break
    return owner


def func_metadata(
    func: Callable[..., Any],
    signature: inspect.Signature,
    label: str,
    skip_names: Sequence[str] = (),
) -> FuncMetadata:
    """Extract metadata from a function, including a pydantic model for its parameters.

    Args:
        func: The function to introspect.
        signature: Its signature, resolved (``resolved_signature``).
        label: What is registered, as ``Tool 'name'``, for a refusal of a type the parameters name (#217).
        skip_names: Parameter names to exclude (e.g., context parameters).

    Returns:
        FuncMetadata with arg_model for validation and schema generation.
    """
    dynamic_pydantic_model_params: dict[str, Any] = {}

    for param in signature.parameters.values():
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
    try:
        # Builds what is deferred; a name a type's own annotations leave undefined refuses the function (#217)
        arguments_model.model_rebuild()
    except PydanticUndefinedAnnotation as e:
        raise InvalidSignature(
            f"{label} parameter annotations name a type whose annotation does not resolve: {e.message}"
        ) from e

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
