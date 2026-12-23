"""The signature of a registered function, with its annotations resolved (ADR 0004), and the call that awaits it."""

import functools
import inspect
import types
import typing
from collections.abc import Callable
from typing import Annotated, Any, ForwardRef, Literal, Union, get_args, get_origin, get_type_hints

import typing_extensions  # not declared: every pydantic>=2.13.0,<3 requires it (2.13.0: >=4.14.1)


class InvalidSignature(Exception):
    """Raised when a callable cannot be registered as a tool, resource or prompt."""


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
