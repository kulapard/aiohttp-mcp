# Callable Forms

This page lists which functions a tool, resource or prompt can be registered with, and what makes registration fail.

## What you can register

Any callable whose parameters a client can pass by name:

- a function, `async def` or a lambda;
- a bound method, a `staticmethod` or a `classmethod`;
- a `functools.partial`;
- a wrapper made with `functools.wraps`;
- an instance with a `__call__`, sync or `async def`;
- a class.

A `functools.partial` is described to clients by the docstring of its function, unless you set a `__doc__` on the partial or pass a `description`.

If the `__call__` of an instance is a `functools.partial`, the Python version decides how it is called. Up to Python 3.13 the partial is called as it is (3.13 warns). From 3.14 it gets the instance as the first argument. For the same behaviour on every version, write `__call__ = staticmethod(functools.partial(fn))`.

## What happens to the returned value

**Awaitables** are awaited before the value is sent, such as the coroutine that a sync wrapper around an `async def` returns. If the result is awaitable too, it is awaited in turn. A value whose `await` gives back the value itself, such as a Tortoise ORM model, is awaited once.

**Generators**, sync or async, become the list of what they yield, whether the function is a generator function or returns a generator:

- The generator is read to its end before anything is sent. Items do not stream, and an endless generator never answers.
- Another iterator, such as `map(...)` or `iter(...)`, is not read: it is sent as any other value.
- With one of these return annotations the result is checked and serialized as `list[T]`: `Iterator[T]`, `Iterable[T]`, `Generator[T, ...]`, `AsyncIterator[T]`, `AsyncIterable[T]`, `AsyncGenerator[T, ...]`.
- A tool annotated so has the output schema of one that returns `list[T]`. At 2026-07-28 it publishes the array schema and sends the items as `structuredContent`. At earlier versions it sends only their JSON text.

## When registration fails

Registration raises `InvalidSignature` (`aiohttp_mcp.protocol.func_metadata`) if a client could not call the function by its signature, or if an annotation does not resolve or is not supported. The decorator therefore fails when its module is imported. The error names the tool, the resource URI or the prompt, and the reason.

The signature is what `inspect.signature` gives. For a `functools.wraps` wrapper that is the signature of the wrapped function. If the wrapper itself takes other arguments, see [Wrappers that change the arguments](#wrappers-that-change-the-arguments).

## Signatures that are refused

| Refused | Why | What to do |
|---|---|---|
| A positional-only parameter, `def f(x, /)`, also with a default or in a built-in such as `abs` | The input schema or the URI names it, but the call cannot take it by name, so a client that sets it gets an error | Drop the `/`, or wrap the built-in in a function with named parameters |
| `*args` or `**kwargs` in a tool, as in a decorator's `def wrapper(*args, **kwargs)` | The input schema cannot describe them | Name the parameters, or apply `functools.wraps(fn)` to the wrapper, which gives the tool the signature of `fn` |
| A resource or prompt parameter with an alias other than its own name, `Field(alias=...)` or `validation_alias` | A client knows the parameter by its name in the URI or in the prompt's arguments | Remove the alias |
| A callable without a signature, such as `int` or `dict` | The server cannot tell which arguments it takes | Wrap it in a function with named parameters |

A resource or prompt may take `*args` and `**kwargs`. `*args` stays empty. `**kwargs` gets the URI parameters of a resource template, and any argument of a prompt.

### Resources whose URI does not match

The parameters of a resource function must match those in its URI. Registration refuses:

- a parameter without a default that the URI does not name;
- a URI parameter that the function does not take, unless `**kwargs` collects it;
- a URI that names a parameter twice;
- a URI that names the injected `Context` parameter.

Registration checks static resource URIs with pydantic's `AnyUrl`, the same parser `resources/list` uses. It refuses `notes.txt`, for example. Use `file:///notes.txt` or `notes://all`. The URI of a template is not checked for this.

### Wrappers that change the arguments

A `functools.wraps` wrapper may inject an argument, or take one that the wrapped function does not. Set its `__signature__` to what the wrapper takes, here without the injected `user`:

```python
import functools
import inspect


def with_user(fn):
    @functools.wraps(fn)
    def wrapper(**kwargs):
        return fn(user="alice", **kwargs)

    signature = inspect.signature(fn, eval_str=True)
    parameters = [p for name, p in signature.parameters.items() if name != "user"]
    wrapper.__signature__ = signature.replace(parameters=parameters)
    return wrapper
```

Without `__signature__`, a resource whose URI does not match the wrapped function is refused, and a tool or prompt advertises arguments it does not take.

`with_user` evaluates every annotation before it removes `user` from the signature. Define or import the types at runtime before `@with_user` runs, even the type of the injected `user`. If a type is imported only under `TYPE_CHECKING` or defined later, the decorator can raise `NameError` during module import, before registration.

`eval_str=True` evaluates the annotations in the module of `fn`, which may have `from __future__ import annotations`. A string left in `__signature__` is looked up in the module of the wrapper instead: it is refused there, or finds another class of the same name. `eval_str=True` leaves a string inside an annotation, as in `list["Payload"]`. With `from __future__ import annotations`, it also evaluates a whole quoted annotation such as `x: "Payload"` to the string `"Payload"`. Write `list[Payload]` and `x: Payload` in the wrapped function.

## Annotations that are refused

### Names that do not resolve

Every annotation, of each parameter and of the return, is resolved in the **tool module**. That is the module of the function the signature comes from, such as the function that a `functools.partial` or a `functools.wraps` wrapper leads to. This includes a string inside an annotation, as in `list["Payload"]`.

So these names do not resolve:

- a name defined only inside a function or in a class body;
- a name defined below the tool;
- a name imported only under `TYPE_CHECKING`.

A string must be a name. Data given to a generic, as in `Tagged["blue"]`, is refused. Put it in `Annotated` metadata or in `Literal`, which are not evaluated.

Some strings would stay strings in pydantic, so they are refused too:

| Instead of | Write |
|---|---|
| `Box["Payload"]`, for a generic pydantic model | `Box[Payload]` |
| `NewType("UserId", "UUID")` | `NewType("UserId", UUID)`, below the class |
| `JSON = dict[str, "JSON"] \| list["JSON"] \| str` | `type JSON = dict[str, JSON] \| list[JSON] \| str` (Python 3.12+), or `JSON = TypeAliasType("JSON", "dict[str, JSON] \| list[JSON] \| str")` from `typing_extensions` |

The fields of a `TypedDict`, dataclass or model that an annotation names must resolve in the module of that class.

If pydantic cannot build a schema for a return type for any other reason, the tool is registered without an `outputSchema`, with a warning.

### Unsupported annotations

An annotation must be one of:

- a class, `None` or `Any`; classes include pydantic models, dataclasses, `TypedDict`s, enums and content blocks;
- a generic of a class, such as `list[X]`, `dict[K, V]`, `Box[X]` or `tuple[X, ...]`;
- a union, `X | Y` or `Optional[X]`;
- `Annotated[X, ...]` or `Literal[...]`, whose metadata and values are not checked;
- a type alias, `type X = ...` or `TypeAliasType`, also with parameters, as in `Pair[int]`;
- a `NewType`.

The same holds for the types inside it: the arguments of a generic, of a generic pydantic model and of a union, the first argument of `Annotated`, and the supertype of a `NewType`.

Anything else is refused without looking into it: a `TypeVar`, `ParamSpec` or `TypeVarTuple`, any `Callable`, `Self`, `LiteralString` and `Never`. This includes a `TypeVar` with a bound: instead of `x: T` with `T = TypeVar("T", bound=Icon)`, write `x: Icon`.

The fields of a class and the value of an alias are not checked against this list. pydantic reads them, and they must [resolve](#names-that-do-not-resolve).
