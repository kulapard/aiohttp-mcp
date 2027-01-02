"""Every callable form of a tool, resource or prompt either works or is refused at registration (#226).

A form works when its body runs, an awaitable it returns is awaited, and what ``tools/list``,
``resources/templates/list`` or ``prompts/list`` advertises matches the arguments the call accepts.
Each supported form takes ``x: str`` and returns ``x + "!"``; the tests list it, then call it with ``x = "a"``
through ``MCPServer`` at a legacy and at the modern version.
"""

import asyncio
import functools
import inspect
import re
import sys
import textwrap
import types
import typing
from collections.abc import AsyncGenerator, AsyncIterable, AsyncIterator, Callable, Generator, Iterable, Iterator
from typing import Annotated, Any

import pytest
import typing_extensions
from pydantic import Field, model_validator

from aiohttp_mcp import AiohttpMCP
from aiohttp_mcp.protocol.context import Context
from aiohttp_mcp.protocol.func_metadata import InvalidSignature
from aiohttp_mcp.protocol.models import Content, ImageContent, PromptMessage, TextContent
from aiohttp_mcp.protocol.registry import Registry
from aiohttp_mcp.protocol.server import MCPServer
from aiohttp_mcp.utils.discover import discover_modules

from .utils import request_result

# The registry never sees the version, so one is enough for what a callable form does
VERSION = "2026-07-28"


def function(x: str) -> str:
    return x + "!"


async def async_function(x: str) -> str:
    return x + "!"


def keyword_only(*, x: str) -> str:
    return x + "!"


def prefixed(prefix: str, /, x: str) -> str:
    return prefix + x + "!"


class Methods:
    def method(self, x: str) -> str:
        return x + "!"

    async def async_method(self, x: str) -> str:
        return x + "!"

    @staticmethod
    def static(x: str) -> str:
        return x + "!"

    @classmethod
    def klass(cls, x: str) -> str:
        return x + "!"


class SyncCallable:
    def __call__(self, x: str) -> str:
        return x + "!"


class AsyncCallable:
    async def __call__(self, x: str) -> str:
        return x + "!"


class PartialMethodCallable:
    def _impl(self, x: str) -> str:
        return x + "!"

    __call__ = functools.partialmethod(_impl)


class Shout(str):
    """A class with a signature: calling it builds the result."""

    def __new__(cls, x: str) -> "Shout":
        return super().__new__(cls, x + "!")


@functools.wraps(async_function)
async def async_wrapper(*args: Any, **kwargs: Any) -> Any:
    return await async_function(*args, **kwargs)


@functools.wraps(async_function)
def sync_wrapper_returning_coroutine(*args: Any, **kwargs: Any) -> Any:
    return async_function(*args, **kwargs)


async def returns_coroutine(x: str) -> Any:
    return async_function(x)


def returns_future(x: str) -> "asyncio.Future[str]":
    future: asyncio.Future[str] = asyncio.Future()
    future.set_result(x + "!")
    return future


class Later:
    """An awaitable that is not a coroutine or a future: its ``__await__`` suspends once, then gives the value."""

    def __init__(self, value: str) -> None:
        self.value = value

    def __await__(self) -> Any:
        yield from asyncio.sleep(0).__await__()
        return self.value


def returns_custom_awaitable(x: str) -> Any:
    return Later(x + "!")


async def suspended(x: str) -> str:
    await asyncio.sleep(0)
    return x + "!"


def returns_pending_task(x: str) -> "asyncio.Task[str]":
    return asyncio.get_running_loop().create_task(suspended(x))


class SelfAwaiting(str):
    """A value whose ``await`` gives back the value itself, as a Tortoise ORM model's does."""

    def __await__(self) -> Any:
        async def itself() -> "SelfAwaiting":
            return self

        return itself().__await__()


def returns_self_awaiting(x: str) -> str:
    return SelfAwaiting(x + "!")


@types.coroutine  # ty: ignore[dynamic-function-decorator-return]
def generator_based_coroutine(x: str) -> Any:
    yield from asyncio.sleep(0)  # ty: ignore[not-iterable]
    return x + "!"


SUPPORTED: dict[str, Callable[..., Any]] = {
    "function": function,
    "async function": async_function,
    "lambda": lambda x: x + "!",
    "keyword-only parameter": keyword_only,
    "bound method": Methods().method,
    "async bound method": Methods().async_method,
    "staticmethod": Methods.static,
    "classmethod": Methods.klass,
    "partial": functools.partial(function),
    "partial of an async function": functools.partial(async_function),
    "partial binding a positional-only parameter": functools.partial(prefixed, ""),
    "callable instance": SyncCallable(),
    "callable instance with async __call__": AsyncCallable(),
    "partialmethod as __call__": PartialMethodCallable(),
    "class with a signature": Shout,
    "functools.wraps of an async function by an async function": async_wrapper,
    "sync wrapper returning a coroutine": sync_wrapper_returning_coroutine,
    "function returning a future": returns_future,
    "async function returning a coroutine": returns_coroutine,
    "function returning an object with __await__": returns_custom_awaitable,
    "function returning a pending task": returns_pending_task,
    "function returning a value that awaits to itself": returns_self_awaiting,
    "types.coroutine generator": generator_based_coroutine,
}


@pytest.mark.parametrize("fn", SUPPORTED.values(), ids=SUPPORTED.keys())
async def test_supported_form_as_tool(fn: Callable[..., Any]) -> None:
    registry = Registry()
    registry.register_tool(fn, name="t")
    server = MCPServer(registry=registry)

    listed = await request_result(server, "tools/list", {}, VERSION)
    schema = listed["tools"][0]["inputSchema"]
    assert (list(schema["properties"]), schema["required"]) == (["x"], ["x"])

    result = await request_result(server, "tools/call", {"name": "t", "arguments": {"x": "a"}}, VERSION)
    assert result["content"] == [{"type": "text", "text": "a!"}]
    assert not result.get("isError")


@pytest.mark.parametrize("fn", SUPPORTED.values(), ids=SUPPORTED.keys())
async def test_supported_form_as_resource(fn: Callable[..., Any]) -> None:
    registry = Registry()
    registry.register_resource(fn, uri="r://{x}", name="r")
    server = MCPServer(registry=registry)

    listed = await request_result(server, "resources/templates/list", {}, VERSION)
    assert [t["uriTemplate"] for t in listed["resourceTemplates"]] == ["r://{x}"]

    result = await request_result(server, "resources/read", {"uri": "r://a"}, VERSION)
    assert [c["text"] for c in result["contents"]] == ["a!"]


@pytest.mark.parametrize("fn", SUPPORTED.values(), ids=SUPPORTED.keys())
async def test_supported_form_as_prompt(fn: Callable[..., Any]) -> None:
    registry = Registry()
    registry.register_prompt(fn, name="p")
    server = MCPServer(registry=registry)

    listed = await request_result(server, "prompts/list", {}, VERSION)
    assert listed["prompts"][0]["arguments"] == [{"name": "x", "required": True}]

    result = await request_result(server, "prompts/get", {"name": "p", "arguments": {"x": "a"}}, VERSION)
    assert [m["content"]["text"] for m in result["messages"]] == ["a!"]


def documented(x: str) -> str:
    """Shout it."""
    return x + "!"


def partial_with_its_own_docstring() -> Callable[..., Any]:
    fn = functools.partial(documented)
    fn.__doc__ = "Its own."
    return fn


def partial_of_a_partial() -> Callable[..., Any]:
    inner = functools.partial(documented)
    inner.note = "an attribute keeps Python from merging the two"  # ty: ignore[missing-attribute]
    return functools.partial(inner)


@pytest.mark.parametrize(
    ("fn", "description"),
    [
        pytest.param(functools.partial(documented), "Shout it.", id="partial"),
        pytest.param(functools.partial(function), "", id="partial of a function without a docstring"),
        pytest.param(partial_with_its_own_docstring(), "Its own.", id="partial with its own docstring"),
        pytest.param(partial_of_a_partial(), "Shout it.", id="partial of a partial"),
    ],
)
async def test_partial_is_described_by_its_function(fn: Callable[..., Any], description: str) -> None:
    """A client gets the docstring of the function, not that of ``functools.partial``."""
    registry = Registry()
    registry.register_tool(fn, name="t")
    registry.register_resource(fn, uri="r://{x}", name="r")
    registry.register_prompt(fn, name="p")

    [tool] = await registry.list_tools()
    [template] = await registry.list_resource_templates()
    [prompt] = await registry.list_prompts()

    assert (tool.description, template.description, prompt.description) == (description,) * 3


def generator(x: str) -> Any:
    yield x + "!"


async def async_generator(x: str) -> Any:
    yield x + "!"


class GeneratorMethods:
    def method(self, x: str) -> Any:
        yield x + "!"

    def __call__(self, x: str) -> Any:
        yield x + "!"


class StaticGeneratorCallable:
    @staticmethod
    def __call__(x: str) -> Any:
        yield x + "!"


class ClassGeneratorCallable:
    @classmethod
    def __call__(cls, x: str) -> Any:
        yield x + "!"


class PartialMethodGeneratorCallable:
    def _impl(self, x: str) -> Any:
        yield x + "!"

    __call__ = functools.partialmethod(_impl)


class AsyncGeneratorCallable:
    async def __call__(self, x: str) -> Any:
        yield x + "!"


def returns_generator(x: str) -> Any:
    return (item for item in [x + "!"])


def returns_async_generator(x: str) -> Any:
    return async_generator(x)


@functools.wraps(generator)
def wrapper_returning_generator(*args: Any, **kwargs: Any) -> Any:
    return generator(*args, **kwargs)


# A generator, from a generator function or returned, gives a list of what it yields, as if the function returned it
GENERATORS: dict[str, Callable[..., Any]] = {
    "generator function": generator,
    "async generator function": async_generator,
    "generator bound method": GeneratorMethods().method,
    "partial of a generator function": functools.partial(generator),
    "callable instance with a generator __call__": GeneratorMethods(),
    "callable instance with an async generator __call__": AsyncGeneratorCallable(),
    "partialmethod generator as __call__": PartialMethodGeneratorCallable(),
    "staticmethod generator as __call__": StaticGeneratorCallable(),
    "classmethod generator as __call__": ClassGeneratorCallable(),
    "partial of a callable instance with a generator __call__": functools.partial(GeneratorMethods()),
    "staticmethod object of a generator function": staticmethod(generator),
    "function returning a generator": returns_generator,
    "function returning an async generator": returns_async_generator,
    "functools.wraps wrapper returning a generator": wrapper_returning_generator,
}


@pytest.mark.parametrize("fn", GENERATORS.values(), ids=GENERATORS.keys())
async def test_generator_as_tool(fn: Callable[..., Any]) -> None:
    registry = Registry()
    registry.register_tool(fn, name="t")
    server = MCPServer(registry=registry)

    result = await request_result(server, "tools/call", {"name": "t", "arguments": {"x": "a"}}, VERSION)

    assert (result["content"], result["isError"]) == ([{"type": "text", "text": '["a!"]'}], False)


@pytest.mark.parametrize("fn", GENERATORS.values(), ids=GENERATORS.keys())
async def test_generator_as_resource(fn: Callable[..., Any]) -> None:
    """A resource's list becomes its JSON, and one it yields too."""
    registry = Registry()
    registry.register_resource(fn, uri="r://{x}", name="r")
    server = MCPServer(registry=registry)

    result = await request_result(server, "resources/read", {"uri": "r://a"}, VERSION)

    assert [c["text"] for c in result["contents"]] == ['["a!"]']


def message_generator(x: str) -> Any:
    yield PromptMessage(role="user", content=TextContent(text=x + "!"))


async def async_message_generator(x: str) -> Any:
    yield PromptMessage(role="user", content=TextContent(text=x + "!"))


def returns_message_generator(x: str) -> Any:
    return message_generator(x)


def returns_async_message_generator(x: str) -> Any:
    return async_message_generator(x)


MESSAGE_GENERATORS: dict[str, Callable[..., Any]] = {
    "generator function": message_generator,
    "async generator function": async_message_generator,
    "function returning a generator": returns_message_generator,
    "function returning an async generator": returns_async_message_generator,
}


@pytest.mark.parametrize("fn", MESSAGE_GENERATORS.values(), ids=MESSAGE_GENERATORS.keys())
async def test_generator_as_prompt(fn: Callable[..., Any]) -> None:
    """A prompt that returns a list of messages answers with them, and one that yields them too."""
    registry = Registry()
    registry.register_prompt(fn, name="p")
    server = MCPServer(registry=registry)

    result = await request_result(server, "prompts/get", {"name": "p", "arguments": {"x": "a"}}, VERSION)

    assert [m["content"]["text"] for m in result["messages"]] == ["a!"]


def counts(x: int) -> Iterable[int]:
    return (i for i in range(x + 1))


async def test_iterable_of_int_tool() -> None:
    """``-> Iterable[int]``: the same text at every version, with ``structuredContent`` at 2026-07-28."""
    registry = Registry()
    registry.register_tool(counts, name="t")
    server = MCPServer(registry=registry)
    call = {"name": "t", "arguments": {"x": 1}}

    legacy = await request_result(server, "tools/call", call, "2025-11-25")
    modern = await request_result(server, "tools/call", call, "2026-07-28")
    listed = await request_result(server, "tools/list", {}, "2026-07-28")

    assert legacy["content"] == [{"type": "text", "text": "[0,1]"}]
    assert listed["tools"][0]["outputSchema"] == {"type": "array", "items": {"type": "integer"}}
    assert (modern["content"], modern["structuredContent"]) == ([{"type": "text", "text": "[0,1]"}], [0, 1])


def positional_only(x: str, /) -> str:
    return x + "!"


def positional_only_with_default(x: str = "a", /) -> str:
    return x + "!"


def positional_only_context(ctx: Context, /, x: str) -> str:
    return x + "!"


def var_positional(x: str, *rest: str) -> str:
    return x + "!" + "".join(rest)


def var_keyword(x: str, **rest: str) -> str:
    return x + "!" + "".join(rest)


def wrapper_without_wraps(*args: Any, **kwargs: Any) -> Any:
    return function(*args, **kwargs)


class UnreadableSignature:
    """A callable whose ``__signature__`` is not a signature, which ``inspect.signature`` cannot read."""

    __signature__ = 0

    def __call__(self, x: str) -> str:
        return x


# Refused for tools, resources and prompts alike: the reason the error gives, after the name
REFUSED: dict[str, tuple[Callable[..., Any], str]] = {
    "positional-only parameter": (positional_only, "parameter x is positional-only"),
    "positional-only parameter with a default": (positional_only_with_default, "parameter x is positional-only"),
    "positional-only context parameter": (positional_only_context, "parameter ctx is positional-only"),
    # Python 3.15 names it number, earlier versions x
    "built-in with a positional-only parameter": (abs, r"parameter \w+ is positional-only"),
    "class without a signature": (int, "has no signature"),
    "__signature__ that is not a signature": (UnreadableSignature(), "has no signature"),
}

# Refused for tools only: a tool's input schema cannot describe them. Prompts and resources take them (#173)
REFUSED_TOOLS: dict[str, tuple[Callable[..., Any], str]] = {
    "*args": (var_positional, r"takes \*rest"),
    "**kwargs": (var_keyword, r"takes \*\*rest"),
    "wrapper with *args, **kwargs without functools.wraps": (wrapper_without_wraps, r"takes \*args"),
}


@pytest.mark.parametrize(
    ("fn", "reason"), [*REFUSED.values(), *REFUSED_TOOLS.values()], ids=[*REFUSED.keys(), *REFUSED_TOOLS.keys()]
)
async def test_refused_form_as_tool(fn: Callable[..., Any], reason: str) -> None:
    registry = Registry()
    with pytest.raises(InvalidSignature, match=rf"^Tool 't' {reason}"):
        registry.register_tool(fn, name="t")
    assert await registry.list_tools() == []


@pytest.mark.parametrize(("fn", "reason"), REFUSED.values(), ids=REFUSED.keys())
async def test_refused_form_as_resource(fn: Callable[..., Any], reason: str) -> None:
    registry = Registry()
    with pytest.raises(InvalidSignature, match=rf"^Resource 'r://\{{x\}}' {reason}"):
        registry.register_resource(fn, uri="r://{x}")
    assert await registry.list_resource_templates() == []


@pytest.mark.parametrize(("fn", "reason"), REFUSED.values(), ids=REFUSED.keys())
async def test_refused_form_as_prompt(fn: Callable[..., Any], reason: str) -> None:
    registry = Registry()
    with pytest.raises(InvalidSignature, match=rf"^Prompt 'p' {reason}"):
        registry.register_prompt(fn, name="p")
    assert await registry.list_prompts() == []


ACCEPTED_BY_RESOURCES_AND_PROMPTS: dict[str, Callable[..., Any]] = {
    "*args": var_positional,
    "**kwargs": var_keyword,
    "wrapper with *args, **kwargs without functools.wraps": wrapper_without_wraps,
}


@pytest.mark.parametrize("fn", ACCEPTED_BY_RESOURCES_AND_PROMPTS.values(), ids=ACCEPTED_BY_RESOURCES_AND_PROMPTS.keys())
async def test_variadic_parameters_of_resources_and_prompts(fn: Callable[..., Any]) -> None:
    """A URI template's parameters fill ``**kwargs``, and a prompt with ``**kwargs`` takes any argument (#173).

    Nothing fills ``*args``, which stays empty.
    """
    registry = Registry()
    registry.register_resource(fn, uri="r://{x}", name="r")
    registry.register_prompt(fn, name="p")
    server = MCPServer(registry=registry)

    resource = await request_result(server, "resources/read", {"uri": "r://a"}, VERSION)
    prompt = await request_result(server, "prompts/get", {"name": "p", "arguments": {"x": "a"}}, VERSION)

    assert [c["text"] for c in resource["contents"]] == ["a!"]
    assert [m["content"]["text"] for m in prompt["messages"]] == ["a!"]


class AsyncCount:
    async def __call__(self, x: int) -> int:
        return x + 1


async def test_async_callable_instance_returns_structured_content() -> None:
    """The output schema comes from ``__call__``, and the value it awaits is checked against it."""
    registry = Registry()
    registry.register_tool(AsyncCount(), name="t")
    server = MCPServer(registry=registry)

    listed = await request_result(server, "tools/list", {}, "2026-07-28")
    result = await request_result(server, "tools/call", {"name": "t", "arguments": {"x": 1}}, "2026-07-28")

    assert listed["tools"][0]["outputSchema"] == {"type": "integer"}
    assert (result["content"], result["structuredContent"], result["isError"]) == (
        [{"type": "text", "text": "2"}],
        2,
        False,
    )


@pytest.mark.parametrize(
    "register",
    [
        lambda mcp: mcp.tool(name="g"),
        lambda mcp: mcp.resource("r://{x}"),
        lambda mcp: mcp.prompt(name="g"),
    ],
    ids=["tool", "resource", "prompt"],
)
def test_decorator_raises_for_a_refused_form(register: Callable[[AiohttpMCP], Any]) -> None:
    mcp = AiohttpMCP()
    with pytest.raises(InvalidSignature, match="parameter x is positional-only"):
        register(mcp)(positional_only)


def test_discover_modules_raises_for_a_refused_form(tmp_path: Any, monkeypatch: pytest.MonkeyPatch) -> None:
    """A module that registers a refused form fails its import, and discovery does not swallow the error."""
    package = tmp_path / "refused_forms_pkg"
    package.mkdir()
    (package / "__init__.py").write_text("")
    (package / "tools.py").write_text(
        textwrap.dedent(
            """
            from aiohttp_mcp import AiohttpMCP

            mcp = AiohttpMCP()


            @mcp.tool()
            def numbers(x: int, /) -> int:
                return x
            """
        )
    )
    monkeypatch.syspath_prepend(str(tmp_path))

    try:
        with pytest.raises(InvalidSignature, match=r"^Tool 'numbers' parameter x is positional-only"):
            discover_modules(["refused_forms_pkg"])
    finally:
        # mutmut forks its test runs from one process: a package left here outlives tmp_path, and the test then
        # fails on every mutant
        sys.modules.pop("refused_forms_pkg", None)


def needs_x(x: str) -> str:
    return x + "!"


def needs_keyword_x(*, x: str) -> str:
    return x + "!"


def no_parameters() -> str:
    return "a!"


def optional_x(x: str = "a") -> str:
    return x + "!"


def x_and_optional_y(x: str, y: str = "") -> str:
    return x + y + "!"


def context_only(ctx: Context) -> str:
    return "a!"


# A resource whose function and URI do not match fails every read: the reason the error gives, after the URI
MISMATCHED_RESOURCES: dict[str, tuple[Callable[..., Any], str, str]] = {
    "static URI, required parameter": (needs_x, "r://static", "parameter x is not in its URI"),
    "static URI, required keyword-only parameter": (needs_keyword_x, "r://static", "parameter x is not in its URI"),
    "template URI, function without parameters": (
        no_parameters,
        "r://{x}",
        "URI parameter x is not a parameter of its function",
    ),
    "template URI naming another parameter": (needs_x, "r://{y}", "parameter x is not in its URI"),
    # Resource.uri has "format": "uri" in schema.json: one such resource failed the whole resources/list
    "static URI without a scheme": (
        no_parameters,
        "notes.txt",
        "has an invalid URI: Input should be a valid URL, relative URL without a base",
    ),
    "HTTPS URI without a host": (
        no_parameters,
        "https://",
        "has an invalid URI: Input should be a valid URL, empty host",
    ),
}


@pytest.mark.parametrize(("fn", "uri", "reason"), MISMATCHED_RESOURCES.values(), ids=MISMATCHED_RESOURCES.keys())
async def test_resource_with_invalid_uri_or_mismatched_function_is_refused(
    fn: Callable[..., Any], uri: str, reason: str
) -> None:
    registry = Registry()
    with pytest.raises(InvalidSignature, match="^" + re.escape(f"Resource {uri!r} {reason}")):
        registry.register_resource(fn, uri=uri)
    assert (await registry.list_resources(), await registry.list_resource_templates()) == ([], [])


# Each URI parameter fills a parameter, and each parameter without a default is in the URI
MATCHING_RESOURCES: dict[str, tuple[Callable[..., Any], str, str]] = {
    "static URI, function without parameters": (no_parameters, "r://static", "r://static"),
    "static URI, parameter with a default": (optional_x, "r://static", "r://static"),
    "static URI, context parameter": (context_only, "r://static", "r://static"),
    "template URI, keyword-only parameter": (needs_keyword_x, "r://{x}", "r://a"),
    "template URI, extra parameter with a default": (x_and_optional_y, "r://{x}", "r://a"),
    "template URI, parameter with a default": (optional_x, "r://{x}", "r://a"),
}


@pytest.mark.parametrize(("fn", "uri", "read"), MATCHING_RESOURCES.values(), ids=MATCHING_RESOURCES.keys())
async def test_resource_whose_function_and_uri_match(fn: Callable[..., Any], uri: str, read: str) -> None:
    registry = Registry()
    registry.register_resource(fn, uri=uri, name="r")
    server = MCPServer(registry=registry)

    result = await request_result(server, "resources/read", {"uri": read}, VERSION)

    assert [c["text"] for c in result["contents"]] == ["a!"]


def describe(x: object) -> str:
    return f"{x}!"


class PartialCall:
    __call__ = functools.partial(describe)

    def __str__(self) -> str:
        return "instance"


@pytest.mark.filterwarnings("ignore:functools.partial will be a method descriptor:FutureWarning")
async def test_partial_as_call_follows_python() -> None:
    """``__call__ = functools.partial(fn)`` does what Python does with it.

    Up to Python 3.13 the partial is called as it is, and 3.13 warns that this will change. From 3.14 a partial
    is a method descriptor, so it binds the instance as ``fn``'s first argument: the tool takes no argument.
    """
    registry = Registry()
    registry.register_tool(PartialCall(), name="t")
    server = MCPServer(registry=registry)

    listed = await request_result(server, "tools/list", {}, VERSION)
    result = await request_result(server, "tools/call", {"name": "t", "arguments": {"x": "a"}}, VERSION)

    expected = ({}, "instance!") if sys.version_info >= (3, 14) else ({"x": {"title": "X"}}, "a!")
    assert (listed["tools"][0]["inputSchema"]["properties"], result["content"][0]["text"]) == expected


def lookup(user_id: str, db: str) -> str:
    return f"{user_id}@{db}"


@functools.wraps(lookup)
def injects_db(**kwargs: Any) -> str:
    return lookup(db="DB", **kwargs)


@functools.wraps(lookup)
def injects_db_with_signature(**kwargs: Any) -> str:
    return lookup(db="DB", **kwargs)


# The recipe for a wrapper that injects an argument: its own signature, without what it injects
injects_db_with_signature.__signature__ = inspect.signature(lookup).replace(  # ty: ignore[missing-attribute]
    parameters=[inspect.signature(lookup).parameters["user_id"]]
)


def context_in_uri(ctx: Context) -> str:
    return "a!"


# More resources whose function and URI do not match, each named by the URI check
MISMATCHED_RESOURCE_URIS: dict[str, tuple[Callable[..., Any], str, str]] = {
    "functools.wraps wrapper that injects an argument": (
        injects_db,
        "r://{user_id}",
        "parameter db is not in its URI",
    ),
    "template URI repeating a parameter": (needs_x, "dup://{x}/{x}", "names URI parameter x more than once"),
    "template URI naming the context parameter": (
        context_in_uri,
        "r://{ctx}",
        "URI parameter ctx is the injected Context parameter",
    ),
}


@pytest.mark.parametrize(
    ("fn", "uri", "reason"), MISMATCHED_RESOURCE_URIS.values(), ids=MISMATCHED_RESOURCE_URIS.keys()
)
async def test_resource_uri_check_names_the_mismatch(fn: Callable[..., Any], uri: str, reason: str) -> None:
    registry = Registry()
    with pytest.raises(InvalidSignature, match="^" + re.escape(f"Resource {uri!r} {reason}")):
        registry.register_resource(fn, uri=uri)
    assert await registry.list_resource_templates() == []


async def test_wrapper_with_its_own_signature_as_resource() -> None:
    """A wrapper that injects an argument sets ``__signature__`` to what it takes, and reads."""
    registry = Registry()
    registry.register_resource(injects_db_with_signature, uri="r://{user_id}", name="r")
    server = MCPServer(registry=registry)

    result = await request_result(server, "resources/read", {"uri": "r://u1"}, VERSION)

    assert [c["text"] for c in result["contents"]] == ["u1@DB"]


def iterable_generator(x: int) -> Iterable[int]:
    yield from range(x + 1)


def generator_generator(x: int) -> Generator[int, None, None]:
    yield from range(x + 1)


def iterator_generator(x: int) -> Iterator[int]:
    yield from range(x + 1)


async def async_iterator_generator(x: int) -> AsyncIterator[int]:
    for i in range(x + 1):
        yield i


async def async_iterable_generator(x: int) -> AsyncIterable[int]:
    for i in range(x + 1):
        yield i


async def async_generator_generator(x: int) -> AsyncGenerator[int, None]:
    for i in range(x + 1):
        yield i


GENERATOR_ANNOTATIONS: dict[str, Callable[..., Any]] = {
    "-> Iterable[int]": iterable_generator,
    "-> Generator[int, None, None]": generator_generator,
    "-> Iterator[int]": iterator_generator,
    "-> AsyncIterator[int]": async_iterator_generator,
    "-> AsyncIterable[int]": async_iterable_generator,
    "-> AsyncGenerator[int, None]": async_generator_generator,
}


@pytest.mark.parametrize("fn", GENERATOR_ANNOTATIONS.values(), ids=GENERATOR_ANNOTATIONS.keys())
async def test_annotated_generator_has_the_output_of_a_list(
    fn: Callable[..., Any], caplog: pytest.LogCaptureFixture
) -> None:
    """Annotated as type checkers require, a generator has the output of a tool that returns ``list[int]`` (#238)."""
    registry = Registry()
    registry.register_tool(fn, name="t")
    assert caplog.records == []
    server = MCPServer(registry=registry)
    call = {"name": "t", "arguments": {"x": 1}}

    legacy = await request_result(server, "tools/call", call, "2025-11-25")
    legacy_listed = await request_result(server, "tools/list", {}, "2025-11-25")
    modern = await request_result(server, "tools/call", call, "2026-07-28")
    modern_listed = await request_result(server, "tools/list", {}, "2026-07-28")

    content = [{"type": "text", "text": "[0,1]"}]
    assert (legacy["content"], "structuredContent" in legacy) == (content, False)
    assert "outputSchema" not in legacy_listed["tools"][0]
    assert modern_listed["tools"][0]["outputSchema"] == {"type": "array", "items": {"type": "integer"}}
    assert (modern["content"], modern["structuredContent"]) == (content, [0, 1])


@pytest.mark.parametrize(
    "annotation", [Iterator[int], AsyncIterator[int], AsyncIterable[int], AsyncGenerator[int, None]]
)
async def test_generator_that_yields_another_type_is_a_tool_error(annotation: Any) -> None:
    async def words() -> Any:
        yield "many"

    words.__annotations__["return"] = annotation
    registry = Registry()
    registry.register_tool(words, name="t")
    server = MCPServer(registry=registry)

    result = await request_result(server, "tools/call", {"name": "t"}, VERSION)

    text = "Tool output does not match its output schema"
    assert (result["content"], result["isError"]) == ([{"type": "text", "text": text}], True)


async def async_blocks(x: str) -> AsyncIterator[TextContent]:
    yield TextContent(text=x)
    yield TextContent(text=x + "!")


async def test_iterator_of_content_blocks_tool() -> None:
    registry = Registry()
    registry.register_tool(async_blocks, name="t")
    server = MCPServer(registry=registry)

    result = await request_result(server, "tools/call", {"name": "t", "arguments": {"x": "a"}}, VERSION)
    listed = await request_result(server, "tools/list", {}, VERSION)

    assert result["content"] == [{"type": "text", "text": "a"}, {"type": "text", "text": "a!"}]
    assert "structuredContent" not in result
    assert "outputSchema" not in listed["tools"][0]


Counts = typing_extensions.TypeAliasType("Counts", AsyncIterator[int])
DescribedCounts = typing_extensions.TypeAliasType(
    "DescribedCounts", Annotated[AsyncIterator[int], Field(description="Counts")]
)
T = typing.TypeVar("T")
Noted = typing_extensions.TypeAliasType("Noted", Annotated[T, "note"], type_params=(T,))
ARRAY_OF_INT = {"type": "array", "items": {"type": "integer"}}


@pytest.mark.parametrize(
    ("annotation", "schema"),
    [
        pytest.param(Counts, ARRAY_OF_INT, id="alias"),
        pytest.param(DescribedCounts, ARRAY_OF_INT | {"description": "Counts"}, id="alias of Annotated"),
        pytest.param(Annotated[Counts, Field(max_length=3)], ARRAY_OF_INT | {"maxItems": 3}, id="Annotated alias"),
        # Says nothing of what it yields
        pytest.param(typing.AsyncIterator, None, id="without a type argument"),
        pytest.param(Noted, None, id="alias without its type argument"),
    ],
)
async def test_output_schema_of_an_iterator_spelled_otherwise(annotation: Any, schema: dict[str, Any] | None) -> None:
    async def counts() -> Any:
        yield 1

    counts.__annotations__["return"] = annotation
    registry = Registry()
    registry.register_tool(counts, name="t")

    [tool] = await registry.list_tools()

    assert tool.outputSchema == schema


ALIAS_MODULE = """
from collections.abc import AsyncIterator
from typing import Annotated, TypeVar

from pydantic import BaseModel
from typing_extensions import TypeAliasType


class TextContent(BaseModel):  # named as a class of the library
    name: str


class Private(TextContent):
    secret: str = "hidden"


K = TypeVar("K")
T = TypeVar("T")
Quoted = TypeAliasType("Quoted", AsyncIterator["TextContent"])
QuotedWhole = TypeAliasType("QuotedWhole", "AsyncIterator[TextContent]")
Rows = TypeAliasType("Rows", AsyncIterator[T], type_params=(T,))
QuotedRows = TypeAliasType("QuotedRows", AsyncIterator["Row"], type_params=(TypeVar("Row"),))
Second = TypeAliasType("Second", AsyncIterator[T], type_params=(K, T))
Nested = TypeAliasType("Nested", Second[int, K], type_params=(K,))
Noted = TypeAliasType("Noted", Annotated[T, "note"], type_params=(T,))
NotedRows = TypeAliasType("NotedRows", Noted[AsyncIterator[K]], type_params=(K,))
Deep = TypeAliasType("Deep", NotedRows[T], type_params=(T,))
"""


@pytest.mark.parametrize(
    "annotation",
    [
        pytest.param("Quoted", id="quoted item"),
        pytest.param("QuotedWhole", id="quoted value"),
        pytest.param("Rows[TextContent]", id="parametrized"),
        pytest.param("QuotedRows[TextContent]", id="quoted type parameter"),
        pytest.param("Second[int, TextContent]", id="second type parameter"),
        pytest.param("Nested[TextContent]", id="alias of a parametrized alias"),
        pytest.param("Noted[AsyncIterator[TextContent]]", id="iterator as the type argument"),
        pytest.param("NotedRows[TextContent]", id="iterator as the type argument inside an alias"),
        pytest.param("Deep[TextContent]", id="iterator as the type argument two aliases deep"),
        pytest.param("Noted[Noted[AsyncIterator[TextContent]]]", id="alias as its own type argument"),
    ],
)
async def test_iterator_alias_has_the_output_of_a_list(annotation: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """The item type is the one the alias names in its own module, and a field it does not declare stays out."""
    module = types.ModuleType("aliases_of_an_application")
    monkeypatch.setitem(sys.modules, module.__name__, module)
    aliases = vars(module)
    exec(ALIAS_MODULE, aliases)

    async def rows() -> Any:
        yield aliases["Private"](name="a")

    def rows_list() -> Any:
        return [aliases["Private"](name="a")]

    rows.__annotations__["return"] = eval(annotation, aliases)
    rows_list.__annotations__["return"] = types.GenericAlias(list, aliases["TextContent"])
    outputs = []
    for fn in (rows, rows_list):
        registry = Registry()
        registry.register_tool(fn, name="t")
        server = MCPServer(registry=registry)
        listed = await request_result(server, "tools/list", {}, VERSION)
        outputs.append((listed, await request_result(server, "tools/call", {"name": "t"}, VERSION)))

    assert outputs[0] == outputs[1]
    assert outputs[0][1]["content"] == [{"type": "text", "text": '[{"name":"a"}]'}]


class CheckedImage(ImageContent):
    @model_validator(mode="after")
    def check(self) -> "CheckedImage":
        return self


K = typing.TypeVar("K")
Rows = typing_extensions.TypeAliasType("Rows", AsyncIterator[T], type_params=(T,))
Second = typing_extensions.TypeAliasType("Second", AsyncIterator[T], type_params=(K, T))
Nested = typing_extensions.TypeAliasType("Nested", Second[int, K], type_params=(K,))
OrNone = typing_extensions.TypeAliasType("OrNone", AsyncIterator[T | None], type_params=(T,))
Images = typing_extensions.TypeAliasType("Images", AsyncIterator[CheckedImage], type_params=(T,))
Block = Annotated[Content, Field(discriminator="type")]


@pytest.mark.parametrize(
    ("annotation", "as_list"),
    [
        pytest.param(Rows[Block], list[Block], id="tagged union"),
        pytest.param(Rows[CheckedImage], list[CheckedImage], id="subclass with a validator"),
        pytest.param(Second[int, Block], list[Block], id="second type parameter"),
        pytest.param(Nested[Block], list[Block], id="alias of a parametrized alias"),
        pytest.param(OrNone[CheckedImage], list[CheckedImage | None], id="type parameter in a union"),
        pytest.param(Images[int], list[CheckedImage], id="unused type parameter"),
        pytest.param(Annotated[Rows[Block], "note"], list[Block], id="Annotated alias"),
    ],
)
async def test_iterator_alias_of_content_blocks_sends_the_blocks(annotation: Any, as_list: Any) -> None:
    """The core schema pydantic builds hides these blocks: only the type argument shows them (#149)."""
    image = CheckedImage(data="aGk=", mimeType="image/png")

    async def rows() -> Any:
        yield image

    def rows_list() -> Any:
        return [image]

    rows.__annotations__["return"] = annotation
    rows_list.__annotations__["return"] = as_list
    outputs = []
    for fn in (rows, rows_list):
        registry = Registry()
        registry.register_tool(fn, name="t")
        server = MCPServer(registry=registry)
        listed = await request_result(server, "tools/list", {}, VERSION)
        outputs.append((listed, await request_result(server, "tools/call", {"name": "t"}, VERSION)))

    assert outputs[0] == outputs[1]
    listed, result = outputs[0]
    assert "outputSchema" not in listed["tools"][0]
    assert "structuredContent" not in result
    assert result["content"] == [{"type": "image", "data": "aGk=", "mimeType": "image/png"}]


async def test_iterator_alias_of_a_module_that_is_not_imported_has_an_output_schema() -> None:
    namespace: dict[str, Any] = {"__name__": "not_in_sys_modules"}
    exec(ALIAS_MODULE, namespace)

    async def rows() -> Any:
        yield 1

    rows.__annotations__["return"] = namespace["Rows"][int]
    registry = Registry()
    registry.register_tool(rows, name="t")

    [tool] = await registry.list_tools()

    assert tool.outputSchema == ARRAY_OF_INT


def test_iterator_alias_of_a_missing_type_is_refused() -> None:
    namespace: dict[str, Any] = {}
    exec(ALIAS_MODULE + "Lost = TypeAliasType('Lost', AsyncIterator['Missing'])", namespace)

    async def rows() -> Any:
        yield 1

    rows.__annotations__["return"] = namespace["Lost"]

    message = "Tool 't' return annotation names a type whose annotation does not resolve: name 'Missing' is not defined"
    with pytest.raises(InvalidSignature, match=f"^{re.escape(message)}$"):
        Registry().register_tool(rows, name="t")


class UnhashableNote:
    __hash__ = None


Tree = typing_extensions.TypeAliasType("Tree", Annotated[dict[str, "Tree"], UnhashableNote()])


async def test_recursive_alias_with_unhashable_metadata_keeps_its_output_schema() -> None:
    """An alias that holds no iterator stays the alias: pydantic resolves its reference to itself only there."""

    def tree() -> Tree:
        return {}

    registry = Registry()
    registry.register_tool(tree, name="t")

    [tool] = await registry.list_tools()

    schema = {"type": "object", "additionalProperties": {"$ref": "#/$defs/Tree"}}
    assert tool.outputSchema == {"$defs": {"Tree": schema}, "$ref": "#/$defs/Tree"}
