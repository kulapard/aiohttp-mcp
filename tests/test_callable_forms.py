"""Every callable form of a tool, resource or prompt either works or is refused at registration (#226).

A form works when its body runs, an awaitable it returns is awaited, and what ``tools/list``,
``resources/templates/list`` or ``prompts/list`` advertises matches the arguments the call accepts.
Each supported form takes ``x: str`` and returns ``x + "!"``; the tests list it, then call it with ``x = "a"``
through ``MCPServer`` at a legacy and at the modern version.
"""

import asyncio
import functools
import textwrap
from collections.abc import Callable
from typing import Any

import pytest

from aiohttp_mcp import AiohttpMCP
from aiohttp_mcp.protocol.context import Context
from aiohttp_mcp.protocol.func_metadata import InvalidSignature
from aiohttp_mcp.protocol.models import JSONRPCError, JSONRPCRequest
from aiohttp_mcp.protocol.registry import Registry
from aiohttp_mcp.protocol.server import MCPServer
from aiohttp_mcp.utils.discover import discover_modules

VERSIONS = ["2025-11-25", "2026-07-28"]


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
    future: asyncio.Future[str] = asyncio.get_running_loop().create_future()
    future.set_result(x + "!")
    return future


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
}


async def _handle(server: MCPServer, method: str, params: dict[str, Any], version: str) -> dict[str, Any]:
    response = await server.handle_request(JSONRPCRequest(id=1, method=method, params=params), version)
    assert not isinstance(response, JSONRPCError), response
    return response.result


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("fn", SUPPORTED.values(), ids=SUPPORTED.keys())
async def test_supported_form_as_tool(fn: Callable[..., Any], version: str) -> None:
    registry = Registry()
    registry.register_tool(fn, name="t")
    server = MCPServer(registry=registry)

    listed = await _handle(server, "tools/list", {}, version)
    schema = listed["tools"][0]["inputSchema"]
    assert (list(schema["properties"]), schema["required"]) == (["x"], ["x"])

    result = await _handle(server, "tools/call", {"name": "t", "arguments": {"x": "a"}}, version)
    assert result["content"] == [{"type": "text", "text": "a!"}]
    assert not result.get("isError")


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("fn", SUPPORTED.values(), ids=SUPPORTED.keys())
async def test_supported_form_as_resource(fn: Callable[..., Any], version: str) -> None:
    registry = Registry()
    registry.register_resource(fn, uri="r://{x}", name="r")
    server = MCPServer(registry=registry)

    listed = await _handle(server, "resources/templates/list", {}, version)
    assert [t["uriTemplate"] for t in listed["resourceTemplates"]] == ["r://{x}"]

    result = await _handle(server, "resources/read", {"uri": "r://a"}, version)
    assert [c["text"] for c in result["contents"]] == ["a!"]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("fn", SUPPORTED.values(), ids=SUPPORTED.keys())
async def test_supported_form_as_prompt(fn: Callable[..., Any], version: str) -> None:
    registry = Registry()
    registry.register_prompt(fn, name="p")
    server = MCPServer(registry=registry)

    listed = await _handle(server, "prompts/list", {}, version)
    assert listed["prompts"][0]["arguments"] == [{"name": "x", "required": True}]

    result = await _handle(server, "prompts/get", {"name": "p", "arguments": {"x": "a"}}, version)
    assert [m["content"]["text"] for m in result["messages"]] == ["a!"]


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


# Refused for tools, resources and prompts alike: the reason the error gives, after the name
REFUSED: dict[str, tuple[Callable[..., Any], str]] = {
    "generator function": (generator, "is a generator function"),
    "async generator function": (async_generator, "is a generator function"),
    "generator bound method": (GeneratorMethods().method, "is a generator function"),
    "partial of a generator function": (functools.partial(generator), "is a generator function"),
    "callable instance with a generator __call__": (GeneratorMethods(), "is a generator function"),
    "callable instance with an async generator __call__": (AsyncGeneratorCallable(), "is a generator function"),
    "partialmethod generator as __call__": (PartialMethodGeneratorCallable(), "is a generator function"),
    "staticmethod generator as __call__": (StaticGeneratorCallable(), "is a generator function"),
    "classmethod generator as __call__": (ClassGeneratorCallable(), "is a generator function"),
    "partial of a callable instance with a generator __call__": (
        functools.partial(GeneratorMethods()),
        "is a generator function",
    ),
    "positional-only parameter": (positional_only, "parameter x is positional-only"),
    "positional-only parameter with a default": (positional_only_with_default, "parameter x is positional-only"),
    "positional-only context parameter": (positional_only_context, "parameter ctx is positional-only"),
    # Python 3.15 names it number, earlier versions x
    "built-in with a positional-only parameter": (abs, r"parameter \w+ is positional-only"),
    "class without a signature": (int, "has no signature"),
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


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("fn", ACCEPTED_BY_RESOURCES_AND_PROMPTS.values(), ids=ACCEPTED_BY_RESOURCES_AND_PROMPTS.keys())
async def test_variadic_parameters_of_resources_and_prompts(fn: Callable[..., Any], version: str) -> None:
    """A URI template's parameters fill ``**kwargs``, and a prompt with ``**kwargs`` takes any argument (#173).

    Nothing fills ``*args``, which stays empty.
    """
    registry = Registry()
    registry.register_resource(fn, uri="r://{x}", name="r")
    registry.register_prompt(fn, name="p")
    server = MCPServer(registry=registry)

    resource = await _handle(server, "resources/read", {"uri": "r://a"}, version)
    prompt = await _handle(server, "prompts/get", {"name": "p", "arguments": {"x": "a"}}, version)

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

    listed = await _handle(server, "tools/list", {}, "2026-07-28")
    result = await _handle(server, "tools/call", {"name": "t", "arguments": {"x": 1}}, "2026-07-28")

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
    with pytest.raises(InvalidSignature, match="is a generator function"):
        register(mcp)(generator)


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
            def numbers(x: int):
                yield x
            """
        )
    )
    monkeypatch.syspath_prepend(str(tmp_path))

    with pytest.raises(InvalidSignature, match=r"^Tool 'numbers' is a generator function"):
        discover_modules(["refused_forms_pkg"])
