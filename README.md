# aiohttp-mcp

![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/kulapard/aiohttp-mcp/ci.yml?branch=master)
[![codecov](https://codecov.io/gh/kulapard/aiohttp-mcp/graph/badge.svg?token=BW3WBM8OVF)](https://codecov.io/gh/kulapard/aiohttp-mcp)
[![pre-commit.ci status](https://results.pre-commit.ci/badge/github/kulapard/aiohttp-mcp/master.svg)](https://results.pre-commit.ci/latest/github/kulapard/aiohttp-mcp/master)
[![PyPI - Version](https://img.shields.io/pypi/v/aiohttp-mcp?color=blue&label=pypi%20package)](https://pypi.org/project/aiohttp-mcp)
[![GitHub pre-release](https://img.shields.io/github/v/release/kulapard/aiohttp-mcp?include_prereleases&label=pre-release)](https://github.com/kulapard/aiohttp-mcp/releases)
[![PyPI Downloads](https://static.pepy.tech/badge/aiohttp-mcp)](https://pepy.tech/projects/aiohttp-mcp)
![PyPI - Python Version](https://img.shields.io/pypi/pyversions/aiohttp-mcp)
![GitHub License](https://img.shields.io/github/license/kulapard/aiohttp-mcp?style=flat&color=blue)

---

Tools for building [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) servers on top of [aiohttp](https://docs.aiohttp.org/).

Implements the MCP protocol natively — no heavy SDK dependencies. Only 3 runtime dependencies: `aiohttp`, `aiohttp-sse`, `pydantic` (see [Requirements](#requirements)).

## Features

- Native MCP protocol implementation: 2026-07-28 and the legacy versions 2025-11-25, 2025-06-18 and 2025-03-26 (see [Protocol 2026-07-28](#protocol-2026-07-28))
- Streamable HTTP transport, with SSE streaming or JSON responses (see [Response Modes](#response-modes))
- Easy integration with aiohttp web applications
- Tool, Resource, and Prompt support with decorator-based registration (see [Tools, Resources and Prompts](#tools-resources-and-prompts))
- Shared state via `ctx.app` and per-request data via `ctx.request` (see [Context Access](#context-access))
- No sessions: any instance of a multi-instance deployment can serve any request (see [No Sessions](#no-sessions))
- `Origin` check against DNS rebinding, configured with `allowed_origins` (see [Allowed Origins](#allowed-origins))
- Async-first design with full type hints

## Installation

With [uv](https://docs.astral.sh/uv/) package manager:

```bash
uv add aiohttp-mcp
```

Or with pip:

```bash
pip install aiohttp-mcp
```

## Quick Start

### Basic Server Setup

Create a simple MCP server with a custom tool:

```python
import datetime
from zoneinfo import ZoneInfo

from aiohttp import web

from aiohttp_mcp import AiohttpMCP, build_mcp_app

# Initialize MCP
mcp = AiohttpMCP()


# Define a tool
@mcp.tool()
def get_time(timezone: str) -> str:
    """Get the current time in the specified timezone."""
    tz = ZoneInfo(timezone)
    return datetime.datetime.now(tz).isoformat()


# Create and run the application
app = build_mcp_app(mcp, path="/mcp")
web.run_app(app)
```

### Using as a Sub-Application

You can also use aiohttp-mcp as a sub-application in your existing aiohttp server:

```python
import datetime
from zoneinfo import ZoneInfo

from aiohttp import web

from aiohttp_mcp import AiohttpMCP, setup_mcp_subapp

mcp = AiohttpMCP()


# Define a tool
@mcp.tool()
def get_time(timezone: str) -> str:
    """Get the current time in the specified timezone."""
    tz = ZoneInfo(timezone)
    return datetime.datetime.now(tz).isoformat()


# Create your main application
app = web.Application()

# Add MCP as a sub-application
setup_mcp_subapp(app, mcp, prefix="/mcp")

web.run_app(app)
```

### Client Example

Here's how to create a client that interacts with the MCP server using the `mcp` client library:

```python
import asyncio

from mcp import Client


async def main():
    # Connect to the MCP server (mcp >= 2.3)
    async with Client("http://localhost:8080/mcp") as client:
        # List available tools
        tools = await client.list_tools()
        print("Available tools:", [tool.name for tool in tools.tools])

        # Call a tool
        result = await client.call_tool("get_time", {"timezone": "UTC"})
        print("Current time in UTC:", result.content)


if __name__ == "__main__":
    asyncio.run(main())
```

## Usage

Examples from here on that do not create their own `mcp` register on the `AiohttpMCP` of the [Quick Start](#quick-start) and use its imports.

### Tools, Resources and Prompts

A decorator on `AiohttpMCP` registers a function as a tool, a resource or a prompt, and its docstring becomes the description clients see unless the decorator gets a `description`:

```python
from aiohttp import web

from aiohttp_mcp import AiohttpMCP, build_mcp_app

mcp = AiohttpMCP()


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


@mcp.resource("greeting://{name}")
def greeting(name: str) -> str:
    """A greeting for a name."""
    return f"Hello, {name}!"


@mcp.prompt()
def review_code(code: str, language: str = "Python") -> str:
    """Ask for a review of a piece of code."""
    return f"Review this {language} code and list its bugs:\n\n{code}"


web.run_app(build_mcp_app(mcp, path="/mcp"))
```

A tool's parameters, except an injected `Context` (see [Context Access](#context-access)), become its input schema, from their type hints. A resource URI with `{name}` in it is a template, whose parts fill the parameters of the same name. A prompt's parameters that a client passes by name, which leaves out `*args`, `**kwargs` and an injected `Context`, become its arguments, required when they have no default.

The annotations of a resource or prompt decide what its function receives and what a client gets, as those of a tool do (see [Structured Return Types](#structured-return-types)). URI parameters and prompt arguments arrive as strings and are converted: `n: int` gets `5` for `"5"`, and a list or a model is read from its JSON. A prompt argument that does not convert gets `-32602`; a URI whose parameter does not convert matches no resource, unless a template registered later takes it. A result whose annotation has an output schema is checked against it and sent without the fields the annotation does not declare, and one that does not match gets `-32603`. What each kind of value becomes:

| The function returns | A resource sends | A prompt sends |
|---|---|---|
| a string | the string, `text/plain` | one user message with the string |
| `bytes` | a base64 `blob`, `application/octet-stream` | one user message with the text they hold |
| any other data | its JSON, `application/json` | one user message with its JSON |
| a content block, or a list of them | its JSON, `application/json` | one user message for each block |
| `PNG` or `WAV`, declared so | refused at registration: only a tool can return them | refused at registration |
| `GetPromptResult`, a `PromptMessage` or a list of them (`aiohttp_mcp.protocol.models`), declared so, also in a union, or without an annotation | its JSON, `application/json` | those messages |

A resource registered with a `mime_type` sends that one instead.

### Callable Forms

A tool, resource or prompt can be any callable whose parameters a client can pass by name: a function or `async def`, a lambda, a bound method, a `staticmethod` or `classmethod`, a `functools.partial`, an instance with a `__call__` (sync or `async def`), a class, or a wrapper made with `functools.wraps`. Whatever it returns that is awaitable, such as the coroutine of a sync wrapper around an `async def`, is awaited before its value is sent, and so is an awaitable the awaited value is in turn; a value whose `await` gives back the value itself, such as a Tortoise ORM model, is awaited once. A generator or async generator, from a generator function or returned, becomes the list of what it yields, as if the function had returned that list. It is read to its end before anything is sent, so items do not stream and an endless generator never answers. Only a generator is read: another iterator, such as `map(...)` or `iter(...)`, goes out as before. A generator annotated `-> Iterator[T]`, `-> Iterable[T]`, `-> Generator[T, ...]`, `-> AsyncIterator[T]`, `-> AsyncIterable[T]` or `-> AsyncGenerator[T, ...]` is checked and serialized as a list of `T`, and such a tool has the output schema of one that returns `list[T]`: at 2026-07-28 it publishes the array schema and sends the items as `structuredContent`, at earlier versions it sends their JSON text only.

Registration raises `InvalidSignature` (`aiohttp_mcp.protocol.func_metadata`), with the tool name, resource URI or prompt name and the reason, for a callable whose signature does not match what a client can send or whose annotations do not resolve or are not supported, so the decorator fails when its module is imported. The signature is what `inspect.signature` gives, which for a `functools.wraps` wrapper is the wrapped function's:

- **A positional-only parameter** (`def f(x, /)`), also with a default and in built-ins such as `abs`. It has a name that the call cannot take: a tool's input schema or a resource template's URI names it, and a client that sets it gets an error. Drop the `/`, or wrap the built-in in a function with named parameters.
- **`*args` or `**kwargs` in a tool**, which its input schema cannot describe, as in a decorator's `def wrapper(*args, **kwargs)`: name the parameters, or apply `functools.wraps(fn)` to the wrapper so that the tool gets the signature of `fn`. A resource or prompt may take them: `*args` stays empty, a resource template's URI parameters fill `**kwargs`, and a prompt with `**kwargs` takes any argument.
- **A resource whose function and URI do not match:** a parameter without a default that the URI does not name, a URI parameter that the function does not take and no `**kwargs` collects, a URI that names a parameter twice, or one that names the injected `Context` parameter. A `functools.wraps` wrapper that injects an argument, or takes one the wrapped function does not, sets its own `__signature__` to what it takes, for example `wrapper.__signature__ = inspect.signature(fn).replace(parameters=[...])` without the injected parameter; a tool or prompt needs the same, or it advertises arguments it does not take.
- **A resource or prompt parameter with an alias**, `Field(alias=...)` or `validation_alias`, other than its own name: a client knows it by the name in the URI or in the prompt's arguments.
- **A callable without a signature**, such as `int` or `dict`: the server cannot tell which arguments it takes.
- **An annotation that does not resolve in the tool module**, the module of the function the signature comes from, such as the function a `functools.partial` or a `functools.wraps` wrapper leads to. Every annotation resolves there, of each parameter and of the return, also a string inside one (`list["Payload"]`), so a name defined only inside a function, in a class body, below the tool or under `TYPE_CHECKING` does not. Neither does a string that is not a name, such as data given to a generic (`Tagged["blue"]`): put data in `Annotated` metadata or `Literal`, which are not evaluated. A string pydantic would keep as it is gets refused too: pass the class itself to a generic pydantic model, `Box[Payload]` and not `Box["Payload"]`, and to a `NewType`, `NewType("UserId", UUID)` below the class and not `NewType("UserId", "UUID")`, and write a recursive alias as `type JSON = dict[str, JSON] | list[JSON] | str` (Python 3.12+) or `JSON = TypeAliasType("JSON", "dict[str, JSON] | list[JSON] | str")` from `typing_extensions`, not as `JSON = dict[str, "JSON"] | list["JSON"] | str`. A `TypedDict`, dataclass or model that an annotation names must have fields that resolve in its own module. A return type pydantic cannot build a schema for otherwise gives a tool no `outputSchema`, with a warning.
- **An annotation the library does not support.** Each parameter annotation and the return annotation, and within them each argument of a generic or a union, the first argument of `Annotated` and each parameter of a generic pydantic model and the supertype of a `NewType`, must be one of:
  - a class (pydantic models, dataclasses, `TypedDict`s, enums and content blocks included), `None` or `Any`;
  - a generic of a class, such as `list[X]`, `dict[K, V]`, `Box[X]` or `tuple[X, ...]`;
  - a union (`X | Y`, `Optional[X]`);
  - `Annotated[X, ...]` or `Literal[...]`, whose metadata and values are not checked;
  - a type alias (`type X = ...` or `TypeAliasType`) or its parametrization (`Pair[int]`), or a `NewType`.

  Anything else is refused without looking into it: a `TypeVar`, whatever its bound (annotate with the class itself, `x: Icon`, not `x: T` with `T = TypeVar("T", bound=Icon)`), a `ParamSpec` or `TypeVarTuple`, any `Callable`, `Self`, `LiteralString` and `Never`. The fields of a class and the value of an alias are not checked here: pydantic reads them, and they must resolve as above.

A callable instance whose `__call__` is a `functools.partial` behaves as Python makes it: up to Python 3.13 the partial is called as it is (3.13 warns), and from 3.14 it binds the instance as the first argument. Write `__call__ = staticmethod(functools.partial(fn))` for the same behaviour on every version.

### JSON Strings as Arguments

Some clients send an array or an object as a JSON string, `"[1,2]"` for a `list[int]`. When a string argument of a tool holds a JSON array, object or `null`, the server parses it if the parameter's schema in `inputSchema` allows that type, and otherwise passes it on as sent: `str | None` receives the text `{"a":1}`, and `Json[list[int]]` decodes the string itself. A parameter without an annotation is published as a string, so it receives the string.

### Server Name and Version

`name` and `version`, the version of your server rather than of the MCP protocol, identify your server to clients:

```python
mcp = AiohttpMCP(name="weather", version="2.1.0")
```

Clients get them as `serverInfo`: in the `initialize` result, and in the `_meta` of every result served at 2026-07-28, `server/discover` included (`io.modelcontextprotocol/serverInfo`). Without them the server reports `aiohttp-mcp` and `1.0.0`. A `version` that is not a string raises `pydantic.ValidationError` when `AiohttpMCP` is created. The value is self-reported, meant for display, logging and debugging: clients should not change their behavior or base security decisions on it (2026-07-28, Schema, `ResultMetaObject`).

### Context Access

There are 3 ways to access the MCP context inside tools. All return the same `Context` object:

**1. `get_current_context()` — module function**

```python
from aiohttp_mcp import get_current_context


@mcp.tool()
async def my_tool(query: str) -> str:
    ctx = get_current_context()
    user_id = ctx.request.headers.get("X-User-ID", "anonymous")
    await ctx.info(f"Query by {user_id}")
    return f"Result for {user_id}"
```

**2. `mcp.get_context()` — instance method**

```python
@mcp.tool()
async def my_tool(query: str) -> str:
    ctx = mcp.get_context()
    user_id = ctx.request.headers.get("X-User-ID", "anonymous")
    return f"Result for {user_id}"
```

**3. `ctx: Context` — parameter injection**

Declare `ctx: Context` as a parameter — it's auto-injected and excluded from the tool's input schema:

```python
from aiohttp_mcp import Context


@mcp.tool()
async def my_tool(query: str, ctx: Context) -> str:
    user_id = ctx.request.headers.get("X-User-ID", "anonymous")
    return f"Result for {user_id}"
```

**Context capabilities:**

- `ctx.request` — aiohttp `Request` (headers, cookies, client IP)
- `ctx.app` — aiohttp `Application` for shared state (`ctx.app[db_pool]`, with the key the application stored it under; see [Tools with Shared Resources](#tools-with-shared-resources)). Under `setup_mcp_subapp()` it is the MCP sub-application: read what the parent application holds as [`ctx.request.config_dict[db_pool]`](#resources-of-a-parent-application)
- `ctx.request_id` — JSON-RPC request ID
- `ctx.protocol_version` — MCP protocol version the request is served at
- `await ctx.log(level, msg)` / `info(msg)` / `debug()` / `warning()` / `error()` — send log to client; `log()` takes any of the eight log levels (`debug` to `emergency`) and raises `ValueError` for another; for the messages a 2026-07-28 request gets, see [Protocol 2026-07-28](#protocol-2026-07-28)
- `await ctx.report_progress(progress, total)` — report progress; a no-op unless the request gave a `progressToken` in `params._meta`
- `await ctx.read_resource(uri)` — read a registered resource

### Resource Composition

Tools can read registered resources during execution via `ctx.read_resource(uri)`, avoiding logic duplication:

```python
from aiohttp_mcp import AiohttpMCP, get_current_context

mcp = AiohttpMCP()


@mcp.resource("config://{service}")
async def get_config(service: str) -> str:
    """Service configuration exposed as a resource."""
    return load_config(service)  # load_config stands for your own code


@mcp.tool()
async def deploy_config(service: str) -> str:
    """Return the config a deployment of the service would use, read from its resource."""
    ctx = get_current_context()
    [config] = await ctx.read_resource(f"config://{service}")  # the resource's contents: one text item here
    return f"{service} deploys with {config.text}"
```

This calls back into the resource registry using the same URI that MCP clients use — tools only need the URI, not a direct reference to the resource function.

### Structured Return Types

Tools can return Pydantic `BaseModel` or `dataclass` instances — they are automatically serialized to JSON and generate `outputSchema` in `tools/list` responses:

```python
import dataclasses
from pydantic import BaseModel
from aiohttp_mcp import AiohttpMCP

mcp = AiohttpMCP()


@dataclasses.dataclass
class UserData:
    name: str
    email: str
    age: int = 25


class UserResult(BaseModel):
    id: str
    name: str
    email: str


@mcp.tool()
async def build_user(data: UserData) -> UserResult:
    """Build a user record from the input, with a fixed example ID."""
    # Input: dataclass validated from dict/JSON automatically
    # Output: BaseModel serialized to JSON, outputSchema auto-generated
    return UserResult(id="123", name=data.name, email=data.email)
```

A tool whose return annotation has an output schema is checked against it at every protocol version, also at those that cannot publish the schema: the value is serialized as the annotation declares, so a field it does not declare stays out, such as those of a subclass of the model. The value goes out as one text block with its JSON: `["a","b"]` for a `list[str]`, `null` for `None`, `"hi"` with quotes for a `str | None`. A value that does not match the annotation is reported as a tool error.

A tool without an output schema (no return annotation, `str`, `bytes`, `None`, `Any`, or content blocks) is not checked, and its value goes out by what it is: a string or UTF-8 `bytes` as text, a content block as that block, and any other value as its JSON. In a list that holds a content block, or is declared to, each item is a block of its own.

`outputSchema` is the JSON Schema of the return annotation. Which tools publish it, and send the value as `structuredContent` next to the text, depends on the protocol version a client uses:

- **2025-06-18 and 2025-11-25:** only a schema with `type: "object"` at the root, as these versions require: `BaseModel`, `dataclass`, `TypedDict`, `dict[str, ...]`. Scalars, lists, `Optional[...]` and recursive models (their schema root is a `$ref`) get none. 2025-03-26 has no `outputSchema`.
- **2026-07-28:** any return type, since this version allows any JSON value as `structuredContent`: `int`, `list[str]`, `int | None`, recursive models and the object types above. A tool declared `-> int | None` that returns `None` sends `"structuredContent": null`.

At every version, `str`, `bytes`, `None` and `Any` get no schema, since `structuredContent` would only repeat the text. Content blocks (`TextContent`, `ImageContent`, `AudioContent`, `EmbeddedResource`, `ResourceLink`) get none either, alone or in a list, `Sequence`, `Iterable`, a generator annotation such as `AsyncIterator`, or union (also through a type alias). A block, or a `list` or tuple of blocks, goes to `content` as it is, with the fields the client's version defines (see [Fields by Protocol Version](#fields-by-protocol-version)), so an image reaches the client as an image; a tool declared to return a `tuple[...]` has an `outputSchema`, and its blocks are data. A model declared next to a block, as in `-> User | TextContent`, has no `outputSchema`, so it goes out unchecked and with every field it has, also those of a subclass. The exception is a `ResourceLink` sent to a 2025-03-26 client (see [Protocol 2026-07-28](#protocol-2026-07-28) for which clients that is): that revision has no `resource_link` block, so the link goes out in its place as a text block `<name>: <uri>`, in `tools/call` and `prompts/get` alike.

A float that is NaN or infinite is a tool error too, since JSON cannot carry it, with one limit: under a serializer without a return type (`field_serializer`, `PlainSerializer`, `WrapSerializer`, a wrap `model_serializer`) pydantic writes it as `null` before the server sees it, and `null` goes out against `"type": "number"`. Give the serializer a return type (`-> float`) to get the tool error.

The value is checked against the return type when it is converted, and an instance of a model or dataclass is sent as it is: pydantic does not validate it again. A model changed after construction, such as `x.n = -1` for `n: int = Field(gt=0)`, goes out with the value that breaks the constraint, and so does a stdlib dataclass built with such a value, which nothing validates. `model_config = ConfigDict(validate_assignment=True)` makes such an assignment raise inside the tool, and the call becomes a tool error. It covers assignment to that model's own fields only: not `model_construct()`, `model_copy(update=...)`, a change inside a list or dict field, or a nested model without the setting.

`mcp.list_tools()` returns each tool with its full `outputSchema`, and `mcp.call_tool(name, arguments)` a `CallToolResult` with `content` and, for a tool with an output schema, `structuredContent` (`None` for any other tool): what the function gives, before the server converts it for a client.

#### Images and Audio

To return an image or audio, wrap its raw bytes in `PNG` or `WAV`. The client gets an `ImageContent` with `image/png` or an `AudioContent` with `audio/wav`, at every version:

```python
from aiohttp_mcp import PNG


@mcp.tool()
async def chart(query: str) -> PNG:
    return PNG(data=await render_chart(query))
```

They count as content blocks: no `outputSchema`, also in a list or union, next to other blocks. As with other blocks, a declared `tuple[...]` or a field of a model is data, which cannot hold raw bytes: use a list. `data` must be `bytes`, and the library does not check that they are a PNG or WAV file. For another format, build `ImageContent` or `AudioContent` from `aiohttp_mcp.protocol.models` with base64 `data`. Only tools can return `PNG` and `WAV`: a resource or prompt declared to return one is refused with `InvalidSignature`. A resource returns the `bytes` themselves, with a `mime_type`.

#### Fields by Protocol Version

A function returns the same classes whatever version the client uses. The server sends each client only the fields the client's version defines, in tools, resources, prompts, content blocks and prompt messages, and removes the rest:

- **2025-03-26:** no `title` (except in a tool's `annotations`), `icons`, `annotations.lastModified`, nor `_meta` on anything but a result itself
- **2025-06-18:** no `icons`
- **every version:** no field that a subclass of an MCP class declares

The classes refuse a field they do not declare, such as `TextContent(text="hi", score=1)` or `mimetype=` for `mimeType=`, with `pydantic.ValidationError`. Put your own data into `_meta`, as `TextContent(text="hi", _meta={"example.com/score": 1})`: its contents are not changed.

A content block that a function returns is serialized by its own class, so a serializer of a subclass applies. An object nested in another one, such as the content of a `PromptMessage`, the `resource` of an `EmbeddedResource` or the `content` of a `CallToolResult`, is serialized by the class its field declares, as in any pydantic model: a serializer of a subclass does not apply there, and what it hides reaches the client. Remove such a value before you build the object.

With `AiohttpMCP(debug=True)`, or the logger `aiohttp_mcp.protocol.versions` at `DEBUG`, each removed field and replaced block is logged by its path in the result, such as `Protocol 2025-06-18: removed content[0].icons`, without its value. The own fields of a subclass of a nested object do not reach a client either, but are not logged.

### Errors

To tell the model what went wrong, so that it can correct its call, raise `ToolError` in a tool. The client gets its text:

```python
from datetime import date

from aiohttp_mcp import ToolError


@mcp.tool()
def book(day: date) -> str:
    """Book a table."""
    if day < date.today():
        raise ToolError(f"{day} is in the past: pick a later day")
    return f"Booked for {day}"
```

When a resource function finds that the requested resource does not exist, such as no record with the id in the URI, raise `ResourceNotFoundError` in it, without arguments. The client gets the same error as for a URI that no resource or template matches:

```python
from aiohttp_mcp import ResourceNotFoundError

REPORTS = {1: "Sales went up"}


@mcp.resource("report://{id}")
def report(id: int) -> str:
    """A report by its number."""
    if id not in REPORTS:
        raise ResourceNotFoundError()
    return REPORTS[id]
```

The text of any other exception can hold details of the server, such as a connection string or a path, so the client gets a fixed message and the server log gets the exception with its traceback:

| What fails | The client gets |
|---|---|
| A tool raises `ToolError` | a tool error (`isError: true`) with its text |
| The arguments of a tool do not match its input schema | a tool error with the validation error |
| A tool raises any other exception | a tool error, `Error executing tool '<name>'` |
| The result of a tool does not match its output schema | a tool error, `Tool output does not match its output schema` |
| The result of a tool without an output schema cannot be serialized | a tool error, `Failed to serialize tool output` |
| No resource or template matches the URI, or the resource raises `ResourceNotFoundError()` | `-32602` at 2026-07-28, `-32002` at legacy versions: `Unknown resource: <uri>`, with the URI in `data` |
| A resource raises any other exception, `ToolError` included, or does not catch the `ResourceNotFoundError` of another resource it reads | `-32603`, `Internal error` |
| A prompt raises any exception, or the result of a resource or prompt does not match its annotation | `-32603`, `Internal error` |
| Anything else fails in the server, such as writing a response that is not valid Unicode | `-32603`, `Internal error` |

`mcp.call_tool()` raises `ToolError` with the same text, and the original exception as its `__cause__`. `mcp.read_resource()` and `ctx.read_resource()` raise `ResourceNotFoundError` for a resource that does not exist, with the URI that was read as its `uri`.

### Response Modes

In SSE mode (the default) a response waits for the request's first message. A result or an error goes out as one JSON object; a notification opens the SSE stream, which then carries the request's notifications and its result; a tool that sends nothing for 15 s gets the stream opened then, so that pings keep the connection alive. MCP clients accept either content type.

With `json_response=True` the server answers a request with JSON alone, once the request has finished, and drops its notifications, so a tool's `ctx.info()` and `ctx.report_progress()` reach no client (for subscriptions and batches, see [Subscriptions](#subscriptions) and [Batches](#batches)). `setup_mcp_subapp()` and `AppBuilder` take the same argument:

```python
app = build_mcp_app(mcp, path="/mcp", json_response=True)
```

### Authentication

The server checks no credentials. To require them, route the MCP path to a handler of your own that checks each request before it passes the request on. This one resolves the request's bearer token to a user, answers `401 Unauthorized` when the token belongs to no user, and records the verified user on the request. `user_for_token()` stands for your own lookup, such as a query of your token store: it returns the user's ID, or `None` for a token that belongs to no user.

```python
from aiohttp import web

from aiohttp_mcp import AiohttpMCP, AppBuilder

mcp = AiohttpMCP()
app_builder = AppBuilder(mcp=mcp, path="/mcp")


async def authenticated_handler(request: web.Request) -> web.StreamResponse:
    """Pass the request to MCP only if its bearer token belongs to a user, and record that user on it."""
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    user_id = await user_for_token(token) if scheme.lower() == "bearer" and token else None
    if user_id is None:
        raise web.HTTPUnauthorized(headers={"WWW-Authenticate": "Bearer"})
    request["user_id"] = user_id  # the verified user, for tools to read
    return await app_builder.streamable_http_handler(request)


app = web.Application()
app.router.add_route("*", "/mcp", authenticated_handler)
app_builder.end_requests_on_shutdown(app)  # see Shutdown
web.run_app(app)
```

Tools read the verified user as `ctx.request["user_id"]`, which only this handler sets, and the rest of the request from `ctx.request` (see [Context Access](#context-access)). [`examples/server_auth.py`](https://github.com/kulapard/aiohttp-mcp/blob/master/examples/server_auth.py) checks a bearer token or an API key inside a tool instead, and reads the request's headers, cookies and client IP.

### Tools with Shared Resources

A tool that uses a database, an HTTP client or another resource gets it from the application whose router serves the MCP path, such as one from `build_mcp_app()` or the one in [Authentication](#authentication): create it once in `app.cleanup_ctx`, store it under a `web.AppKey`, and read it as `ctx.app[...]` with that key. Under `setup_mcp_subapp()` the resource belongs to the parent application and is read another way: see [Resources of a Parent Application](#resources-of-a-parent-application). For the order in which a shutdown cancels tools and closes resources, see [Shutdown](#shutdown). [`examples/server_context.py`](https://github.com/kulapard/aiohttp-mcp/blob/master/examples/server_context.py) sets up a stand-in database pool, API client and configuration in `cleanup_ctx` and reads them in tools.

State that must outlive a call goes into that store, keyed by the identity that authentication verified for the request, such as the user that `authenticated_handler` records: the server keeps nothing between requests (see [No Sessions](#no-sessions)). Never key it by a header the client chooses, such as `X-User-ID`: any client can set it to any user. A write that must finish even when the client cancels the request goes under `asyncio.shield()` (see [Cancellation](#cancellation)).

A database tool that writes and reads the notes of the user that [Authentication](#authentication) verified. It goes into that example, which defines `mcp` and `app`, before its `web.run_app(app)`. `create_db_pool()` and the pool's `execute()`, `fetch()` and `close()` stand for your database driver's API, and the `notes` table, with `user_id` and `text` columns, for your schema:

```python
from collections.abc import AsyncIterator
from typing import Any

from aiohttp import web

from aiohttp_mcp import Context

db_pool: web.AppKey[Any] = web.AppKey("db_pool")


async def database(app: web.Application) -> AsyncIterator[None]:
    app[db_pool] = await create_db_pool()
    yield
    await app[db_pool].close()


@mcp.tool()
async def add_note(text: str, ctx: Context) -> str:
    """Save a note for the user that authenticated_handler verified."""
    user_id = ctx.request["user_id"]
    await ctx.app[db_pool].execute("INSERT INTO notes (user_id, text) VALUES ($1, $2)", user_id, text)
    return "Note saved"


@mcp.tool()
async def list_notes(ctx: Context) -> list[str]:
    """List the notes of the user that authenticated_handler verified."""
    user_id = ctx.request["user_id"]
    rows = await ctx.app[db_pool].fetch("SELECT text FROM notes WHERE user_id = $1", user_id)
    return [row["text"] for row in rows]


app.cleanup_ctx.append(database)
```

A request that did not pass `authenticated_handler` has no `"user_id"`, so the tool call ends in a tool error before it touches the database.

A tool that calls a third-party HTTP API, here PyPI's, through one `aiohttp.ClientSession` for the whole application:

```python
from collections.abc import AsyncIterator

import aiohttp
from aiohttp import web

from aiohttp_mcp import AiohttpMCP, Context, build_mcp_app

mcp = AiohttpMCP()
http_session = web.AppKey("http_session", aiohttp.ClientSession)


async def http_client(app: web.Application) -> AsyncIterator[None]:
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
        app[http_session] = session
        yield


@mcp.tool()
async def latest_version(package: str, ctx: Context) -> str:
    """Return the latest version of a package on PyPI."""
    async with ctx.app[http_session].get(f"https://pypi.org/pypi/{package}/json") as response:
        response.raise_for_status()
        data = await response.json()
    return str(data["info"]["version"])


app = build_mcp_app(mcp, path="/mcp")
app.cleanup_ctx.append(http_client)
web.run_app(app)
```

#### Resources of a Parent Application

`ctx.app` is the application whose router serves the MCP path. Under `setup_mcp_subapp()` that is the MCP sub-application, not the parent you pass in, so `ctx.app[key]` raises `KeyError` for a resource that the parent's `cleanup_ctx` creates. Read it as `ctx.request.config_dict[key]`: aiohttp looks the key up in the MCP sub-application first, then in its parents. The PyPI tool above, in an existing application:

```python
from collections.abc import AsyncIterator

import aiohttp
from aiohttp import web

from aiohttp_mcp import AiohttpMCP, Context, setup_mcp_subapp

mcp = AiohttpMCP()
http_session = web.AppKey("http_session", aiohttp.ClientSession)


async def http_client(app: web.Application) -> AsyncIterator[None]:
    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=10)) as session:
        app[http_session] = session
        yield


@mcp.tool()
async def latest_version(package: str, ctx: Context) -> str:
    """Return the latest version of a package on PyPI."""
    session = ctx.request.config_dict[http_session]
    async with session.get(f"https://pypi.org/pypi/{package}/json") as response:
        response.raise_for_status()
        data = await response.json()
    return str(data["info"]["version"])


app = web.Application()
app.cleanup_ctx.append(http_client)
setup_mcp_subapp(app, mcp, prefix="/mcp")
web.run_app(app)
```

### More Examples

For more examples, check the [examples](https://github.com/kulapard/aiohttp-mcp/tree/master/examples) directory.

## Reference

### No Sessions

The server keeps no state between requests, at every protocol version: it serves each `POST` on its own, never sends an `Mcp-Session-Id` header and ignores one a client sends. Any instance of a load-balanced or multi-instance deployment can serve any request (for upgrades, see [Protocol 2026-07-28](#protocol-2026-07-28)). Notifications a tool sends while it runs, such as `ctx.info()` and `ctx.report_progress()`, reach the client on the SSE stream of that tool's request.

### HTTP Methods

`GET` and `DELETE` from an allowed origin (see [Allowed Origins](#allowed-origins)) get `405 Method Not Allowed` with `Allow: POST`: there is no standalone `GET` stream for messages outside a request, no session for `DELETE` to end, and no stream to resume with `Last-Event-ID`. MCP 2026-07-28 removes all three, and 2025-11-25 lets a server leave them out. Applications upgrading from 0.7.x: see [Upgrading from 0.7.x](#upgrading-from-07x).

### Allowed Origins

The server checks the `Origin` header of every request before anything else, as MCP's Streamable HTTP transport requires against DNS rebinding: a web page that rebinds its own domain to `127.0.0.1` could otherwise call a server on your machine. A request whose `Origin` is not allowed gets `403 Forbidden` with a JSON-RPC error without an `id`. A request without `Origin`, as non-browser clients such as the official `mcp` client send it, always passes.

`allowed_origins`, on `build_mcp_app()`, `setup_mcp_subapp()` and `AppBuilder`, decides which origins pass:

| Value | Allowed origins |
|---|---|
| `None` (default) | `http` or `https` on `localhost`, `127.0.0.1` and `[::1]`, any port |
| a list | exactly those origins, such as `["https://app.example.com"]` |
| a list with `"*"` | any origin, for a server whose proxy already checks it |

A browser app on another domain, or served by the same application, must be listed: its pages send `Origin` on a `POST`, and the server does not accept an origin because it equals the `Host` header, since under DNS rebinding both name the attacker's domain. Write each origin as the browser sends it, `scheme://host` with a port only when it is not the default, in lowercase and with no trailing slash: the list is matched exactly. Pass a list or tuple, not a single string, which raises `TypeError`. `Origin: null`, which sandboxed pages and `file://` documents send, passes only with `"*"`: any web page can send it from a sandboxed frame, so listing `"null"` does not allow it. A request with more than one `Origin` header gets 403, since an origin is one value (RFC 6454, section 7.3).

```python
app = build_mcp_app(mcp, path="/mcp", allowed_origins=["https://app.example.com"])
```

The check does not add CORS headers. A browser app on another origin needs the application to set `Access-Control-Allow-Origin` and to answer the CORS preflight `OPTIONS` itself, for example in a middleware: the MCP handler answers `OPTIONS` from an allowed origin with `405 Method Not Allowed`.

### Protocol 2026-07-28

The server serves MCP 2026-07-28 next to the legacy versions 2025-11-25, 2025-06-18 and 2025-03-26, and answers each request at the version it names in its `MCP-Protocol-Version` header, or at 2025-03-26 if it names none; `initialize` answers at the legacy version it agrees on. A 2026-07-28 client sends no `initialize`: each request carries its protocol version and client capabilities in `params._meta`. The server answers `server/discover` with the versions it supports, and `subscriptions/listen` (see [Subscriptions](#subscriptions)). At protocol 2026-07-28 a method the server does not implement gets `404 Not Found` with a JSON-RPC `-32601` error, in both modes (see [Response Modes](#response-modes)). Some features are not served yet, each tracked in an open issue: notifications on subscriptions ([#189](https://github.com/kulapard/aiohttp-mcp/issues/189)), elicitation through `input_required` ([#190](https://github.com/kulapard/aiohttp-mcp/issues/190)), `x-mcp-header` tool parameters ([#191](https://github.com/kulapard/aiohttp-mcp/issues/191)), setting `ttlMs` and `cacheScope` ([#192](https://github.com/kulapard/aiohttp-mcp/issues/192)), argument completion ([#193](https://github.com/kulapard/aiohttp-mcp/issues/193)) and pagination of list results ([#194](https://github.com/kulapard/aiohttp-mcp/issues/194)).

The official `mcp` client in its default `auto` mode asks the server for `server/discover` and, when it answers, uses 2026-07-28 for the whole connection. This affects deployments in five ways:

- **Upgrades:** replace every instance of a multi-instance deployment at once. During a rolling upgrade, a client that reached an upgraded instance first fails on the instances still running an earlier release, which reject 2026-07-28. After a rollback, connected clients fail until they reconnect. Clients created with `mode="legacy"` are not affected.
- **Cancellation:** a 2026-07-28 client cancels a request by closing its response stream, for example when its read timeout expires, and the server cancels the tool (see [Cancellation](#cancellation)).
- **Request headers:** a 2026-07-28 request names its method in `Mcp-Method`, and `tools/call`, `prompts/get` and `resources/read` also name the tool, prompt or resource URI in `Mcp-Name`, so that a gateway can route on them. The server refuses a request whose headers are missing, repeated, not plain ASCII or different from the body with `400 Bad Request` and `-32020` (`HeaderMismatch`), after decoding a Base64-encoded `Mcp-Name`. The official client sends both; a hand-written client must too. A proxy that routes on these headers should do so only for 2026-07-28 requests, which the server checks; a request with more than one `MCP-Protocol-Version` header gets 400 with `-32022` at every version. A tool parameter marked with `x-mcp-header` (for example `Field(json_schema_extra={"x-mcp-header": "Region"})`) raises `InvalidSignature` (`aiohttp_mcp.protocol.func_metadata`) at registration: the server cannot check the `Mcp-Param-{Name}` header yet ([#191](https://github.com/kulapard/aiohttp-mcp/issues/191)).
- **Long resource URIs:** the client copies the URI of `resources/read` into the `Mcp-Name` header, and aiohttp rejects a header longer than 8190 bytes with `400 Bad Request`. A non-ASCII URI is Base64-encoded and reaches the limit at about 6 KB. To raise it, pass `max_field_size` to `web.AppRunner(app, max_field_size=32768)`, or to `web.run_app` on aiohttp 3.13.1 and later. Under the Gunicorn worker, which takes neither, create the application yourself as `web.Application(handler_args={"max_field_size": 32768})` and add MCP with `setup_mcp_subapp()`. A reverse proxy in front may have its own header limit.
- **Log messages:** a 2026-07-28 request gets the messages of `ctx.log()`, `ctx.info()` and the other log methods only if it names a level in `params._meta` (`io.modelcontextprotocol/logLevel`), and then only those at that level or above, on the SSE stream of that request: with `json_response=True` the server sends no log messages. The official client sends none by default, so `ctx.info()` reaches it only when it is created with `Client(url, log_level="info")` (or another level). A level that is not one of `debug`, `info`, `notice`, `warning`, `error`, `critical`, `alert`, `emergency` gets `400 Bad Request` with `-32602`. Legacy versions apply no level filter, and `logging/setLevel` answers an empty result but changes nothing, since no state outlives a request. At every version a notification sent while the response is being prepared, such as a log message from an `on_response_prepare` hook or from a task it starts, is dropped. 2026-07-28 deprecates Logging; the library keeps it while the spec does.

### Cancellation

At 2026-07-28 a client cancels a request by closing its response stream, and the server must treat that as cancellation (MCP 2026-07-28, Streamable HTTP, Cancellation). The server checks once a second whether the client of a 2026-07-28 request is still connected, in SSE and JSON modes, and cancels the request once it is gone: the tool gets `asyncio.CancelledError` at its next `await`, and the client gets nothing more for that request. Work that must finish anyway goes into `asyncio.shield()`:

```python
import asyncio

background_tasks: set[asyncio.Task[str]] = set()


@mcp.tool()
async def place_order(item: str) -> str:
    # save_order stands for your own coroutine that stores the order and returns its id
    save = asyncio.create_task(save_order(item))
    # asyncio keeps only a weak reference to a task: keep it until it ends
    background_tasks.add(save)
    save.add_done_callback(background_tasks.discard)
    # Saved even if the client cancels: only the tool's wait for it is cancelled
    order_id = await asyncio.shield(save)
    return f"Order {order_id} placed"
```

A sync tool (`def` instead of `async def`) cannot be interrupted: it runs in the event loop until it returns, and its result is dropped.

A request at a legacy version (2025-11-25, 2025-06-18, 2025-03-26) runs to completion after its client disconnects, since those revisions say a disconnect is not a cancellation; what it sends after the disconnect is dropped. Both hold under aiohttp's `handler_cancellation=True`, which cancels the handler when the client disconnects: a 2026-07-28 request is cancelled with it, a legacy one runs on. Any other cancel of the handler, such as a timeout in the application's middleware, cancels the request at every version; one that comes less than a second after the client has gone is taken for the disconnect.

See [Shutdown](#shutdown) for the requests a shutdown cancels.

A client is gone once its connection is closed, by either side's FIN or RST: a client that half-closes its side and keeps reading counts as gone too. One that vanishes without closing it, such as when its network drops, is noticed only when the operating system reports the connection lost: once an SSE stream is open its pings make that happen sooner; before that, and in JSON mode, nothing is written until the response, and only TCP keepalive ends the connection.

### Subscriptions

A 2026-07-28 client can open a subscription with `subscriptions/listen`. The server supports no notification type yet ([#189](https://github.com/kulapard/aiohttp-mcp/issues/189)), so it acknowledges every subscription with an empty `notifications` filter and sends nothing more on it. The stream is always SSE, also with `json_response=True`, and stays open until the client closes it, which cancels it as any 2026-07-28 request: the server notices the close within about a second. When the application shuts down, each subscription gets its completion result and its stream closes, so shutdown does not wait for them; the server sends no `notifications/cancelled` for it, which the 2026-07-28 schema confines to stdio. See [Shutdown](#shutdown) for what sets this up.

### Shutdown

A shutdown cancels every request still running, at every version: aiohttp cancels the handlers whose clients are still connected, and the application's clean-up then cancels the requests routed through it that ran on after their client had gone, before the application's own `on_cleanup` and `cleanup_ctx` run, so a tool never uses a resource they have closed. Clean-up waits until every cancelled tool has stopped, without a time limit: a tool whose clean-up awaits holds back the application's clean-up until it ends.

`AppBuilder.end_requests_on_shutdown(app)` sets this up together with the end of the subscriptions (see [Subscriptions](#subscriptions)), and ends only the subscriptions and requests routed through `app`; `build_mcp_app()`, `setup_mcp_subapp()`, `AppBuilder.build()` and `AppBuilder.setup_routes()` call it. An application that routes to `AppBuilder.streamable_http_handler` from its own handler calls it itself, before the application starts ([`examples/server_custom.py`](https://github.com/kulapard/aiohttp-mcp/blob/master/examples/server_custom.py), and [Authentication](#authentication) for the whole application around this snippet):

```python
app_builder = AppBuilder(mcp=mcp, path="/mcp")
app.router.add_route("*", "/mcp", authenticated_handler)  # calls app_builder.streamable_http_handler
app_builder.end_requests_on_shutdown(app)
```

Without it, its subscriptions get no completion result and hold shutdown for twice aiohttp's shutdown timeout (120 seconds at the default 60), until aiohttp cancels them. A subscription whose handler is still awaiting something before the subscription starts when shutdown starts, such as an async middleware, misses the hook the same way.

A sub-application cleans up after its parent's `cleanup_ctx`, so one added by hand with `app.add_subapp(prefix, build_mcp_app(mcp, is_subapp=True))` cancels its requests only after the parent's resources have closed: use `setup_mcp_subapp()`, or build it with an `AppBuilder` and call `app_builder.end_requests_on_shutdown(parent)`.

### Batches

A client of protocol 2025-03-26 (see [Protocol 2026-07-28](#protocol-2026-07-28) for which clients that is) may post a JSON-RPC batch: a JSON array of requests and notifications. A batch carries at most 100 elements (`MAXIMUM_BATCH_SIZE` in `aiohttp_mcp.admission`); a larger one gets `400 Bad Request` and runs nothing. The requests run concurrently. In SSE mode each response, and each request's notifications, goes out as its own event on one stream, which ends after the last response; with `json_response=True` the client gets one JSON array of the responses, in request order, once the last request has finished. Each request is cancelled as a single 2025-03-26 request is (see [Cancellation](#cancellation) and [Shutdown](#shutdown)): a client that disconnects does not cancel it, shutdown does. Later protocol versions allow only a single message, so a batch at any of them gets `400 Bad Request`.

## Upgrading from 0.7.x

1.0 implements MCP itself instead of delegating to FastMCP, and serves without sessions. An application that needs sessions stays on 0.7.x, which gets security fixes only, for six months after 1.0.0. What an application changes, in short; [CHANGELOG.md](https://github.com/kulapard/aiohttp-mcp/blob/master/CHANGELOG.md) has every change:

- **Sessions:** stateful mode is removed, with no deprecation period. Drop `stateless` from `build_mcp_app()`, `setup_mcp_subapp()` and `AppBuilder`, and `event_store` from `AiohttpMCP`, and stop importing `EventStore`; the 1.0 release candidates' `session_idle_timeout` and `InMemoryEventStore` are gone too. Passing them raises `TypeError`, importing them `ImportError`. In 0.7.x the Streamable HTTP transport was stateful unless given `stateless=True`, so an application that chose it without that argument loses its sessions as well: no `Mcp-Session-Id`, no `GET` stream, no `DELETE` and no `Last-Event-ID` (see [No Sessions](#no-sessions) and [HTTP Methods](#http-methods)).
- **Transport:** Streamable HTTP is the only transport: `transport_mode`, `TransportMode`, `AppBuilder.sse_handler` and `AppBuilder.message_handler` are gone. 0.7.x served the HTTP+SSE transport by default (`TransportMode.SSE`), so an application that took the default now serves Streamable HTTP at the same path, and its clients must use Streamable HTTP.
- **Context:** `ctx.request_context` is gone. Read the aiohttp request as `ctx.request` instead of `ctx.request_context.request`, and shared state as `ctx.app["x"]`, set up in `app.cleanup_ctx`, instead of `ctx.request_context.lifespan_context.x` from the removed `lifespan` (see [Context Access](#context-access)). With `setup_mcp_subapp()`, read what the parent application sets up as `ctx.request.config_dict["x"]` (see [Resources of a Parent Application](#resources-of-a-parent-application)). A tool that still reads `ctx.request_context` fails when it is called, not when the application starts. `Context` takes no type parameters.
- **API:** `build_mcp_app()` and `setup_mcp_subapp()` take the `AiohttpMCP` as `mcp=` instead of `mcp_registry=`. `AiohttpMCP` no longer takes `log_level`, and takes only `name`, `instructions` and `debug` positionally: pass `warn_on_duplicate_resources`, `warn_on_duplicate_tools` and `warn_on_duplicate_prompts` by keyword, since a call with four or more positional arguments raises `TypeError`. `mcp.tool()` and `mcp.add_tool()` no longer take `meta` or `structured_output`: a tool's `outputSchema` follows its return annotation (see [Structured Return Types](#structured-return-types)). The `aiohttp_mcp.types` module is gone: import `Context` and the models from `aiohttp_mcp`, or from `aiohttp_mcp.protocol.models`. `AiohttpMCP.call_tool()` returns a dict with `content` and, for a tool with an output schema, `structuredContent`. `AiohttpMCP.completion()` and `AiohttpMCP.custom_route()` are gone, and `add_resource(fn, uri, **kwargs)` and `add_prompt(fn, **kwargs)` take the function instead of a FastMCP object.
- **Browser clients:** a request whose `Origin` is not `http` or `https` on `localhost`, `127.0.0.1` or `[::1]` gets `403 Forbidden` unless `allowed_origins` lists it (see [Allowed Origins](#allowed-origins)).
- **Custom handlers:** an application that routes to `AppBuilder.streamable_http_handler` from its own handler calls `app_builder.end_requests_on_shutdown(app)` (see [Shutdown](#shutdown)).
- **2026-07-28 clients:** the official `mcp` client uses 2026-07-28 by default. Replace every instance of a multi-instance deployment at once, and create the client with a `log_level` to get `ctx.info()` and the other log messages (see [Protocol 2026-07-28](#protocol-2026-07-28)). Work that must finish goes into `asyncio.shield()` (see [Cancellation](#cancellation)).
- **Responses:** in SSE mode a request that sends no notification and answers within 15 s, such as `tools/list`, gets `Content-Type: application/json` instead of an SSE stream with one event (see [Response Modes](#response-modes)). At legacy versions a tool that returns a scalar or a list no longer sends `structuredContent` wrapped as `{"result": ...}`, as FastMCP did: a client that read it parses the text instead. That text is one block with the JSON of the value, where FastMCP sent one block per item of a list, and a value that does not match the return annotation is a tool error (see [Structured Return Types](#structured-return-types)).
- **Errors:** a tool that raises an exception such as `ValueError("...")` as feedback to the model must raise `ToolError("...")` instead: the client no longer gets the text of any other exception, from a tool, a resource or a prompt (see [Errors](#errors)).
- **Registration:** a positional-only parameter, a tool's `*args` or `**kwargs`, a callable without a signature, a resource whose function and URI do not match and an annotation that does not resolve in the module of its function, such as `-> list["Missing"]` or `Box["Payload"]` for a generic pydantic model, and one the library does not support, such as a `TypeVar` or a `Callable`, now raise `InvalidSignature` at registration (see [Callable Forms](#callable-forms)).
- **Arguments:** a parameter without an annotation receives a string such as `"[1]"` as sent, not parsed as JSON. Annotate it, as `list[int]` or `Any`, to get the parsed value (see [JSON Strings as Arguments](#json-strings-as-arguments)).
- **Requirements:** lift a pin below the lower bounds in [Requirements](#requirements); `pydantic`'s is the one 0.7.x already needed through `mcp`. `mcp` and `anyio` are no longer installed with aiohttp-mcp: install them yourself if your code imports them.

## Requirements

- Python 3.11 or higher
- aiohttp >= 3.11.0, < 4.0.0
- aiohttp-sse >= 3.0, < 4.0.0
- pydantic >= 2.11.0, < 3.0.0

## Development

### Setup Development Environment

1. Clone the repository:

```bash
git clone https://github.com/kulapard/aiohttp-mcp.git
cd aiohttp-mcp
```

2. Install the development dependencies and the git hook that runs the pre-commit hooks on every commit:

```bash
make install
```

It creates the project's `.venv` itself. The hook runs from the `.venv` of the checkout, so run `make install` in each worktree. Run commands with `uv run`, as the commands below and the Makefile do, without activating it.

### Running Tests

```bash
uv run pytest
```

### Checking the CRAP Score

```bash
make crap
```

Runs the tests, then fails if a function of `aiohttp_mcp/` has a CRAP score of 8 or more: complexity² · (1 − coverage)³ + complexity, per function. CI runs the same check on every supported Python version.

### Checking the Tests with Mutants

CI runs `make mutation` on pull requests; you do not need to run it before you push. It changes one thing at a time in the functions of `aiohttp_mcp/` that differ from `origin/master`, and fails if the tests do not notice a change. On master CI runs `make mutation-all`, which covers every function of the package.

If the check names mutants, run those and look at the change of each:

```bash
uv run mutmut run <mutant>...
uv run mutmut show <mutant>
```

### Linting

```bash
make lint
```

It runs the pre-commit hooks (ruff, codespell and the file checks) and ty. Every commit must pass it.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request. Set up the environment as [Development](#development) describes, and run the tests and `make lint` before you commit.

## License

This project is licensed under the MIT License - see the [LICENSE](https://github.com/kulapard/aiohttp-mcp/blob/master/LICENSE) file for details.
