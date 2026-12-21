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

Implements the MCP protocol natively — no heavy SDK dependencies. Only 3 runtime dependencies: `aiohttp`, `aiohttp-sse`, `pydantic`.

## Features

- Native MCP protocol implementation: 2026-07-28 and the legacy versions 2025-11-25, 2025-06-18 and 2025-03-26, each request served at the version its `MCP-Protocol-Version` header names, or at 2025-03-26 without one (see [Protocol 2026-07-28](#protocol-2026-07-28))
- Streamable HTTP transport, with SSE streaming or JSON responses
- Easy integration with aiohttp web applications
- Tool, Resource, and Prompt support with decorator-based registration
- Shared state via `ctx.app` and per-request data via `ctx.request`
- No sessions: any instance of a multi-instance deployment can serve any request
- `Origin` check against DNS rebinding, configured with `allowed_origins`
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

### Server Name and Version

`name` and `version`, the version of your server rather than of the MCP protocol, identify your server to clients:

```python
mcp = AiohttpMCP(name="weather", version="2.1.0")
```

Clients get them as `serverInfo`: in the `initialize` result, and in the `_meta` of every result served at 2026-07-28, `server/discover` included (`io.modelcontextprotocol/serverInfo`). Without them the server reports `aiohttp-mcp` and `1.0.0`. A `version` that is not a string raises `pydantic.ValidationError` when `AiohttpMCP` is created. The value is self-reported, meant for display, logging and debugging: clients should not change their behavior or base security decisions on it (2026-07-28, Schema, `ResultMetaObject`).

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

### No Sessions

The server keeps no state between requests, at every protocol version: it serves each `POST` on its own, never sends an `Mcp-Session-Id` header and ignores one a client sends. Any instance of a load-balanced or multi-instance deployment can serve any request (but upgrade all instances at once: see [Protocol 2026-07-28](#protocol-2026-07-28)). Notifications a tool sends while it runs, such as `ctx.info()` and `ctx.report_progress()`, reach the client on the SSE stream of that tool's request.

In SSE mode (the default) a response waits for the request's first message. A result or an error goes out as one JSON object; a notification opens the SSE stream, which then carries the request's notifications and its result; a tool that sends nothing for 15 s gets the stream opened then, so that pings keep the connection alive. MCP clients accept either content type. At protocol 2026-07-28 a method the server does not implement gets `404 Not Found` with a JSON-RPC `-32601` error, in both modes.

A client of protocol 2025-03-26, one that sends no `MCP-Protocol-Version` header or `2025-03-26`, may post a JSON-RPC batch: a JSON array of requests and notifications. A batch carries at most 100 elements (`MAXIMUM_BATCH_SIZE` in `aiohttp_mcp.admission`); a larger one gets `400 Bad Request` and runs nothing. The requests run concurrently. In SSE mode each response, and each request's notifications, goes out as its own event on one stream, which ends after the last response; with `json_response=True` the client gets one JSON array of the responses, in request order, once the last request has finished. Each request is cancelled as a single 2025-03-26 request is (see [Cancellation](#cancellation)): a client that disconnects does not cancel it, shutdown does. Later protocol versions allow only a single message, so a batch at any of them gets `400 Bad Request`.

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

The server serves MCP 2026-07-28 next to the legacy versions 2025-11-25, 2025-06-18 and 2025-03-26, and answers each request at the version it names in its `MCP-Protocol-Version` header, or at 2025-03-26 if it names none; `initialize` answers at the legacy version it agrees on. A 2026-07-28 client sends no `initialize`: each request carries its protocol version and client capabilities in `params._meta`. The server answers `server/discover` with the versions it supports, and `subscriptions/listen` (see [Subscriptions](#subscriptions)). Some features are not served yet, each tracked in an open issue: notifications on subscriptions ([#189](https://github.com/kulapard/aiohttp-mcp/issues/189)), elicitation through `input_required` ([#190](https://github.com/kulapard/aiohttp-mcp/issues/190)), `x-mcp-header` tool parameters ([#191](https://github.com/kulapard/aiohttp-mcp/issues/191)), setting `ttlMs` and `cacheScope` ([#192](https://github.com/kulapard/aiohttp-mcp/issues/192)), argument completion ([#193](https://github.com/kulapard/aiohttp-mcp/issues/193)) and pagination of list results ([#194](https://github.com/kulapard/aiohttp-mcp/issues/194)).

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

A shutdown cancels every request still running, at every version: aiohttp cancels the handlers whose clients are still connected, and the application's clean-up then cancels the requests routed through it that ran on after their client had gone, before the application's own `on_cleanup` and `cleanup_ctx` run, so a tool never uses a resource they have closed. Clean-up waits until every cancelled tool has stopped, without a time limit: a tool whose clean-up awaits holds back the application's clean-up until it ends. `build_mcp_app()`, `setup_mcp_subapp()` and `AppBuilder.build()` set this up; an application that routes to `AppBuilder.streamable_http_handler` from its own handler calls `app_builder.end_requests_on_shutdown(app)` itself, before the application starts (`examples/server_custom.py`); it also ends the application's subscriptions (see [Subscriptions](#subscriptions)). A sub-application cleans up after its parent's `cleanup_ctx`, so one added by hand with `app.add_subapp(prefix, build_mcp_app(mcp, is_subapp=True))` cancels its requests only after the parent's resources have closed: use `setup_mcp_subapp()`, or build it with an `AppBuilder` and call `app_builder.end_requests_on_shutdown(parent)`.

A client is gone once its connection is closed, by either side's FIN or RST: a client that half-closes its side and keeps reading counts as gone too. One that vanishes without closing it, such as when its network drops, is noticed only when the operating system reports the connection lost: once an SSE stream is open its pings make that happen sooner; before that, and in JSON mode, nothing is written until the response, and only TCP keepalive ends the connection.

### Subscriptions

A 2026-07-28 client can open a subscription with `subscriptions/listen`. The server supports no notification type yet ([#189](https://github.com/kulapard/aiohttp-mcp/issues/189)), so it acknowledges every subscription with an empty `notifications` filter and sends nothing more on it. The stream is always SSE, also with `json_response=True`, and stays open until the client closes it, which cancels it as any 2026-07-28 request: the server notices the close within about a second. When the application shuts down, each subscription gets its completion result and its stream closes, so shutdown does not wait for them; the server sends no `notifications/cancelled` for it, which the 2026-07-28 schema confines to stdio. `AppBuilder.end_requests_on_shutdown(app)` sets this up together with the cancel of the requests still running at clean-up (see [Cancellation](#cancellation)), and ends only the subscriptions and requests routed through `app`; `build_mcp_app()`, `setup_mcp_subapp()` and `AppBuilder.setup_routes()` call it. An application that routes to `AppBuilder.streamable_http_handler` from its own handler calls it itself:

```python
app_builder = AppBuilder(mcp=mcp, path="/mcp")
app.router.add_route("*", "/mcp", authenticated_handler)  # calls app_builder.streamable_http_handler
app_builder.end_requests_on_shutdown(app)
```

Without it, its subscriptions get no completion result and hold shutdown for twice aiohttp's shutdown timeout (120 seconds at the default 60), until aiohttp cancels them. A subscription whose handler is still awaiting something before the subscription starts when shutdown starts, such as an async middleware, misses the hook the same way.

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
- `ctx.app` — aiohttp `Application` for shared state (`ctx.app["db_pool"]`)
- `ctx.request_id` — JSON-RPC request ID
- `ctx.protocol_version` — MCP protocol version the request is served at
- `await ctx.log(level, msg)` / `info(msg)` / `debug()` / `warning()` / `error()` — send log to client; `log()` takes any of the eight log levels (`debug` to `emergency`) and raises `ValueError` for another; at 2026-07-28 only at or above the level the request names in `params._meta`, and nothing if it names none (see [Protocol 2026-07-28](#protocol-2026-07-28))
- `await ctx.report_progress(progress, total)` — report progress; a no-op unless the request gave a `progressToken` in `params._meta`
- `await ctx.read_resource(uri)` — read a registered resource

**Shared state via `ctx.app`:**

```python
from collections.abc import AsyncIterator

from aiohttp import web

from aiohttp_mcp import AiohttpMCP, build_mcp_app, get_current_context

mcp = AiohttpMCP()


@mcp.tool()
async def secure_query(sql: str) -> str:
    """Run a database query with auth validation."""
    ctx = get_current_context()
    db_pool = ctx.app["db_pool"]
    return await db_pool.query(sql)


async def startup(app: web.Application) -> AsyncIterator[None]:
    app["db_pool"] = await create_db_pool()
    yield
    await app["db_pool"].close()


app = build_mcp_app(mcp, path="/mcp")
app.cleanup_ctx.append(startup)
```

### Resource Composition

Tools can read registered resources during execution via `ctx.read_resource(uri)`, avoiding logic duplication:

```python
from aiohttp_mcp import AiohttpMCP, get_current_context

mcp = AiohttpMCP()


@mcp.resource("config://{service}")
async def get_config(service: str) -> str:
    """Service configuration exposed as a resource."""
    return load_config(service)


@mcp.tool()
async def deploy(service: str) -> str:
    """Deploy a service using its registered config."""
    ctx = get_current_context()
    config = await ctx.read_resource(f"config://{service}")
    return f"Deployed {service} with {config}"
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
async def create_user(data: UserData) -> UserResult:
    """Create a new user."""
    # Input: dataclass validated from dict/JSON automatically
    # Output: BaseModel serialized to JSON, outputSchema auto-generated
    return UserResult(id="123", name=data.name, email=data.email)
```

Without an `outputSchema`, a tool's value becomes text as before: a `str` as is, a `dict` or model as JSON, a `list` as one block per item. `outputSchema` comes from the JSON Schema of the return annotation, and which tools get one depends on the protocol version a client uses:

- **2025-06-18 and 2025-11-25:** only a schema with `type: "object"` at the root, as these versions require: `BaseModel`, `dataclass`, `TypedDict`, `dict[str, ...]`. Scalars, lists, `Optional[...]` and recursive models (their schema root is a `$ref`) get none. 2025-03-26 has no `outputSchema`.
- **2026-07-28:** any return type, since this version allows any JSON value as `structuredContent`: `int`, `list[str]`, `int | None`, recursive models and the object types above. A tool declared `-> int | None` that returns `None` sends `"structuredContent": null`.

At every version, `str`, `bytes`, `None` and `Any` get no schema, since `structuredContent` would only repeat the text. Content blocks (`TextContent`, `ImageContent`, `AudioContent`, `EmbeddedResource`, `ResourceLink`) get none either, alone or in a list, `Sequence`, `Iterable` or union (also through a type alias). A block, or a `list` of blocks, goes to `content` unchanged, so an image reaches the client as an image. The exception is a `ResourceLink` sent to a 2025-03-26 client, which includes a client that names no protocol version: that revision has no `resource_link` block, so the link goes out in its place as a text block `<name>: <uri>`, in `tools/call` and `prompts/get` alike. Another iterable of blocks, such as a tuple, becomes its text as before. A tool with a schema returns the value as `structuredContent` and its serialized JSON as the one text block (`["a","b"]` for a `list[str]`, `"hi"` with quotes for a `str | None`, where a client without the schema gets one block per item and `hi`), and a return value that does not match the schema is reported as a tool error. That includes a float that is NaN or infinite, which JSON cannot carry, with one limit: under a serializer without a return type (`field_serializer`, `PlainSerializer`, `WrapSerializer`, a wrap `model_serializer`) pydantic writes it as `null` before the server sees it, and `null` goes out against `"type": "number"`. Give the serializer a return type (`-> float`) to get the tool error.

`structuredContent` is checked against the return type when the value is converted, and an instance of a model or dataclass is sent as it is: pydantic does not validate it again. A model changed after construction, such as `x.n = -1` for `n: int = Field(gt=0)`, goes out with the value that breaks the constraint, and so does a stdlib dataclass built with such a value, which nothing validates. `model_config = ConfigDict(validate_assignment=True)` makes such an assignment raise inside the tool, and the call becomes a tool error. It covers assignment to that model's own fields only: not `model_construct()`, `model_copy(update=...)`, a change inside a list or dict field, or a nested model without the setting.

`mcp.list_tools(version=...)` and `mcp.call_tool(name, arguments, version=...)` show what a client at a given protocol version gets: the tools with that version's `outputSchema`, and a `CallToolResult` dict with `content` and, when the tool sends it, `structuredContent`. Without a version they return what they did before.

### Callable Forms

A tool, resource or prompt can be any callable whose parameters a client can pass by name: a function or `async def`, a lambda, a bound method, a `staticmethod` or `classmethod`, a `functools.partial`, an instance with a `__call__` (sync or `async def`), a class, or a wrapper made with `functools.wraps`. Whatever it returns that is awaitable, such as the coroutine of a sync wrapper around an `async def`, is awaited before its value is sent, and so is an awaitable the awaited value is in turn.

Registration raises `InvalidSignature` (`aiohttp_mcp.protocol.func_metadata`), with the tool name, resource URI or prompt name and the reason, for a callable that would fail or send something wrong on every call, so the decorator fails when its module is imported:

- **A generator or async generator function**, also as a bound method, a `functools.partial`, a `functools.partialmethod` or a `__call__`: return a list instead of yielding values. A `functools.wraps` wrapper that returns a generator cannot be told apart from one that returns a list, and is not refused.
- **A positional-only parameter** (`def f(x, /)`), also in built-ins such as `abs`: a client passes every argument by name. Drop the `/`, or wrap the built-in in a function with named parameters.
- **`*args` or `**kwargs` in a tool**, which its input schema cannot describe, as in a decorator's `def wrapper(*args, **kwargs)`: name the parameters, or apply `functools.wraps(fn)` to the wrapper so that the tool gets the signature of `fn`. A resource or prompt may take them: `*args` stays empty, a resource template's URI parameters fill `**kwargs`, and a prompt with `**kwargs` takes any argument.
- **A callable without a signature**, such as `int`.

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

### More Examples

For more examples, check the [examples](examples) directory.

## Upgrading from 0.7.x

1.0 implements MCP itself instead of delegating to FastMCP, and serves without sessions. An application that needs sessions stays on 0.7.x, which gets security fixes only, for six months after 1.0.0. What an application changes, in short; [CHANGELOG.md](CHANGELOG.md) has every change:

- **Sessions:** stateful mode is removed, with no deprecation period. Drop `stateless` from `build_mcp_app()`, `setup_mcp_subapp()` and `AppBuilder`, and `event_store` from `AiohttpMCP`, and stop importing `EventStore`; the 1.0 release candidates' `session_idle_timeout` and `InMemoryEventStore` are gone too. Passing them raises `TypeError`, importing them `ImportError`. In 0.7.x the Streamable HTTP transport was stateful unless given `stateless=True`, so an application that chose it without that argument loses its sessions as well: no `Mcp-Session-Id`, no `GET` stream, no `DELETE` and no `Last-Event-ID` (see [No Sessions](#no-sessions)).
- **Transport:** Streamable HTTP is the only transport: `transport_mode`, `TransportMode`, `AppBuilder.sse_handler` and `AppBuilder.message_handler` are gone. 0.7.x served the HTTP+SSE transport by default (`TransportMode.SSE`), so an application that took the default now serves Streamable HTTP at the same path, and its clients must use Streamable HTTP.
- **Context:** `ctx.request_context` is gone. Read the aiohttp request as `ctx.request` instead of `ctx.request_context.request`, and shared state as `ctx.app["x"]`, set up in `app.cleanup_ctx`, instead of `ctx.request_context.lifespan_context.x` from the removed `lifespan` (see [Context Access](#context-access)). A tool that still reads `ctx.request_context` fails when it is called, not when the application starts. `Context` takes no type parameters.
- **API:** `build_mcp_app()` and `setup_mcp_subapp()` take the `AiohttpMCP` as `mcp=` instead of `mcp_registry=`. `AiohttpMCP` no longer takes `log_level`, and takes only `name`, `instructions` and `debug` positionally: pass `warn_on_duplicate_resources`, `warn_on_duplicate_tools` and `warn_on_duplicate_prompts` by keyword, since a call with four or more positional arguments raises `TypeError`. `mcp.tool()` and `mcp.add_tool()` no longer take `meta` or `structured_output`: a tool's `outputSchema` follows its return annotation (see [Structured Return Types](#structured-return-types)). The `aiohttp_mcp.types` module is gone: import `Context` and the models from `aiohttp_mcp`, or from `aiohttp_mcp.protocol.models`. `AiohttpMCP.completion()` and `AiohttpMCP.custom_route()` are gone, and `add_resource(fn, uri, **kwargs)` and `add_prompt(fn, **kwargs)` take the function instead of a FastMCP object.
- **Browser clients:** a request whose `Origin` is not `http` or `https` on `localhost`, `127.0.0.1` or `[::1]` gets `403 Forbidden` unless `allowed_origins` lists it; a request without `Origin` passes (see [Allowed Origins](#allowed-origins)).
- **Custom handlers:** an application that routes to `AppBuilder.streamable_http_handler` from its own handler calls `app_builder.end_requests_on_shutdown(app)` (see [Cancellation](#cancellation)).
- **2026-07-28 clients:** the official `mcp` client uses 2026-07-28 by default. Replace every instance of a multi-instance deployment at once, and create the client with a `log_level` to get `ctx.info()` and the other log messages. Such a client cancels a request by closing its stream, for example on its read timeout, and the tool then gets `asyncio.CancelledError`: work that must finish goes into `asyncio.shield()` (see [Cancellation](#cancellation) and [Protocol 2026-07-28](#protocol-2026-07-28)).
- **Responses:** in SSE mode a request that sends no notification and answers within 15 s, such as `tools/list`, gets `Content-Type: application/json` instead of an SSE stream with one event; MCP clients accept both. At legacy versions a tool that returns a scalar or a list no longer sends `structuredContent` wrapped as `{"result": ...}`, as FastMCP did: a client that read it parses the text instead.
- **Registration:** a tool, resource or prompt that is a generator function or has a positional-only parameter, and a tool with `*args` or `**kwargs`, now raises `InvalidSignature` when it is registered. Each failed on every call, or sent its generator object as text (see [Callable Forms](#callable-forms)).
- **Requirements:** Python 3.11 or later, `aiohttp` 3.11.0 or later and `aiohttp-sse` 3.x: lift a pin below them. `pydantic` stays at 2.11.0 or later, which 0.7.x already needed through `mcp`. `mcp` and `anyio` are no longer installed with aiohttp-mcp: install them yourself if your code imports them.

## Development

### Setup Development Environment

1. Clone the repository:

```bash
git clone https://github.com/kulapard/aiohttp-mcp.git
cd aiohttp-mcp
```

2. Create and activate a virtual environment:

```bash
uv venv
source .venv/bin/activate  # On Windows: .venv\Scripts\activate
```

3. Install development dependencies:

```bash
uv sync --all-extras
```

### Running Tests

```bash
uv run pytest
```

### Checking the CRAP Score

```bash
make crap
```

Runs the tests, then fails if a function of `aiohttp_mcp/` has a CRAP score of 20 or more: complexity² · (1 − coverage)³ + complexity, per function. CI runs the same check on every supported Python version.

## Requirements

- Python 3.11 or higher
- aiohttp >= 3.11.0, < 4.0.0
- aiohttp-sse >= 3.0, < 4.0.0
- pydantic >= 2.11.0, < 3.0.0

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
