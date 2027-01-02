# Context and Shared Resources

Examples that do not create their own `mcp` register on the `AiohttpMCP` of the [Quick Start](../README.md#quick-start) and use its imports.

## Context Access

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
- `await ctx.log(level, msg)` / `info(msg)` / `debug()` / `warning()` / `error()` — send log to client; `log()` takes any of the eight log levels (`debug` to `emergency`) and raises `ValueError` for another; for the messages a 2026-07-28 request gets, see [Protocol 2026-07-28](protocol.md#protocol-2026-07-28)
- `await ctx.report_progress(progress, total)` — report progress; a no-op unless the request gave a `progressToken` in `params._meta`
- `await ctx.read_resource(uri)` — read a registered resource

`ctx.request` and `ctx.app` raise `RuntimeError` outside of an HTTP request, such as in a tool that a test calls with `mcp.call_tool()`.

## Tools with Shared Resources

A tool that uses a database, an HTTP client or another resource gets it from the application whose router serves the MCP path, such as one from `build_mcp_app()` or the one in [Authentication](http.md#authentication): create it once in `app.cleanup_ctx`, store it under a `web.AppKey`, and read it as `ctx.app[...]` with that key. Under `setup_mcp_subapp()` the resource belongs to the parent application and is read another way: see [Resources of a Parent Application](#resources-of-a-parent-application). For the order in which a shutdown cancels tools and closes resources, see [Shutdown](http.md#shutdown). [`examples/server_context.py`](../examples/server_context.py) sets up a stand-in database pool, API client and configuration in `cleanup_ctx` and reads them in tools.

State that must outlive a call goes into that store, keyed by the identity that authentication verified for the request, such as the user that `authenticated_handler` records: the server keeps nothing between requests (see [No Sessions](http.md#no-sessions)). Never key it by a header the client chooses, such as `X-User-ID`: any client can set it to any user. A write that must finish even when the client cancels the request goes under `asyncio.shield()` (see [Cancellation](protocol.md#cancellation)).

A database tool that writes and reads the notes of the user that [Authentication](http.md#authentication) verified. It goes into that example, which defines `mcp` and `app`, before its `web.run_app(app)`. `create_db_pool()` and the pool's `execute()`, `fetch()` and `close()` stand for your database driver's API, and the `notes` table, with `user_id` and `text` columns, for your schema:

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

### Resources of a Parent Application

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
