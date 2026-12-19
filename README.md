# aiohttp-mcp

![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/kulapard/aiohttp-mcp/ci.yml?branch=master)
[![codecov](https://codecov.io/gh/kulapard/aiohttp-mcp/graph/badge.svg?token=BW3WBM8OVF)](https://codecov.io/gh/kulapard/aiohttp-mcp)
[![pre-commit.ci status](https://results.pre-commit.ci/badge/github/kulapard/aiohttp-mcp/master.svg)](https://results.pre-commit.ci/latest/github/kulapard/aiohttp-mcp/master)
[![PyPI - Version](https://img.shields.io/pypi/v/aiohttp-mcp?color=blue&label=pypi%20package)](https://pypi.org/project/aiohttp-mcp)
[![PyPI Downloads](https://static.pepy.tech/badge/aiohttp-mcp)](https://pepy.tech/projects/aiohttp-mcp)
![PyPI - Python Version](https://img.shields.io/pypi/pyversions/aiohttp-mcp)
![GitHub License](https://img.shields.io/github/license/kulapard/aiohttp-mcp?style=flat&color=blue)
---

Tools for building [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) servers on top of [aiohttp](https://docs.aiohttp.org/).

Implements the MCP protocol natively — no heavy SDK dependencies. Only 3 runtime dependencies: `aiohttp`, `aiohttp-sse`, `pydantic`.

## Features

- Native MCP protocol implementation (supports specs 2025-11-25, 2025-06-18, 2025-03-26, and 2026-07-28 in stateless mode: `server/discover` and requests without `initialize`; the rest of 2026-07-28 is tracked in [#104](https://github.com/kulapard/aiohttp-mcp/issues/104))
- Streamable HTTP transport with SSE streaming
- Easy integration with aiohttp web applications
- Tool, Resource, and Prompt support with decorator-based registration
- Shared state via `ctx.app` and per-request data via `ctx.request`
- Stateless by default, with optional stateful mode for server push and resumability
- Event store support for resumability
- Async-first design with full type hints
- JSON response mode for non-streaming deployments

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

### Stateful Mode & Resumability

By default, the server runs in **stateless mode** — each request creates a fresh transport, making it safe for load-balanced and multi-instance deployments (upgrade all instances at once: see [Protocol 2026-07-28](#protocol-2026-07-28)). Tool notifications (`ctx.info()`) work inline via SSE POST responses.

For single-instance deployments that need server-initiated push (via GET SSE stream) or SSE resumability, enable **stateful mode**. Session state and events are stored in-process memory — this is not suitable for multi-instance deployments without sticky sessions.

```python
from aiohttp_mcp import AiohttpMCP, InMemoryEventStore, build_mcp_app

# Stateful with resumability (single instance only)
# If client disconnects, it can reconnect with Last-Event-ID to replay missed events
mcp = AiohttpMCP(event_store=InMemoryEventStore())
app = build_mcp_app(mcp, path="/mcp", stateless=False)
```

> **Note:** `InMemoryEventStore` is in-process only. For multi-instance stateful deployments, implement a custom `EventStore` backed by shared storage (e.g., Redis) and use sticky sessions.

`InMemoryEventStore` keeps at most `max_events` events (default `10_000`) across all sessions and evicts the oldest first; a resume from an evicted event gets `400 Bad Request`. Size it to cover the events a client may miss while disconnected: `InMemoryEventStore(max_events=50_000)`.

A stateful session ends when the client sends `DELETE`, when the server stops, or after `session_idle_timeout` seconds (default `1800`) with no request in flight, so clients that vanish without `DELETE` do not keep their sessions in memory. Pass another value to `build_mcp_app()`, `setup_mcp_subapp()` or `AppBuilder`, or `None` to keep sessions until `DELETE`: `build_mcp_app(mcp, stateless=False, session_idle_timeout=600)`. A request being served or an open `GET` stream keeps the session alive, so a connected official `mcp` client, which holds a `GET` stream, never times out; a tool still running after its client dropped the response stream does not. An expired session's ID gets `404 Not Found`: the official client then raises `MCPError: Session terminated`, and a new client starts a new session; a tool that was still running finishes, but its result can no longer be resumed. Set the timeout longer than the time a client may take to reconnect. Stateless mode ignores it.

A resume with an unknown `Last-Event-ID` gets `400 Bad Request`, and an event store error gets `500 Internal Server Error`. A custom `EventStore.replay_events_after` must return the stream ID for any known event ID, even when nothing follows it, and `None` only for an unknown one. Stream IDs passed to the store are scoped by session: a session cannot replay another session's events, and a `Last-Event-ID` from another session gets `400`.

> **Note:** MCP spec [2026-07-28](https://modelcontextprotocol.io/specification/2026-07-28/changelog) removes sessions, SSE resumability and the `Last-Event-ID` header, so stateful mode serves only earlier protocol versions: see [Protocol 2026-07-28](#protocol-2026-07-28). `event_store` and `InMemoryEventStore` will go away once those versions are no longer supported.

### Protocol 2026-07-28

Only stateless mode serves 2026-07-28. A stateful server refuses it with `400 Bad Request` and a `-32022` error that lists the versions it does serve: 2025-11-25, 2025-06-18 and 2025-03-26. The official `mcp` client in its default `auto` mode then falls back to `initialize` and gets a session. A client that speaks only 2026-07-28, or is pinned to it, needs a stateless server.

The official `mcp` client in its default `auto` mode asks a stateless server for `server/discover` and, when it answers, uses 2026-07-28 for the whole connection. This affects deployments in three ways:

- **Upgrades:** replace every instance of a multi-instance deployment at once. During a rolling upgrade, a client that reached an upgraded instance first fails on the instances still running an earlier release, which reject 2026-07-28. After a rollback, connected clients fail until they reconnect. Clients created with `mode="legacy"` are not affected.
- **Cancellation:** a 2026-07-28 client cancels a request by closing its SSE stream, for example when its read timeout expires. The server then sends nothing more for that request, but the tool still runs to completion: the server cannot cancel a running tool yet.
- **Long resource URIs:** the client copies the URI of `resources/read` into the `Mcp-Name` header, and aiohttp rejects a header longer than 8190 bytes with `400 Bad Request`. A non-ASCII URI is Base64-encoded and reaches the limit at about 6 KB. To raise it, pass `max_field_size` to `web.AppRunner(app, max_field_size=32768)`, or to `web.run_app` on aiohttp 3.13.1 and later. Under the Gunicorn worker, which takes neither, create the application yourself as `web.Application(handler_args={"max_field_size": 32768})` and add MCP with `setup_mcp_subapp()`. A reverse proxy in front may have its own header limit.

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
- `await ctx.info(msg)` / `debug()` / `warning()` / `error()` — send log to client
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

At every version, `str`, `bytes`, `None` and `Any` get no schema, since `structuredContent` would only repeat the text. Content blocks (`TextContent`, `ImageContent`, `AudioContent`, `EmbeddedResource`, `ResourceLink`) get none either, alone or in a list, `Sequence`, `Iterable` or union (also through a type alias). A block, or a `list` of blocks, goes to `content` unchanged, so an image reaches the client as an image. The exception is a `ResourceLink` sent to a 2025-03-26 client, which includes a client that names no protocol version: that revision has no `resource_link` block, so the link goes out in its place as a text block `<name>: <uri>`, in `tools/call` and `prompts/get` alike. Another iterable of blocks, such as a tuple, becomes its text as before. A tool with a schema returns the value as `structuredContent` and its serialized JSON as the one text block (`["a","b"]` for a `list[str]`, `"hi"` with quotes for a `str | None`, where a client without the schema gets one block per item and `hi`), and a return value that does not match the schema is reported as a tool error.

`mcp.list_tools(version=...)` and `mcp.call_tool(name, arguments, version=...)` show what the server sends at a given protocol version: the tools with that version's `outputSchema`, and a `CallToolResult` dict with `content` and, when the tool sends it, `structuredContent`. Without a version they return what they did before. A `ResourceLink` stays a block in what they return; only the response to a 2025-03-26 client carries it as text.

### Client Example

Here's how to create a client that interacts with the MCP server using the `mcp` client library:

```python
import asyncio

from mcp import Client


async def main():
    # Connect to the MCP server (requires mcp >= 2.0)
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

## Requirements

- Python 3.11 or higher
- aiohttp >= 3.9.0, < 4.0.0
- aiohttp-sse >= 3.0, < 4.0.0
- pydantic >= 2.0.0, < 3.0.0

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request.
