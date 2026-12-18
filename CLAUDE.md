# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Development Commands

- **Run tests**: `uv run pytest` (with coverage reporting configured)
- **Lint code**: `make lint` (runs pre-commit hooks, mypy, and ty)
- **Type checking**: `uv run mypy .`
- **Build package**: `uv build`
- **Clean artifacts**: `make clean`
- **Install dependencies**: `uv sync --all-extras`

**Before every commit**, run `make lint` to ensure code passes ruff and mypy strict checks. Do not commit code that fails linting.

## Architecture Overview

This is a Python library (requires Python 3.11+) that provides Model Context Protocol (MCP) server functionality built on top of aiohttp. It implements the MCP protocol natively without depending on the `mcp` SDK at runtime.

### Runtime Dependencies

Only 3 runtime dependencies: `aiohttp` (>= 3.11.0), `aiohttp-sse` (>= 3.0), `pydantic` (>= 2.11.0)

### Key Components

- **AiohttpMCP** (`aiohttp_mcp/core.py`): Main class providing decorators for registering tools, resources, and prompts. Uses a native `Registry` and `MCPServer` internally.
- **AppBuilder** (`aiohttp_mcp/app.py`): Builds aiohttp applications with MCP server capabilities (Streamable HTTP transport), supporting both standalone apps and sub-applications.
- **Native Protocol Layer** (`aiohttp_mcp/protocol/`): Complete MCP protocol implementation:
  - `models.py` — MCP Pydantic models (JSON-RPC, Tool, Resource, Prompt, Content types) targeting MCP spec 2025-11-25, plus the 2026-07-28 `DiscoverResult` and `CACHEABLE_METHODS`
  - `versions.py` — Per-version response models for backward compatibility (2025-03-26, 2025-06-18); older clients get responses with only the fields their spec version defines
  - `server.py` — `MCPServer` JSON-RPC dispatch engine (handles initialize, server/discover, ping, tools/*, resources/*, prompts/*) with version-aware serialization
  - `registry.py` — Tool/Resource/Prompt registration, execution, and URI template matching
  - `func_metadata.py` — Function introspection for generating JSON Schema from type hints via pydantic
  - `context.py` — Context system with `contextvars` propagation for request/lifespan context
  - `streams.py` — asyncio.Queue-based memory streams (replacing anyio)
  - `messages.py` — SessionMessage, EventMessage, EventStore types
- **Admission** (`aiohttp_mcp/admission.py`): `admit(request, supported_versions)` decides, before the server handles a request and before any response starts, whether to serve it and at which served version (`Admitted`) or to refuse it with an HTTP status and a JSON-RPC error (`Refused`). POST: Accept, Content-Type, size, parse, version, `params._meta`; GET: Accept, version; DELETE: version. Some answers come before it: from `StreamableHTTPSessionManager`, 405 for GET in stateless mode and 404 for an unknown or expired session ID; from the transport, 405 for other HTTP methods and for DELETE without a session, and 404 for a terminated session. The transport checks the session ID after it. Admission reads HTTP; nothing in `protocol/` does: `MCPServer` gets the served version in `ServerMessageMetadata.served_version`
- **StreamableHTTPServerTransport** (`aiohttp_mcp/streamable_http.py`): Streamable HTTP transport with SSE streaming, session management, and resumability
- **StreamableHTTPSessionManager** (`aiohttp_mcp/streamable_http_manager.py`): Session orchestrator supporting stateful and stateless modes
- **Discovery utilities** (`aiohttp_mcp/utils/discover.py`): Module discovery for finding decorated MCP functions

### Integration Patterns

The library supports two main integration patterns:
1. **Standalone MCP server**: Using `build_mcp_app()` to create a complete aiohttp application
2. **Sub-application**: Using `setup_mcp_subapp()` to integrate MCP functionality into existing aiohttp applications

### Transport

The library uses **Streamable HTTP** transport (MCP spec 2025-11-25):
- GET/POST/DELETE endpoints for full session lifecycle
- SSE streaming for server-to-client messages
- Supports both stateless (default) and stateful operation modes
- Event store support for resumability (stateful mode)
- JSON response mode for request-response patterns

**Stateless vs Stateful:**
- **Stateless (default):** Each request creates a fresh transport. Safe for load-balanced and multi-instance deployments, but upgrade all instances at once: a client that `server/discover` moved to 2026-07-28 fails on an instance running an earlier release. Tool notifications (`ctx.info()`) work inline via SSE POST responses. No server-initiated push or event replay: a standalone SSE `GET` returns 405. `event_store` is ignored. The response shape follows the `MCP-Protocol-Version` header of each request.
- **Stateful (`stateless=False`):** Serves legacy versions only (`docs/adr/0001-stateful-mode-serves-legacy-versions-only.md`): a 2026-07-28 request gets 400 with `-32022`. Sessions persist in memory on a single process until `DELETE`, shutdown, or `session_idle_timeout` seconds with no request in flight (default 1800 s, `None` disables; an open `GET` stream counts as a request in flight). Enables server-initiated notifications via GET SSE stream and event replay/resumability via `event_store`. **Not suitable for multi-instance deployments** — session state and event store are in-process only. Requires sticky sessions behind a load balancer.

**Event Store and Resumability:**

The `event_store` parameter enables SSE resumability in stateful mode. When a client's SSE connection drops, it can reconnect with `Last-Event-ID` header and the server replays missed events. The built-in `InMemoryEventStore` stores events in a Python dict — it only works within a single process. It keeps at most `max_events` events (default 10 000) across all sessions and evicts the oldest first; a resume from an evicted event gets 400. For multi-instance stateful deployments, you would need a custom `EventStore` implementation backed by shared storage (e.g., Redis) plus sticky sessions. In stateless mode, `event_store` is always set to `None` regardless of what is passed. `EventStore.replay_events_after` returns the stream ID for any known event ID and `None` only for an unknown one: the server answers an unknown `Last-Event-ID` with 400 and an event store error with 500. One store serves all sessions of a process; the transport prefixes stream IDs with the session ID, so a replay never crosses sessions and another session's `Last-Event-ID` gets 400. MCP spec 2026-07-28 removes SSE resumability and `Last-Event-ID`: `event_store` serves only 2025-xx clients and goes away with them.

**Usage:**
```python
from aiohttp_mcp import AiohttpMCP, InMemoryEventStore, build_mcp_app

mcp = AiohttpMCP()

# Default (stateless) — safe for multi-instance deployments
app = build_mcp_app(mcp, path="/mcp")

# Stateful mode with resumability (single instance only)
mcp = AiohttpMCP(event_store=InMemoryEventStore())
app = build_mcp_app(mcp, path="/mcp", stateless=False)

# JSON response mode (instead of SSE streaming)
app = build_mcp_app(mcp, path="/mcp", json_response=True)
```

## Context Access

There are 3 ways to access the MCP request context inside tools:

### 1. Module function

Call `get_current_context()` — no extra parameters needed on the tool function:

```python
from aiohttp_mcp import get_current_context


@mcp.tool()
async def my_tool(query: str) -> str:
    ctx = get_current_context()
    user = ctx.request.headers.get("X-User-ID")
    await ctx.info(f"Query from {user}: {query}")
    return f"Result for {user}"
```

### 2. Instance method

Call `mcp.get_context()` on the AiohttpMCP instance (requires access to `mcp`):

```python
@mcp.tool()
async def my_tool(query: str) -> str:
    ctx = mcp.get_context()
    user = ctx.request.headers.get("X-User-ID")
    return f"Result for {user}"
```

### 3. Explicit parameter

Declare `ctx: Context` as a parameter — it's auto-injected and excluded from the tool's input schema:

```python
from aiohttp_mcp import Context


@mcp.tool()
async def my_tool(query: str, ctx: Context) -> str:
    user = ctx.request.headers.get("X-User-ID")
    return f"Result for {user}"
```

### Context capabilities

All approaches give access to the same `Context` object:

- `ctx.request_id` — JSON-RPC request ID
- `ctx.protocol_version` — MCP protocol version the request is served at
- `ctx.app` — aiohttp `Application` for shared state (`ctx.app["db_pool"]`)
- `ctx.request` — aiohttp `Request` (headers, cookies, IP)
- `await ctx.info(msg)` / `debug()` / `warning()` / `error()` — send log to client
- `await ctx.report_progress(progress, total)` — report progress to client; a no-op unless the request gave a `progressToken` in `params._meta`
- `await ctx.read_resource(uri)` — read a registered resource

### Resource Composition (Tool → Resource)

`ctx.read_resource(uri)` lets a tool read a registered resource during execution. This avoids duplicating resource logic inside tools — instead, tools call back into the registry using the same URI that clients use via `resources/read`.

```python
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

**Why not just call the function directly?** Because resource functions may be registered dynamically, discovered at import time, or live in separate modules. `read_resource` decouples tools from resource implementations — tools only need the URI, not a reference to the function. It also supports URI template matching (e.g., `config://{service}`), which plain function calls cannot leverage.

**Note:** `read_resource` is only available inside a server request. Calling it outside raises `RuntimeError`.

## Context Patterns

### Shared State via `ctx.app`

Store shared resources (database pools, API clients, config) on the aiohttp Application using `app.cleanup_ctx` for lifecycle management:

```python
from collections.abc import AsyncIterator
from aiohttp import web
from aiohttp_mcp import AiohttpMCP, build_mcp_app, get_current_context

mcp = AiohttpMCP()


@mcp.tool()
async def query_db(sql: str) -> str:
    ctx = get_current_context()
    db_pool = ctx.app["db_pool"]
    return await db_pool.query(sql)


async def startup(app: web.Application) -> AsyncIterator[None]:
    app["db_pool"] = await create_db_pool("postgresql://localhost/mydb")
    yield
    await app["db_pool"].close()


app = build_mcp_app(mcp, path="/mcp")
app.cleanup_ctx.append(startup)
```

### Request Context (Per-Request Data)

Access HTTP request data (headers, auth, cookies, client IP) in tools via the `Context` parameter:

```python
@mcp.tool()
async def secure_operation(data: str, ctx: Context) -> str:
    # Access the aiohttp Request object
    request = ctx.request

    if not request:
        return "No request context"

    # Access headers (auth tokens, identity, etc.)
    auth_token = request.headers.get("Authorization", "")
    user_id = request.headers.get("X-User-ID", "anonymous")
    api_key = request.headers.get("X-API-Key", "")

    # Access cookies
    session = request.cookies.get("session")

    # Access client IP
    client_ip = request.remote

    # Use auth info in your logic
    if not auth_token.startswith("Bearer "):
        return "Authentication required"

    return f"Processing for user {user_id} from {client_ip}"
```

**Available from `ctx.request`:**
- Headers: `request.headers.get("Header-Name")`
- Cookies: `request.cookies.get("cookie_name")`
- Client IP: `request.remote`
- Query params: `request.query`
- Path, method, URL: `request.path`, `request.method`, `request.url`

**Authentication Middleware Pattern:**

For enforcing authentication before MCP processing:

```python
from aiohttp_mcp import AppBuilder

mcp = AiohttpMCP()
app_builder = AppBuilder(mcp=mcp, path="/mcp")


async def authenticated_handler(request):
    # Validate auth before processing
    if not is_valid_token(request.headers.get("Authorization", "")):
        return web.Response(text="Unauthorized", status=401)

    # Pass to MCP handler
    return await app_builder.streamable_http_handler(request)
```

See `examples/server_context.py` for a complete example showing shared state via `ctx.app` and per-request context together.

## Examples

- `examples/server.py` - Basic MCP server with simple tools
- `examples/server_auth.py` - Authentication patterns and request context access
- `examples/server_context.py` - Shared app state and request context usage
- `examples/server_custom.py` - Custom handlers and advanced patterns

## Testing

- Tests are located in the `tests/` directory
- Uses pytest-asyncio with `asyncio_mode = "auto"` (configured in pyproject.toml)
- Coverage reporting configured for branch coverage
- Test utilities are in `tests/utils.py`
- Admission rules are tested in-process through `admit` in `tests/test_admission.py`, one table row per rule on a real `web.Request`; add a rule there as a row, not as a transport test. Transport and HTTP tests keep one test per kind of decision (admitted, refused before parse, refused after parse) to check the wiring
- Run individual test files: `uv run pytest tests/test_<module>.py`
- The CI job `test-floors` runs the suite on Python 3.11 with the lowest `aiohttp`, `aiohttp-sse` and `pydantic` that `pyproject.toml` allows (`uv pip compile --resolution lowest-direct`), leaving out `mcp` and `tests/test_mcp_client_interop.py`. A change that needs a newer release raises that lower bound. Reproduce it in a separate venv with `uv pip`, as the job does: `uv sync` and a plain `uv run` resolve the dev group, and its `mcp` lifts pydantic above the floor
- `mcp` package (>= 2.3) is a dev dependency used only as a client: `tests/test_mcp_client_interop.py` drives the server with `mcp.Client` over real HTTP, and `examples/client.py` uses it
- The server speaks the handshake-era revisions (2025-11-25, 2025-06-18, 2025-03-26) and 2026-07-28 without the initialize handshake (issue #93): a 2026-07-28 request carries its protocol version and client capabilities in `params._meta`, admission (`admit` in `aiohttp_mcp/admission.py`) checks them against the `MCP-Protocol-Version` header before the response starts (HTTP 400 with `-32602` for a missing field, `-32020` for a mismatch; an unsupported header gets `-32022`), and each result carries `resultType: "complete"` (#95) and has `serverInfo` in its `_meta`. Results of `CACHEABLE_METHODS` also carry `ttlMs: 0` and `cacheScope: "private"`, not yet configurable (#96). An unknown resource in `resources/read` answers `-32602` at 2026-07-28 and `-32002` at 2025-xx (#126). `initialize` negotiates only 2025-xx versions. The versions an application serves depend on its mode: `StreamableHTTPSessionManager` passes the list to each transport, and `admit` uses it for the check and for `data.supported`. Stateful mode lists only the legacy versions, so a 2026-07-28 request gets 400 with `-32022` and no `Mcp-Session-Id` header, even with the ID of a live session (#99). `server/discover` (#94) answers only at 2026-07-28 (`-32601` at 2025-xx) and advertises no `listChanged`/`subscribe` until `subscriptions/listen` exists (#98). The official client in `auto` mode stays on 2026-07-28 against a stateless server; in stateful mode its probe gets `-32022` and it falls back to `initialize`. A client that closes a request's SSE stream (a 2026-07-28 client does so to cancel) gets nothing more for it, but the request runs to completion: on `ConnectionResetError` `_handle_post_request` unregisters the request stream and returns, and nothing cancels a running tool. The tool's later notifications are dropped: in stateless mode by `_send_notification`, since the transport is terminated, and in stateful mode by `message_router` after it stores them in the event store. In stateful mode a `Last-Event-ID` resume that arrives after that failed write follows the request live; one that arrives before it replays the stored events and ends. Disconnect tests run on `web.AppRunner` defaults, since `TestServer` cancels the handler and hides this path. At 2026-07-28 the client copies a resource URI into `Mcp-Name`, so URIs over aiohttp's `max_field_size` (8190 bytes) need it raised (README). At 2026-07-28 any return type except `str`, `bytes`, `None`, `Any` and content blocks (alone or in a list, `Sequence`, `Iterable` or union) gets an `outputSchema` and returns `structuredContent`, with its serialized JSON as the one text block; legacy versions keep object-root schemas only (#101). `Registry.list_tools(version)` and `Registry.call_tool_result(name, arguments, version)` make that choice per version, and `AiohttpMCP.list_tools`/`call_tool` take the same optional `version`. Other 2026-07-28 features (`Mcp-Method`/`Mcp-Name` headers, subscriptions, no `ping`, per-request log level) are separate issues (#96-#100, #102, #104)

## Documentation Policy

When making meaningful code changes (new features, API changes, bug fixes, dependency changes, removed/added modules), you **must** update the relevant documentation in the same commit or PR:

- **`CHANGELOG.md`** — Add an entry under `[Unreleased]` describing the change
- **`README.md`** — Update if the change affects public API, usage examples, installation, or requirements
- **`docs/`** — Update any relevant design documents if architecture changes
- **`CLAUDE.md`** — Update if the change affects development workflow, architecture, or project conventions

Do not defer documentation to a follow-up task. Code and docs ship together.

## Agent skills

### Issue tracker

Issues and specs live in GitHub Issues for `kulapard/aiohttp-mcp`, via the `gh` CLI. See `docs/agents/issue-tracker.md`.

### Triage labels

The five default labels: `needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`. See `docs/agents/triage-labels.md`.

### Domain docs

Single-context: `GLOSSARY.md` and `docs/adr/` at the repo root. See `docs/agents/domain.md`.
