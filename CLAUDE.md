# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Development Commands

- **Run tests**: `uv run pytest` (with coverage reporting configured)
- **Lint code**: `make lint` (runs pre-commit hooks, mypy, and ty)
- **Check CRAP score**: `make crap` runs the tests, then `make crap-check`, which writes `coverage.json` from the last run's `.coverage` and runs `uv run scripts/crap.py coverage.json`: every function of `aiohttp_mcp/` must score below 8 (#219, #220), so `C901` caps complexity at 7 (`lint.mccabe.max-complexity`). CRAP is complexity² · (1 − coverage)³ + complexity, with the complexity ruff's `C901` counts and coverage.py's `percent_covered` (lines and branches) of the function, matched on file and `def` line both ways: a function missing from either side fails the check. It needs coverage.py 7.17.3 or later (dev group), the first to keep both of a property's getter and setter. CI runs `make crap-check` in each leg of `test`, so every Python version must pass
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
  - `models.py` — MCP Pydantic models (JSON-RPC, Tool, Resource, Prompt, Content types) targeting MCP spec 2025-11-25, plus the 2026-07-28 `DiscoverResult` and `CACHEABLE_METHODS`, and `VERSION_RULES`: the one table from served version to the behaviour that changes with it (`_meta` required, the `Mcp-Method`/`Mcp-Name` check, `server/discover`, `subscriptions/listen`, `ping`, the 2026-07-28 result fields, the unknown-resource code, structured output, the per-request log level, the HTTP status of an error code, cancellation on disconnect, whether a POST may be a batch, whether a `resource_link` block exists). Admission, `StreamableHTTPEndpoint`, `MCPServer` and the registry read it; add a version-dependent behaviour there as a field, not as a version check. The fields each version's entities carry stay in `versions.py` (`_VERSION_MODELS`, `dump_for_version`)
  - `versions.py` — Per-version response models for backward compatibility (2025-03-26, 2025-06-18); older clients get responses with only the fields their spec version defines
  - `server.py` — `MCPServer` JSON-RPC dispatch engine (handles initialize, server/discover, ping, logging/setLevel, tools/*, resources/*, prompts/*) with version-aware serialization. `handle_request(request, served_version, http_request=..., send_notification=..., method_found=...)` handles one request and returns its response or error, sending the request's notifications to `send_notification` on the way. `open_subscription(request, served_version)` accepts a 2026-07-28 `subscriptions/listen` as a `Subscription` (its acknowledgement and completion result), refuses it with `-32602`, or returns None for any other request; `StreamableHTTPEndpoint` calls it before `handle_request`. `initialize` and legacy `logging/setLevel` are answered at once; for every other method `_dispatch` finds the handler (`_handler`, gated by `VERSION_RULES`), calls `method_found` and then runs it, so the endpoint learns that the response cannot be `-32601` without a second list (ADR 0002)
  - `registry.py` — Tool/Resource/Prompt registration, execution, and URI template matching. Registration starts with `resolved_signature` (`func_metadata.py`), and refuses with `InvalidSignature` a callable that cannot work (#226: `_check_callable` for positional-only parameters and a tool's `*args`/`**kwargs`, `_check_uri_parameters` for a resource whose function signature and URI do not match), all on the resolved signature; `_build_output_adapter` refuses a return type whose own annotations name an undefined type (`PydanticUndefinedAnnotation` from the public `TypeAdapter.rebuild()`, #217) and leaves any other type pydantic cannot build without `outputSchema`; a call awaits whatever awaitable the callable returns and lists a generator (`call_awaiting` in `func_metadata.py`), so nothing depends on `inspect.iscoroutinefunction`
  - `func_metadata.py` — Function introspection for generating JSON Schema from type hints via pydantic. `resolved_signature(fn, label)` is the first step of every registration (#217, ADR 0004): `inspect.signature(fn, eval_str=True)` (a callable it cannot read has no signature), then each annotation's strings evaluated with `get_type_hints` in the globals of the tool module (GLOSSARY.md, `_signature_owner`) and the function's PEP 695 type parameters, then rule 3's allowlist on each type position (`_unsupported`, `_supported`; `_type_arguments` gives the positions inside one, a `NewType`'s supertype included): a class, `None`, `Any`, a generic of a class, a union, `Annotated`, `Literal`, a type alias or its parametrization, a `NewType`; anything else (a string left over, with the fixes; a `TypeVar`, its bound unread; `Callable`; `Self`, `LiteralString`, `Never`) is refused without looking into it. It imports `typing_extensions`, undeclared, for its `TypeAliasType`: every pydantic release allowed requires it. `_check_callable`, `_check_uri_parameters`, `find_context_kwarg`, `func_metadata` and `_build_output_adapter` take its signature and read no annotation themselves. `func_metadata` refuses a parameter type whose own annotations name an undefined type (`model_rebuild()`). No private pydantic API and no frames: pydantic gets resolved types only, and still looks up the fields of a class in its module, then in the locals of the function that builds the adapter or model (known limit, #239)
  - `context.py` — Context system with `contextvars` propagation for the request context
- **Admission** (`aiohttp_mcp/admission.py`): `admit(request, supported_versions)` decides, before the server handles a POST and before any response starts, whether to serve it and at which served version (`Admitted`) or to refuse it with an HTTP status and a JSON-RPC error (`Refused`). It checks Accept, Content-Type, size, parse, request id (a message with an `id` that is not a string or integer: 400 with `-32600`, no id in the error), version (more than one `MCP-Protocol-Version` header: 400 with `-32022`), `params._meta` (at 2026-07-28 also its log level: one that is not a log level gets 400 with `-32602`) and, for a request served at a version whose `VERSION_RULES` entry has `standard_headers`, `Mcp-Method` and `Mcp-Name` (#183), in that order. A JSON array is a batch (#195), which only a version whose `VERSION_RULES` entry has `batches` serves (2025-03-26; elsewhere 400 with `-32600`, no id): after the version it refuses an empty array, one over `MAXIMUM_BATCH_SIZE` (100) elements before building any model, or one that mixes responses with requests or notifications (400, `-32600`, no id), and returns `AdmittedBatch`, whose `elements` are the requests in order, each a `JSONRPCRequest` or the `JSONRPCError` that answers an element refused alone (an invalid message or id, checked on the element as sent before the models fill in defaults: `jsonrpc` exactly `"2.0"`, no `params: null`, not both `result` and `error`, no `method` with either: `-32600` without id; `initialize`: `-32600` with its id; `_meta`: its own code with its id); notifications and responses are left out, so no elements means 202. Only a POST reaches it: `StreamableHTTPEndpoint` answers every other HTTP method with 405 and `Allow: POST`. Admission reads HTTP; nothing in `protocol/` does: `MCPServer.handle_request` gets the served version as an argument
- **Origin check** (`aiohttp_mcp/origin.py`): `OriginCheck` decides from the `Origin` header whether a request passes, against `allowed_origins` of `build_mcp_app()`, `setup_mcp_subapp()` and `AppBuilder` (issue #184): `None` allows `http`/`https` on `localhost`, `127.0.0.1` and `[::1]`, any port; a list allows exactly its origins except `null`, or any with `"*"`; no `Origin` always passes, and more than one `Origin` header gets 403. `AppBuilder.streamable_http_handler` runs it first, before the 405 for other methods and before admission, and answers 403 with a JSON-RPC error without an id. It stays out of `StreamableHTTPEndpoint`
- **StreamableHTTPEndpoint** (`aiohttp_mcp/streamable_http_endpoint.py`): The MCP endpoint, the one handler of each HTTP request (#178): 405 for every method but POST, then `admit`, then 202 for a notification or a response, a subscription for `subscriptions/listen` at 2026-07-28 (`_listen`, always answered by `respond`), else `MCPServer.handle_request` answered as JSON or by `respond`; an `AdmittedBatch` goes to `_handle_batch`: 202 without elements, else its requests run concurrently in `run_all` (`gather` with `return_exceptions=True`, which awaits all even when one fails or the handler is cancelled), answered by `json_batch_response` or `respond_batch`. It runs `handle_request`, of a single request or of each request of a batch, in a task of its own (`_handle_until_disconnect`, in `_running`), so that it can cancel a 2026-07-28 request when the client disconnects and let a legacy one run on when aiohttp cancels the handler (#180); `_running` keeps each task with the applications its request was routed through (`request.match_info.apps`), and `_subscriptions` the end event of each open subscription the same way. `AppBuilder.end_requests_on_shutdown(app)` is the one public call for an application's shutdown (`setup_routes` and `setup_mcp_subapp` call it; an application with its own handler calls it itself): it appends `end_subscriptions(app)` to `app.on_shutdown`, which ends the subscriptions routed through `app` with their completion results before aiohttp waits for the handlers, and puts `cancel_requests(app)` first in `app.on_cleanup`, which cancels the requests routed through `app` still running. A subscription is a request like any other: a disconnect cancels it. The only other task this library starts, started by `respond` or `respond_batch`, opens the SSE stream on the first message or when the timer fires, and is awaited before the handler returns. It keeps no sessions (ADR 0003): `_running` and `_subscriptions` hold only what is still running
- **Streamable HTTP responses** (`aiohttp_mcp/streamable_http.py`): `error_response`, `json_response`, `json_batch_response` (a batch's responses as one JSON array in request order, 200; a response that cannot be serialized becomes `-32603` with its id in its place), `response_status` (200, or the status `VERSION_RULES[...].error_statuses` ties to the error code: at 2026-07-28 404 for `-32601` and 400 for `-32021`, which nothing returns until elicitation, #190), and `respond`, which holds the response until the request's first message (#179, ADR 0002): the response or an error goes out as JSON with its status; a notification, or nothing within aiohttp-sse's ping interval (`EventSourceResponse.DEFAULT_PING_INTERVAL`, 15 s, read at call time so tests shorten it) once `method_found` has been called, opens the SSE stream, which then carries the notifications and the response, each as a `message` event without an event ID. Writes, the wait for the opening included, are serialized by a lock, under which a notification checks again that the response is not yet decided, so nothing follows the response; a notification sent while the stream opens (from an `on_response_prepare` hook or a task it starts, which inherit the `_preparing` context variable) is dropped, and once a write fails (`_gone`) the response is not written; `close` stops accepting messages on every exit of the handler, a cancelled one included, and stops the pings even if cancelled while the stream opens. A response that cannot be serialized gets 500 with `-32603` before the stream opens, or a `-32603` error as its last event after. `respond_batch` answers a batch's requests on one stream the same way, except that the first message of any request, a response included, opens the stream: each response is its own event, a request's notifications stop at its own response (an `asyncio.Event` per request) while the others' go on, the stream ends after the last response, and the timer starts once, at the first `method_found`. Once the handler's task is being cancelled (`_handler_cancelling`, a middleware deadline say) nothing opens the stream, neither the timer nor a write, so the cancellation's response is the only one; it compares `Task.cancelling()` with the count the task had when the response began, since a middleware may leave a cancel it took (a `TaskGroup` that handled a child's failure does on Python 3.11), and only then does `close` let aiohttp-sse's `wait()` re-raise its pings' cancel; a batch request that ends cancelled though the endpoint did not cancel its task (`_handle_element`: not in `_cancelled`) gets `-32603` with its id
- **Discovery utilities** (`aiohttp_mcp/utils/discover.py`): Module discovery for finding decorated MCP functions

### Integration Patterns

The library supports two main integration patterns:
1. **Standalone MCP server**: Using `build_mcp_app()` to create a complete aiohttp application
2. **Sub-application**: Using `setup_mcp_subapp()` to integrate MCP functionality into existing aiohttp applications

### Transport

Streamable HTTP is the only transport, at every supported version (2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26):
- One MCP endpoint, served by `StreamableHTTPEndpoint`. The Origin check runs first (403 for an origin not in `allowed_origins`); then every HTTP method but POST, GET and DELETE included, gets 405 with `Allow: POST`
- SSE mode (the default): the response waits for the request's first message (ADR 0002). A result or an error goes out as JSON; a notification, or 15 s without a message, opens the SSE stream, which carries the request's notifications and then its response
- JSON mode (`json_response=True`): the response alone, as JSON; the request's notifications are dropped. A 2026-07-28 `subscriptions/listen` is an SSE stream in both modes, open until the client closes it or the application shuts down

**No sessions** (`docs/adr/0003-serve-without-sessions.md`, #177): the server keeps no state between requests, at every version, so any instance of a load-balanced or multi-instance deployment can serve any request. Upgrade all instances at once, though: a client that `server/discover` moved to 2026-07-28 fails on an instance running an earlier release.
- Each POST is served in one handler that keeps nothing after it; a legacy request whose handler aiohttp cancelled on a disconnect runs on in its own task until it ends (#180)
- The server never sends an `Mcp-Session-Id` header and ignores one on a request
- Tool notifications (`ctx.info()`, `ctx.report_progress()`) reach the client on the SSE stream of the tool's request, and nothing reaches it outside a request: there is no standalone GET stream, no event store and no resumption with `Last-Event-ID`, so an SSE stream sends no priming event with an event ID (2025-11-25 SHOULD, declined in #175)
- A posted notification or response gets 202 and is ignored; so is a legacy `notifications/cancelled`, since without sessions its request id does not identify a request (2025-11-25, Cancellation, item 5)
- Applications that need sessions stay on 0.7.x (security fixes only, for six months after 1.0.0)

**Served version** (GLOSSARY.md): each request is served at the version its `MCP-Protocol-Version` header names, or 2025-03-26 (`DEFAULT_SERVED_VERSION`) if it names none. `initialize` answers at the legacy version it agrees on, and no later request keeps it.

**Batches** (#195): a request served at 2025-03-26 may be a JSON-RPC batch, which later versions refuse. Its requests run concurrently, and each response is its own SSE event (or one JSON array in request order with `json_response=True`). Each request goes through the same lifecycle as a single legacy one: a disconnect does not cancel it, while shutdown and an application's cancel of the handler do.

**Cancellation** (#180, `VERSION_RULES` field `disconnect_cancels`): a client that closes a request's stream gets nothing more for it.
- At 2026-07-28 that cancels the request: the endpoint checks `request.transport` every `CONNECTION_CHECK_INTERVAL` (1 s; aiohttp has no disconnect event) and cancels the `handle_request` task, and does the same when aiohttp cancels the handler (`handler_cancellation=True`, as `TestServer` does); `respond` then raises `CancelledError` and sends nothing. A subscription is cancelled the same way
- A legacy request runs to completion: `respond` drops the messages after a failed write (`ConnectionResetError`, or aiohttp-sse's `TimeoutError` for a stalled client), and a cancelled handler leaves the task running when the cancel came from a disconnect. The exception aiohttp put on the request body tells a disconnect from shutdown, and a client seen gone before the cancel tells it from the application's own cancel, which cancels the request at every version
- Shutdown ends subscriptions and cancels the requests still running: `AppBuilder.end_requests_on_shutdown(app)` (see `StreamableHTTPEndpoint` above)

**Usage:**
```python
from aiohttp_mcp import AiohttpMCP, build_mcp_app

mcp = AiohttpMCP()

# SSE response mode (default): JSON unless the request notifies or runs 15 s
app = build_mcp_app(mcp, path="/mcp")

# JSON response mode (instead of SSE streaming)
app = build_mcp_app(mcp, path="/mcp", json_response=True)
```

### Protocol versions

The server serves 2026-07-28, a modern version, next to the legacy versions 2025-11-25, 2025-06-18 and 2025-03-26 (GLOSSARY.md). What changes with the served version is a field of `VERSION_RULES`.

- **Requests without `initialize`** (#93): a 2026-07-28 request carries its protocol version and client capabilities in `params._meta`, and admission checks them against the `MCP-Protocol-Version` header before the response starts (400 with `-32602` for a missing field, `-32020` for a mismatch; an unsupported version gets `-32022`). `initialize` agrees only on a legacy version (`LEGACY_PROTOCOL_VERSIONS`). `StreamableHTTPEndpoint` passes `MCPServer.supported_versions` to `admit`, which uses it for the check and for `data.supported`, and `server/discover` returns the same list as `supportedVersions`
- **Standard headers** (#183): a 2026-07-28 request must carry `Mcp-Method`, and `tools/call`, `prompts/get` and `resources/read` `Mcp-Name`, matching the body (a missing, repeated, non-ASCII or different value, after decoding `=?base64?...?=` in `Mcp-Name`: 400 with `-32020`; a body without a string `name`/`uri` skips the `Mcp-Name` check); notifications are not checked. The client copies a resource URI into `Mcp-Name`, so URIs over aiohttp's `max_field_size` (8190 bytes) need it raised (README). A tool whose input schema contains `x-mcp-header` raises `InvalidSignature` at registration (`func_metadata`) until #191 checks `Mcp-Param-{Name}`
- **Result fields** (#95): each 2026-07-28 result carries `resultType: "complete"` and `serverInfo` in its `_meta`; results of `CACHEABLE_METHODS` also carry `ttlMs: 0` and `cacheScope: "private"`, which applications cannot set until #192
- **`server/discover`** (#94): answers only at 2026-07-28 (`-32601` at legacy versions) and advertises no `listChanged`/`subscribe` until subscriptions deliver notifications (#189). The official client in `auto` mode then stays on 2026-07-28. `initialize` advertises neither either: this server gives legacy clients no channel for them (ADR 0003, #145)
- **`subscriptions/listen`** (#181): answers only at 2026-07-28 (`VERSION_RULES` field `subscriptions`). The acknowledgement has an empty `notifications` filter and the request id as `io.modelcontextprotocol/subscriptionId`, and a request without a `notifications` object gets `-32602` (`MCPServer.open_subscription`). The acknowledgement opens the stream, which stays open until the client closes it or until `end_subscriptions(app)` at application shutdown, when the completion result is its last event. No `notifications/cancelled` on teardown: the 2026-07-28 schema confines it to stdio (see `_listen`)
- **Unknown methods** (#179): at 2026-07-28 an unknown method gets 404 with `-32601`, and `ping` and `logging/setLevel` are unknown there (`VERSION_RULES[...].ping`, `.request_log_level`). `-32021` gets 400 once something returns it (elicitation, #190). Every other handler error, and every one at a legacy version, keeps 200
- **Unknown resource** (#126): `resources/read` answers `-32602` at 2026-07-28 and `-32002` at legacy versions
- **Resource links** (#152): 2025-03-26 has no `resource_link` content block (`VERSION_RULES` field `resource_links`), so a `ResourceLink` goes out to a request served there as a text block `<name>: <uri>` in its place, in `tools/call` content (`Registry.call_tool_result`, so `call_tool(..., version="2025-03-26")` returns it too) and in a `prompts/get` message (`prompt_at` in `MCPServer._get_prompt`). The text is a project decision: the spec does not say what replaces the block
- **Structured output** (#101): at 2026-07-28 any return type except `str`, `bytes`, `None`, `Any` and content blocks (alone or in a list, `Sequence`, `Iterable` or union) gets an `outputSchema` and returns `structuredContent`, with its serialized JSON as the one text block; legacy versions keep object-root schemas only, and 2025-03-26 has none. `Registry.list_tools(version)` and `Registry.call_tool_result(name, arguments, version)` make that choice per version, and `AiohttpMCP.list_tools`/`call_tool` take the same optional `version`. A NaN or infinite float that reaches `json.dumps` in a structured result is a tool error (`allow_nan=False`, #158); under a serializer without a return type pydantic has already written it as `null`. A pydantic model changed after construction is not validated again (#160): the documented fix is `ConfigDict(validate_assignment=True)` on the model, since revalidating the result would run application code twice
- **Log level** (#182): a 2026-07-28 request gets log messages only at or above the level in its `params._meta` (`io.modelcontextprotocol/logLevel`) and none without it; legacy requests get every message, and `logging/setLevel` answers there (empty result, no effect without sessions). `initialize` and `server/discover` declare `logging: {}`

At every version the four list methods (`tools/list`, `prompts/list`, `resources/list`, `resources/templates/list`) are not paginated, so `MCPServer._dispatch` answers `-32602` to a `cursor` in their params (#187).

Pending 1.x work, each in an open issue of #175: notifications on subscriptions (#189), elicitation through `input_required` (#190), `x-mcp-header` (#191), settable `ttlMs`/`cacheScope` (#192), argument completion (#193), pagination (#194).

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
- `await ctx.log(level, msg)` / `info(msg)` / `debug()` / `warning()` / `error()` — send log to client; `log()` takes any of the eight log levels (`debug` to `emergency`) and raises `ValueError` for another; at 2026-07-28 only at or above the level the request names in `params._meta` (`io.modelcontextprotocol/logLevel`), and nothing if it names none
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
async def deploy_config(service: str) -> str:
    """Return the config a deployment of the service would use, read from its resource."""
    ctx = get_current_context()
    [config] = await ctx.read_resource(f"config://{service}")  # the resource's contents: one text item here
    return f"{service} deploys with {config.text}"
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


app = web.Application()
app.router.add_route("*", "/mcp", authenticated_handler)
# setup_routes is not called here: end subscriptions and cancel running requests on shutdown yourself
app_builder.end_requests_on_shutdown(app)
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
- Admission rules are tested in-process through `admit` in `tests/test_admission.py`, one table row per rule on a real `web.Request`; add a rule there as a row, not as a transport test. Batches are tested through `StreamableHTTPEndpoint` in `tests/test_batch.py`. Transport and HTTP tests keep one test per kind of decision (admitted, refused before parse, refused after parse) to check the wiring
- Run individual test files: `uv run pytest tests/test_<module>.py`
- `tests/test_crap.py` tests `scripts/crap.py` on small inputs without running ruff, which `test-floors` does not install
- The CI job `test-floors` runs the suite on Python 3.11 with the lowest `aiohttp`, `aiohttp-sse` and `pydantic` that `pyproject.toml` allows (`uv pip compile --resolution lowest-direct`), leaving out `mcp` and `tests/test_mcp_client_interop.py`, and fails if a resolved version is not the declared lower bound (a yanked release, say). A change that needs a newer release raises that lower bound. Reproduce it in a separate venv with `uv pip`, as the job does, compiling into a new file, since `uv pip compile -o` keeps the pins of an existing one: `uv sync` and a plain `uv run` resolve the dev group, and its `mcp` lifts pydantic above the floor
- `mcp` package (>= 2.3) is a dev dependency used only as a client: `tests/test_mcp_client_interop.py` drives the server with `mcp.Client` over real HTTP, and `examples/client.py` uses it
- Disconnect tests (`tests/test_disconnect.py`) run on `web.AppRunner` defaults and with `handler_cancellation=True`, and close a raw socket
- Raw 2026-07-28 requests in tests get `Mcp-Method` and `Mcp-Name` from `rpc_headers(version, message)` in `tests/utils.py`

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

### Briefs for workers

Before dispatching a worker, start its spec from `docs/agents/worker-brief.md` (implement an issue) or `docs/agents/review-brief.md` (review a PR).
