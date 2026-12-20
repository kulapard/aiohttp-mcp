# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- In stateful mode with an `event_store`, a session resuming a stream with `Last-Event-ID` received other sessions' events that used the same request id or went to the standalone `GET` stream, because one store serves all sessions and stream keys did not include the session. Stream keys are now scoped by session, and a `Last-Event-ID` from another session gets `400 Bad Request`. 0.5.0rc1 to 0.7.1 are affected with `json_response=True` and fixed in 0.7.2 ([GHSA-cfh4-cr8j-v48j](https://github.com/kulapard/aiohttp-mcp/security/advisories/GHSA-cfh4-cr8j-v48j))
- Stateless mode left server tasks running after every request, and stateful mode after every refused request without a session ID, such as `PUT /mcp`, so unauthenticated requests could exhaust the server's memory. The transport is now terminated after each stateless request, and a session whose opening request is refused, fails or is cancelled is discarded. Fixed in 1.0.0rc2; 0.5.0rc1 to 0.7.0 are fixed in 0.7.1 ([GHSA-2xrh-jj4r-4wmm](https://github.com/kulapard/aiohttp-mcp/security/advisories/GHSA-2xrh-jj4r-4wmm))

### Added
- MCP protocol version `2026-07-28` without the initialize handshake (issue #93): each request carries its protocol version and client capabilities in `params._meta` (`io.modelcontextprotocol/protocolVersion`, `io.modelcontextprotocol/clientCapabilities`), and the version must equal the `MCP-Protocol-Version` header. A request missing either field gets `-32602` and a header that does not match gets `HeaderMismatch` (`-32020`), both with HTTP 400. `initialize` still negotiates only 2025-xx versions. Only stateless mode serves these requests: stateful mode refuses 2026-07-28, which has no sessions and no event replay, with HTTP 400 and `-32022`, whose `data.supported` lists only `2025-11-25`, `2025-06-18` and `2025-03-26` (issue #99). Each 2026-07-28 result carries `serverInfo` in its `_meta`, and `ctx.protocol_version` gives the version a request is served at. The rest of 2026-07-28 remains separate issues (#96-#102, #104)
- `resultType: "complete"` on every result served at 2026-07-28, which that revision requires (issue #95). 2025-xx results do not carry it
- Caching hints `ttlMs: 0` and `cacheScope: "private"` on the 2026-07-28 results of `tools/list`, `prompts/list`, `resources/list`, `resources/templates/list` and `resources/read`, which that revision requires: a client treats them as immediately stale and never shares them across callers. They are not configurable yet (#96). 2025-xx results do not carry them
- `server/discover` at 2026-07-28 (issue #94). It returns `supportedVersions`, the same four versions a `-32022` error from a stateless server names. It also returns `capabilities` for tools, resources and prompts, `instructions` when set, `serverInfo` in `_meta`, and the caching hints above. The capabilities have no `listChanged` or `subscribe`: 2026-07-28 delivers those notifications only through `subscriptions/listen`, which is not implemented yet (#98). A 2025-xx request gets `-32601`. Against a stateless server, the official `mcp` client in `auto` mode now stays on 2026-07-28 instead of falling back to `initialize`. Against a stateful server its probe gets `-32022` (#99), so it falls back to `initialize` and gets a session; a client that speaks only 2026-07-28, or is pinned to it, needs a stateless server. Replace every instance of a stateless multi-instance deployment at once: during a rolling upgrade such a client fails on instances still running an earlier release, which reject 2026-07-28, and after a rollback connected clients fail until they reconnect. Clients created with `mode="legacy"` are not affected. No setting leaves 2026-07-28 out of `supportedVersions` or the `data.supported` of `-32022` while the server serves it: the spec defines both as the versions the server supports (#138). At 2026-07-28 the client also copies a resource URI into the `Mcp-Name` header, which aiohttp limits to 8190 bytes: raise `max_field_size` to read longer URIs (see README, Protocol 2026-07-28)
- Structured results for any return type at 2026-07-28 (issue #101), which allows any JSON value as `structuredContent`: a tool returning `int`, `list[str]`, `int | None`, a recursive model or any other type gets an `outputSchema` in `tools/list` and returns its value as `structuredContent` from `tools/call`, with the same JSON as its one text block. A tool declared `-> int | None` that returns `None` sends `"structuredContent": null`. `str`, `bytes`, `None`, `Any` and content blocks (alone or in a list, `Sequence`, `Iterable` or union) get no schema. A return value that does not match the schema is a tool error. At 2026-07-28 the text of such a tool changes: `list[str]` gives one block `["a","b"]` instead of one block per item, `True` gives `true`, `None` gives `null`, and a string-valued type other than `str` (`str | None`, `Literal`, a `StrEnum`, `date`) gives quoted JSON such as `"hi"`. Legacy versions do not change: `outputSchema` stays limited to object roots there, and the `{"result": ...}` wrapper stays out (#92)
- `AiohttpMCP.list_tools(version=...)` and `AiohttpMCP.call_tool(name, arguments, version=...)` show what a client at a given protocol version gets: each tool's `outputSchema` at that version, and a `CallToolResult` dict with `content` and, when the tool sends it, `structuredContent` (absent and `null` differ). A version the library does not know raises `ValueError`. Without a version both return what they did before
- `session_idle_timeout` for `build_mcp_app()`, `setup_mcp_subapp()` and `AppBuilder`: in stateful mode, a session with no request in flight (an open `GET` stream counts) for that many seconds is ended, and its ID then gets `404 Not Found`. Defaults to 1800 seconds; `None` keeps sessions until `DELETE`
- Python 3.15 support: tested in CI and declared in the package classifiers
- **Structured return types**: Tools can now return Pydantic `BaseModel` or `dataclass` instances — they are automatically serialized to JSON via Pydantic's `TypeAdapter` instead of `str()`
- **`outputSchema` generation**: Tools whose return annotation has a JSON Schema with an object root (`BaseModel`, `dataclass`, `TypedDict`, `dict[str, ...]`) populate `outputSchema` in `tools/list` and return `structuredContent` from `tools/call` (MCP protocol 2025-06-18+). The schema describes the serialized output, the text content is the same JSON, and a return value that does not match the schema is reported as a tool error. At legacy versions, recursive models (root `$ref`) and non-object types get no schema; content blocks (`TextContent`, `ImageContent`, ...) get none at any version. 2026-07-28 extends this to any return type (issue #101, above)
- Native MCP protocol implementation (`aiohttp_mcp/protocol/`) replacing the `mcp` SDK dependency
  - JSON-RPC 2.0 dispatch engine with full MCP method support
  - Tool, Resource, and Prompt registries with decorator-based registration
  - Function introspection for automatic JSON Schema generation from type hints
  - asyncio-based memory streams replacing anyio streams
  - Context system with `contextvars` propagation (`ctx.app`, `ctx.request`)
- MCP protocol versions `2025-11-25`, `2025-06-18`, `2025-03-26` supported
  - Version negotiation during initialize handshake
  - Per-version response models that exclude fields absent in older specs
- `Context` features restored from FastMCP: `request_id`, `log()`/`debug()`/`info()`/`warning()`/`error()`, `report_progress()`, `read_resource()`
- Documentation policy in CLAUDE.md — code and docs ship together
- MCPServer dispatch loop tests (18 tests, 87% server.py coverage)

### Fixed
- `prompts/get` answered `-32603` (internal error) for an unknown prompt, a missing required argument and an argument the prompt does not take, the last two with Python's own `TypeError` text. It now answers `-32602` (invalid params) at every version, as the spec says for an unknown prompt and a missing argument, and the message names the missing or unexpected arguments. The spec does not say what to do with an argument the prompt does not take; rejecting it is a project decision. A prompt that takes `**kwargs` still accepts any argument. The arguments are checked against the prompt's signature before the call, so a `TypeError` raised inside the prompt function is still `-32603`. A request without a string `name` gets `-32602` too (issue #146)
- `prompts/list` listed a prompt's positional-only parameters, `*args` and `**kwargs` as arguments, required when they had no default, though a client can only pass arguments by name. It now lists only the parameters a client can pass
- A tool whose return annotation is a content block (`-> TextContent`, `ImageContent`, `AudioContent`, `EmbeddedResource`, `ResourceLink`, also in `Annotated[...]`, a type alias or a forward reference) got an `outputSchema` describing the block, and from protocol 2025-06-18 returned the block serialized as JSON text along with a `structuredContent` copy, so an image never reached the client as an image. Such a tool now has no `outputSchema` and returns the block in `content` unchanged at every protocol version, as a tool without a return annotation does (issue #144)
- When a client closed a request's SSE stream before the response, which a 2026-07-28 client does to cancel a request (for example on its read timeout), the server's next write to that stream logged two ERROR tracebacks under aiohttp's default runner and ended the request early, so a tool that went on to send `ctx.info()` or progress failed. The server now sends nothing more for that request and lets it run to completion; it does not cancel the tool
- `ctx.info()` and the other log methods and `ctx.report_progress()` raised `ClosedStreamError` in a tool still running after its session ended (`DELETE`, idle timeout). They now drop the notification, as the response already was
- `ctx.report_progress()` sent the JSON-RPC request id as `progressToken` and sent progress even when the request asked for none. It now sends the token the request gave in `params._meta.progressToken` (a string or an integer) and sends nothing when the request has no valid token (issue #125)
- `resources/read` for a URI that matches no resource answers `-32002` (resource not found) with the URI in `data`, as MCP 2025-03-26 to 2025-11-25 define, instead of `-32603` (internal error). A request served at 2026-07-28 gets `-32602` (invalid params) with the same `data`, since that revision retires `-32002` (SEP-2164, issue #126)
- `resources/read` without a string `uri` answers `-32602` (invalid params) instead of looking up `""` or `"None"`
- A request stream resumed with `Last-Event-ID` stayed open after it delivered the response, until the client disconnected; it now ends once the response is sent, replayed or live, as the spec recommends
- In stateful mode, the response to a request whose SSE stream the client had dropped was routed to the standalone `GET` stream: a resume with `Last-Event-ID` replayed the notifications but never the response, and an open `GET` stream received a response, which the spec forbids. Responses now always go to their request stream
- `InMemoryEventStore` never removed events, so a stateful server's memory grew until restart. It now keeps at most `max_events` events (default `10_000`, new constructor argument) across all sessions and evicts the oldest first; a resume from an evicted event gets `400 Bad Request`
- Resuming an SSE stream with `Last-Event-ID` answered `200` with an empty stream when the event store failed, which a client could not tell from "no missed events"; it now returns `500 Internal Server Error` with a JSON-RPC error
- In stateful mode, an SSE stream resumed with `Last-Event-ID` stayed registered after the client disconnected: later messages for that stream were queued unread until the session ended, and after resuming the standalone `GET` stream a new `GET` was rejected with `409 Conflict`
- SSE responses to POST requests failed with `500 Internal Server Error` under `aiohttp-sse` 3.0
- Stateful mode kept terminated sessions
- Stateless mode ignored the `MCP-Protocol-Version` header and always answered in the 2025-11-25 shape; without a handshake the header now selects the response shape, and a request without it is treated as `2025-03-26`. A session keeps the version negotiated by `initialize`
- `resources/read` on a templated resource returned the template URI instead of the requested URI
- Requests with an unknown `Mcp-Session-Id` now get `404 Not Found` instead of `400`
- An unsupported `MCP-Protocol-Version` header is now rejected on `initialize` too, and the 400 error echoes the request id
- Header validation fell through on `aiohttp` < 3.10, where an error response is falsy: unsupported protocol versions and wrong session ids reached the handler
- A standalone SSE `GET` in stateless mode returns `405 Method Not Allowed`: no session exists to deliver events to it, and the stream leaked a server task
- A request cancelled during startup or handling no longer leaves a server task or session behind; `DELETE` removes the session at once, even while a tool is running
- `build_mcp_app()` and `setup_mcp_subapp()` now default to `stateless=True`, matching `AppBuilder` and documented behavior
- Tools returning Pydantic models or dataclasses no longer produce ugly `str()` repr — they are serialized as proper JSON

### Changed
- `AiohttpMCP.get_prompt()` raises `ValueError` instead of `TypeError` for a missing required argument or an argument the prompt does not take, as it already did for an unknown prompt (issue #146)
- The checks that decide whether the server handles a request (admission) now run in one place, `aiohttp_mcp/admission.py`, and all of them run before the session ID check (issue #154). A POST is checked for `Accept`, `Content-Type`, size, JSON-RPC parse, `MCP-Protocol-Version` and `params._meta`, in that order; a GET for `Accept` and `MCP-Protocol-Version`; a DELETE for `MCP-Protocol-Version`. Only then is the session ID checked; before, it ran between the version and `_meta` checks. A client sees this only when a request is wrong in two ways at once: a stateful request without `Mcp-Session-Id` whose `_meta` is refused now gets that refusal (`-32602` or `-32020`) instead of `400 Bad Request: Missing session ID`. The spec does not order these checks; the order is a project decision. A request whose session ID is unknown or expired still gets `404 Not Found` before admission. `MCPServer` no longer reads the `MCP-Protocol-Version` header: the transport passes it, or `2025-03-26` when there is none, in `ServerMessageMetadata.served_version`, and in a session `MCPServer` still serves the version agreed at `initialize`
- An unsupported `MCP-Protocol-Version` header gets `UnsupportedProtocolVersionError` (`-32022`) with `data: {"supported": [...], "requested": "..."}` instead of `-32600`; the status stays `400 Bad Request`. In stateful mode this response no longer carries `Mcp-Session-Id`
- Stateful sessions with no request in flight now end after 30 minutes (`session_idle_timeout`); pass `session_idle_timeout=None` to keep them until `DELETE`
- In stateful mode without an `event_store`, the response to a request whose SSE stream was dropped is no longer delivered on an open standalone `GET` stream. With nothing to resume from, the request is lost: the official `mcp` client fails it with "SSE stream ended without a response", and the caller has to re-issue it
- Resuming an SSE stream with an unknown `Last-Event-ID` answered `200` with an empty stream, so the official `mcp` client reconnected every second without end; it now returns `400 Bad Request` with a JSON-RPC error, and the client gives up after its retry limit. The official `mcp` server still answers `200` here; the spec does not define this case. A custom `EventStore` whose `replay_events_after` returns `None` for a known event ID with nothing to replay now gets `400` too: it must return the stream ID
- **`stateless=True` is now the default** for `build_mcp_app()`, `setup_mcp_subapp()`, and `AppBuilder`. This is safer for multi-instance and load-balanced deployments. Use `stateless=False` to opt into stateful sessions (server push, event replay).
- **Runtime dependencies reduced from 5+ to 3**: `aiohttp`, `aiohttp-sse`, `pydantic`
- **Minimum Python version raised to 3.11** (for native `asyncio.TaskGroup`)
- `build_mcp_app()` and `setup_mcp_subapp()` no longer accept `transport_mode` parameter
- `AppBuilder` simplified to only support Streamable HTTP transport
- All `anyio` primitives replaced with `asyncio` equivalents (`asyncio.TaskGroup`, `asyncio.Lock`, `asyncio.Queue`)
- `mcp` moved from runtime dependency to dev-only dependency (used for E2E test client)
- `add_resource()` now accepts `(fn, uri, **kwargs)` instead of a `FastMCPResource` object
- `add_prompt()` now accepts `(fn, **kwargs)` instead of a `FastMCPPrompt` object
- Tools returning a scalar or a list (`-> int`, `-> list[str]`) return text content only at legacy versions; at 2026-07-28 they return the value itself as `structuredContent` (issue #101, under Added). 0.7.0 delegated to FastMCP, which also returned `structuredContent` wrapped as `{"result": ...}`; clients reading that field at legacy versions must parse the text instead
- `aiohttp-sse` 2.x is no longer supported: applications pinning `aiohttp-sse<3` must lift the pin to upgrade
- `aiohttp-sse` requirement is now `>=3.0,<4.0.0`; dev-only `mcp` requirement is now `>=2.3.0,<3.0.0` (interoperability tests drive the server with the official client)

### Removed
- `mcp` and `anyio` as runtime dependencies
- SSE transport (`aiohttp_mcp/transport.py`) — Streamable HTTP is now the only transport
- `TransportMode` enum
- `AiohttpMCP.completion()` method (FastMCP-specific, not standard MCP)
- `AiohttpMCP.custom_route()` method (FastMCP-specific, not standard MCP)
- `lifespan` parameter from `AiohttpMCP` — use `app.cleanup_ctx` + `ctx.app["key"]` instead
- `Context` generic type parameters — `Context` is now a plain class
- Python 3.10 support
- `PROJECT_INDEX.md` (outdated, superseded by CLAUDE.md and README.md)
