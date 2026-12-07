# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- **Structured return types**: Tools can now return Pydantic `BaseModel` or `dataclass` instances — they are automatically serialized to JSON via Pydantic's `TypeAdapter` instead of `str()`
- **`outputSchema` generation**: Tools with return type annotations automatically populate `outputSchema` in `tools/list` responses (supported in MCP protocol 2025-06-18+)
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
- Design document at `docs/native-mcp-implementation-plan.md`
- Documentation policy in CLAUDE.md — code and docs ship together
- MCPServer dispatch loop tests (18 tests, 87% server.py coverage)

### Fixed
- SSE responses to POST requests failed with `405 Method Not Allowed` under `aiohttp-sse` 3.0
- `tools/list` was rejected by the official `mcp` client when a tool had a non-object return annotation (`str`, `int`, `list`, ...): `outputSchema` is now generated only for object-shaped return types
- Tools with an `outputSchema` now return `structuredContent` (protocol 2025-06-18+), which clients require
- Stateless mode leaked one server task per request; stateful mode leaked the session created by a rejected first request and kept terminated sessions
- Stateless mode ignored the `MCP-Protocol-Version` header and always answered in the 2025-11-25 shape; the header now selects the response shape, and a request without it is treated as `2025-03-26`
- `resources/read` on a templated resource returned the template URI instead of the requested URI
- Requests with an unknown `Mcp-Session-Id` now get `404 Not Found` instead of `400`
- Unsupported `MCP-Protocol-Version` now returns JSON-RPC error `-32022` with `data.supported` / `data.requested`, so clients probing for `2026-07-28` fall back to the `initialize` handshake
- `build_mcp_app()` and `setup_mcp_subapp()` now default to `stateless=True`, matching `AppBuilder` and documented behavior
- Tools returning Pydantic models or dataclasses no longer produce ugly `str()` repr — they are serialized as proper JSON

### Changed
- **`stateless=True` is now the default** for `build_mcp_app()`, `setup_mcp_subapp()`, and `AppBuilder`. This is safer for multi-instance and load-balanced deployments. Use `stateless=False` to opt into stateful sessions (server push, event replay).
- **Runtime dependencies reduced from 5+ to 3**: `aiohttp`, `aiohttp-sse`, `pydantic`
- **Minimum Python version raised to 3.11** (for native `asyncio.TaskGroup`)
- `build_mcp_app()` and `setup_mcp_subapp()` no longer accept `transport_mode` parameter
- `AppBuilder` simplified to only support Streamable HTTP transport
- All `anyio` primitives replaced with `asyncio` equivalents (`asyncio.TaskGroup`, `asyncio.Lock`, `asyncio.Queue`)
- `mcp` moved from runtime dependency to dev-only dependency (used for E2E test client)
- `add_resource()` now accepts `(fn, uri, **kwargs)` instead of a `FastMCPResource` object
- `add_prompt()` now accepts `(fn, **kwargs)` instead of a `FastMCPPrompt` object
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
