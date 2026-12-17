# aiohttp-mcp

A library that serves the Model Context Protocol (MCP) from aiohttp applications. This glossary fixes the words for protocol versions and for how an application serves them.

## Language

### Protocol versions

**Modern version**:
An MCP protocol version in which every request carries its own protocol version and client capabilities: 2026-07-28 and later.
_Avoid_: new spec, stateless version

**Legacy version**:
An MCP protocol version in which a client opens with the `initialize` handshake: 2025-11-25 and earlier.
_Avoid_: handshake-era version, 2025-xx

### Serving

**Stateless mode**:
The application setting under which the server keeps no session between requests. It serves modern and legacy versions.
_Avoid_: using "stateless" for how a single request is served

**Stateful mode**:
The application setting under which the server keeps a session for each client. It serves legacy versions only.
_Avoid_: session mode
