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

**Served version**:
The protocol version at which the server answers one request: in a legacy session, the version agreed at `initialize`; otherwise, the version the request names, or 2025-03-26 if it names none.
_Avoid_: negotiated version (only what `initialize` agrees on), request version

**Accepted versions**:
The protocol versions an application serves.
_Avoid_: supported versions

**Advertised versions**:
The accepted versions an application names to clients, when it lists the versions it serves or refuses one it does not.
_Avoid_: supported versions

### Serving

**Stateless mode**:
The application setting under which the server keeps no session between requests.
_Avoid_: using "stateless" for how a single request is served

**Stateful mode**:
The application setting under which the server keeps a session for each client.
_Avoid_: session mode

**Admission**:
The decision, made before the server handles a request, to serve it at its served version or to refuse it with an HTTP status and a JSON-RPC error.
_Avoid_: validation
