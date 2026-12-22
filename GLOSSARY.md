# aiohttp-mcp

A library that serves the Model Context Protocol (MCP) from aiohttp applications. This glossary fixes the words for protocol versions, for how an application serves them, and for the tools it serves.

## Language

### Protocol versions

**Modern version**:
An MCP protocol version in which every request carries its own protocol version and client capabilities: 2026-07-28 and later.
_Avoid_: new spec, stateless version

**Legacy version**:
An MCP protocol version in which a client opens with the `initialize` handshake: 2025-11-25 and earlier.
_Avoid_: handshake-era version, 2025-xx

**Served version**:
The protocol version at which the server answers a request it has admitted: for `initialize`, the version it agrees on; otherwise, the version the request names, or 2025-03-26 if it names none.
_Avoid_: negotiated version (only what `initialize` agrees on), request version

**Supported versions**:
The protocol versions an application serves. It names all of them, and only them, when it lists its versions and when it refuses a version it does not serve.
_Avoid_: accepted versions, advertised versions

### Serving

**Endpoint**:
The one HTTP path at which an application serves MCP, the specification's MCP endpoint, and `StreamableHTTPEndpoint`, which serves it: it answers POST, and every other HTTP method with 405.
_Avoid_: session manager, handler (aiohttp's request handler)

**Subscription**:
A `subscriptions/listen` request together with the stream of notifications the server sends for it; it lasts until either side closes the stream.
_Avoid_: listen stream, GET stream

**Admission**:
The decision, made before the server handles a request, to serve it at its served version or to refuse it with an HTTP status and a JSON-RPC error. The Origin check comes before it and is not part of it: a request whose `Origin` is not allowed gets 403 whatever its method, body or version.
_Avoid_: validation

### Tools

**Contract**:
What the annotations of a tool, resource or prompt promise: the values its function receives and the data a client gets, the same at every served version.
_Avoid_: function metadata, output adapter

**Tool module**:
The module that defines the function a tool, resource or prompt is registered with; for a wrapper, a `functools.partial` or a callable instance, the module of the function its signature comes from. The names in that function's annotations are looked up there.
_Avoid_: tool's namespace, signature owner, owner module
