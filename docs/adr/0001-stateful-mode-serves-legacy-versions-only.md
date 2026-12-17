---
status: accepted
---

# Stateful mode serves legacy versions only

> Not implemented yet: see [#99](https://github.com/kulapard/aiohttp-mcp/issues/99). Until then a stateful server answers a modern request with `-32600` when it has no session ID, and serves it when it has one.

Modern versions (2026-07-28 and later) have no sessions and no stream resumption, which are the reasons to choose stateful mode. A stateful server therefore refuses a modern request with `UnsupportedProtocolVersionError` (`-32022`) that lists only legacy versions. A client that negotiates the version when it connects, such as the official Python client in its default `auto` mode, then falls back to `initialize` and gets a session.

## Considered Options

- **Serve modern requests without a session next to legacy sessions**, as the official Python SDK does. Rejected: a client that negotiates the version prefers the modern one, so it would silently get no session and no event replay from a server configured to provide them.

## Consequences

- A client that speaks only modern versions, or is pinned to one, cannot use a stateful server. It needs an application in stateless mode.
