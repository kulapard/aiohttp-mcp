# Stateful mode serves legacy versions only

Modern versions (2026-07-28 and later) have no sessions and no stream resumption, which are the reasons to choose stateful mode. A stateful server therefore refuses a modern request with `UnsupportedProtocolVersionError` (`-32022`) that lists only legacy versions, and a client that speaks both falls back to `initialize` and keeps its session.

## Considered Options

- **Serve modern requests without a session next to legacy sessions**, as the official Python SDK does. Rejected: a client that speaks both prefers the modern version, so it would silently lose its session and event replay on a server configured to provide them.

## Consequences

- A client that speaks only modern versions cannot connect to a stateful server. It needs an application in stateless mode.
