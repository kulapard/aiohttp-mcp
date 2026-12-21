---
status: accepted
---

# 1.0 serves without sessions

Modern versions (2026-07-28 and later) have no sessions, no standalone GET stream and no stream resumption. Legacy versions make all three optional: a server MAY assign a session ID and MAY answer GET and DELETE with 405 (2025-11-25, Streamable HTTP, Session Management and Listening for Messages from the Server). From 1.0 the server keeps no state between requests at any version: it handles each request on its own, never issues an `Mcp-Session-Id`, and answers GET and DELETE with 405. Stateful mode, the event store and the session settings are removed, not deprecated, since 1.0 is a major release.

## Considered Options

- **Stateful mode for legacy versions only** (ADR 0001, accepted before 1.0): a stateful server refused modern requests with `-32022`, so a client that negotiates the version fell back to `initialize` and got a session with a GET stream and event replay. Dropped: it kept a second request path (memory streams, a server task per session, an event store) for features the current revision removes, and every open bug in it was in resumption or session cleanup.
- **Modern requests without a session next to legacy sessions**, as the official Python SDK does. Rejected: a client that negotiates the version prefers the modern one, so it silently loses the session the server was configured to give it.

## Consequences

- A legacy client gets no event replay and no messages outside the response to its own request. Notifications sent while a request runs still reach the client on that request's SSE stream.
- Applications that need sessions stay on the 0.7.x line, which gets security fixes only, for six months after 1.0.0.
- A subscription (`subscriptions/listen`, #181) is one request whose stream stays open: the server remembers it only while its request runs, so that application shutdown can end it with its completion result. Nothing of it is kept after the stream closes, and a client that reconnects opens a new subscription.
