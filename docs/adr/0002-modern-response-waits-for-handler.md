---
status: accepted
---

# A modern response waits for the handler

The 2026-07-28 Streamable HTTP transport requires `404 Not Found` with `-32601` for a method the server does not implement, but only the handler knows the method is missing, and a server that opens the `text/event-stream` response first has already sent 200. A modern request therefore gets no response until it produces its first message: if that is the result or the error, it goes out as `application/json` with its status; if it is a notification, the SSE stream opens with 200. If nothing comes within aiohttp-sse's ping interval (15 s), the stream opens with 200 and its pings keep the connection alive. The spec allows either content type for a response to a request, and the client must support both (Streamable HTTP, Sending Messages to the Server, item 6).

After the handler runs, only `-32601` changes the status. Other errors from handlers keep 200, because the spec ties no status to them. Admission refusals, which come before the handler, carry their own statuses.

## Considered Options

- **Predict the status before handling** from a list of the methods the server implements. Rejected: the list duplicates the dispatcher and drifts from it, and it cannot cover errors only the handler finds.
- **Map every error code to a status**, as the official Python SDK does. Rejected: the spec does not require it, and a `-32602` from `prompts/get` would get 400 although the spec requires 400 with `-32602` only for a missing required `_meta` field.

## Consequences

- Legacy responses do not change: their SSE stream opens at once, and in stateful mode its events are stored for resumption. By ADR 0001, only stateless mode serves modern requests, so only stateless mode waits.
- Once the stream is open, a later error goes out as an SSE event under status 200.
