---
status: accepted
---

# A modern response waits for the handler

The 2026-07-28 Streamable HTTP transport requires `404 Not Found` with `-32601` for a method the server does not implement (2026-07-28, Streamable HTTP, Protocol Version Header). Only the dispatcher knows the method is missing, and a server that opens the `text/event-stream` response first has already sent 200. In SSE mode a modern request therefore gets no response until it produces its first message: if that is the result or an error, it goes out as `application/json` with its status; if it is a notification, the SSE stream opens with 200. Once the dispatcher has found the method, a timer starts: if no message comes within aiohttp-sse's ping interval (15 s), the stream opens with 200 and its pings keep the connection alive. The timer does not start earlier because a busy event loop can delay dispatch past the interval, and a stream opened before the dispatcher runs would carry a late `-32601` under 200. The spec allows either content type for a response to a request, and the client must support both (2026-07-28, Streamable HTTP, Sending Messages, item 6).

Two errors change the status: `-32601` gets 404, and `-32021`, for a client capability the request did not declare, gets 400 (2026-07-28, Basic, `_meta`). Other errors from handlers keep 200, `-32602` included: the spec ties a status to `-32602` only when a required `_meta` field is missing, and admission refuses that before the handler runs. Admission refusals carry their own statuses. With `json_response=True` every response is already `application/json`, sent once the result or error comes: the same statuses apply, and no SSE stream opens.

## Considered Options

- **Predict the status before handling** from a list of the methods the server implements. Rejected: the list duplicates the dispatcher and drifts from it, and it cannot cover errors only the handler finds.
- **One table from error code to status, applied wherever the error comes from**, as the official Python SDK does. Rejected: the spec does not require it, and a `-32602` from `prompts/get` would get 400.

## Consequences

- No handler returns `-32021` yet. Whatever adds it, such as input requests, must find the missing capability before the timer starts, as the dispatcher finds `-32601`.
- Legacy responses wait the same way, so one path serves every version. Their errors keep status 200: a client of a legacy version must accept either content type (2025-11-25, Streamable HTTP, Sending Messages, item 5), and that revision ties no status to an error code.
- Once the stream is open, a later error goes out as an SSE event under status 200. Neither `-32601` nor `-32021` can come that late.
- A JSON-RPC batch, served only at 2025-03-26 (#195), waits the same way for the first message of any of its requests, but a response opens the stream too: the others are still running, and each response is its own SSE event. With `json_response=True` the batch gets one JSON array once the last request has finished: 2025-03-26 Streamable HTTP, item 5 speaks of "one JSON object", but JSON-RPC 2.0, Batch answers a batch with an array, and #195 chose the array. Once the handler is being cancelled nothing opens the stream, so a deadline's response stays the only one while the requests stop. Every status is 200, since 2025-03-26 ties none to an error code.
- A 2026-07-28 `subscriptions/listen` is always an SSE stream, also with `json_response=True`: a subscription is a stream of messages that outlives its first one (#181). Its first message is the acknowledgement, so it opens the stream with 200 at once, and its completion result is the stream's last event; a request refused with `-32602` gets its error as `application/json`.
