# Protocol Versions

Examples that do not create their own `mcp` register on the `AiohttpMCP` of the [Quick Start](../README.md#quick-start) and use its imports.

## Protocol 2026-07-28

The server serves MCP 2026-07-28 next to the legacy versions 2025-11-25, 2025-06-18 and 2025-03-26. It answers each request at one of them:

- the version the request names in its `MCP-Protocol-Version` header;
- 2025-03-26, if the request names none;
- for `initialize`, the legacy version it agrees on.

A 2026-07-28 client sends no `initialize`: each request carries its protocol version and client capabilities in `params._meta`. The server answers `server/discover` with the versions it supports, and `subscriptions/listen` (see [Subscriptions](#subscriptions)). A method the server does not implement gets `404 Not Found` with a JSON-RPC `-32601` error at 2026-07-28, in both [response modes](http.md#response-modes).

Not served yet:

- notifications on subscriptions ([#189](https://github.com/kulapard/aiohttp-mcp/issues/189));
- elicitation through `input_required` ([#190](https://github.com/kulapard/aiohttp-mcp/issues/190));
- `x-mcp-header` tool parameters ([#191](https://github.com/kulapard/aiohttp-mcp/issues/191));
- setting `ttlMs` and `cacheScope` ([#192](https://github.com/kulapard/aiohttp-mcp/issues/192));
- argument completion ([#193](https://github.com/kulapard/aiohttp-mcp/issues/193));
- pagination of list results ([#194](https://github.com/kulapard/aiohttp-mcp/issues/194)).

The official `mcp` client in its default `auto` mode asks the server for `server/discover` and, when it answers, uses 2026-07-28 for the whole connection. The sections below say what this changes for a deployment. One more change, that a client cancels a request by closing its response stream, for example when its read timeout expires, is under [Cancellation](#cancellation).

### Upgrades

Replace every instance of a multi-instance deployment at once:

- During a rolling upgrade, a client that reached an upgraded instance first fails on the instances still running an earlier release, which reject 2026-07-28.
- After a rollback, connected clients fail until they reconnect.

Clients created with `mode="legacy"` are not affected.

### Request headers

A 2026-07-28 request repeats part of its body in headers, so that a gateway can route on them:

| Header | Requests | Value |
|---|---|---|
| `Mcp-Method` | all | the method |
| `Mcp-Name` | `tools/call`, `prompts/get`, `resources/read` | the name of the tool or prompt, or the resource URI |

The official client sends both. A hand-written client must too.

- The server refuses a request whose headers are missing, repeated, not plain ASCII or different from the body with `400 Bad Request` and `-32020` (`HeaderMismatch`). It decodes a Base64-encoded `Mcp-Name` before it compares.
- A proxy should route on these headers only for 2026-07-28 requests, since the server checks only those.
- A request with more than one `MCP-Protocol-Version` header gets 400 with `-32022`, at every version.
- A tool parameter marked with `x-mcp-header`, for example `Field(json_schema_extra={"x-mcp-header": "Region"})`, raises `InvalidSignature` (`aiohttp_mcp.protocol.func_metadata`) at registration. The server cannot check the `Mcp-Param-{Name}` header yet ([#191](https://github.com/kulapard/aiohttp-mcp/issues/191)).

### Long resource URIs

The client copies the URI of `resources/read` into the `Mcp-Name` header, and aiohttp rejects a header longer than 8190 bytes with `400 Bad Request`. A non-ASCII URI is Base64-encoded and reaches the limit at about 6 KB. To raise the limit, set `max_field_size`:

| Server | How |
|---|---|
| `web.AppRunner` | `web.AppRunner(app, max_field_size=32768)` |
| `web.run_app`, aiohttp 3.13.1 and later | `web.run_app(app, max_field_size=32768)` |
| The Gunicorn worker, which takes neither | create the application yourself as `web.Application(handler_args={"max_field_size": 32768})`, and add MCP with `setup_mcp_subapp()` |

A reverse proxy in front may have its own header limit.

### Log messages

A 2026-07-28 request gets the messages of `ctx.log()`, `ctx.info()` and the other log methods only if it names a level in `params._meta` (`io.modelcontextprotocol/logLevel`).

- It gets the messages at that level or above, on the SSE stream of that request. With `json_response=True` the server sends no log messages.
- The official client names no level by default. To get `ctx.info()`, create it with `Client(url, log_level="info")`, or another level.
- The levels are `debug`, `info`, `notice`, `warning`, `error`, `critical`, `alert` and `emergency`. Any other gets `400 Bad Request` with `-32602`.

Legacy versions apply no level filter. `logging/setLevel` answers an empty result but changes nothing, since no state outlives a request.

At every version, a notification sent while the response is being prepared is dropped, such as a log message from an `on_response_prepare` hook or from a task it starts.

2026-07-28 deprecates Logging. The library keeps it while the spec does.

## Cancellation

At 2026-07-28 a client cancels a request by closing its response stream, and the server must treat that as cancellation (MCP 2026-07-28, Streamable HTTP, Cancellation).

The server checks once a second whether the client is still connected, in SSE and JSON modes. Once the client is gone, the server cancels the request: the tool gets `asyncio.CancelledError` at its next `await`, and the client gets nothing more for that request.

A sync tool (`def` instead of `async def`) cannot be interrupted. It runs in the event loop until it returns, and its result is dropped.

### Work that must finish

Put it into `asyncio.shield()`:

```python
import asyncio

background_tasks: set[asyncio.Task[str]] = set()


@mcp.tool()
async def place_order(item: str) -> str:
    # save_order stands for your own coroutine that stores the order and returns its id
    save = asyncio.create_task(save_order(item))
    # asyncio keeps only a weak reference to a task: keep it until it ends
    background_tasks.add(save)
    save.add_done_callback(background_tasks.discard)
    # Saved even if the client cancels: only the tool's wait for it is cancelled
    order_id = await asyncio.shield(save)
    return f"Order {order_id} placed"
```

### Legacy versions and other cancels

What happens to a request depends on its version and on what ends it:

| | 2026-07-28 | Legacy versions |
|---|---|---|
| The client disconnects | cancelled | runs to completion, since those versions say a disconnect is not a cancellation; what it sends after the disconnect is dropped |
| The same, under aiohttp's `handler_cancellation=True`, which cancels the handler | cancelled with the handler | runs on |
| Any other cancel of the handler, such as a timeout in the application's middleware | cancelled | cancelled |
| The application shuts down | see [Shutdown](http.md#shutdown) | see [Shutdown](http.md#shutdown) |

A cancel of the handler that comes less than a second after the client has gone is taken for the disconnect.

### When a client counts as gone

A client is gone once its connection is closed, by either side's FIN or RST. A client that half-closes its side and keeps reading counts as gone too.

A client that vanishes without closing the connection, such as when its network drops, is noticed only when the operating system reports the connection lost. Once an SSE stream is open, its pings make that happen sooner. Before that, and in JSON mode, nothing is written until the response, and only TCP keepalive ends the connection.

## Subscriptions

A 2026-07-28 client can open a subscription with `subscriptions/listen`. The server supports no notification type yet ([#189](https://github.com/kulapard/aiohttp-mcp/issues/189)), so it acknowledges every subscription with an empty `notifications` filter and sends nothing more on it.

- **The stream** is always SSE, also with `json_response=True`. It stays open until the client closes it.
- **When the client closes it,** the subscription is cancelled as any 2026-07-28 request. The server notices within about a second.
- **When the application shuts down,** each subscription gets its completion result and its stream closes, so shutdown does not wait for it. The server sends no `notifications/cancelled` for it, which the 2026-07-28 schema confines to stdio. [Shutdown](http.md#shutdown) says what sets this up.

## Batches

A client of protocol 2025-03-26 may post a JSON-RPC batch: a JSON array of requests and notifications. [Protocol 2026-07-28](#protocol-2026-07-28) says which clients use that version. Later versions allow only a single message, so a batch at any of them gets `400 Bad Request`.

- **Size:** at most 100 elements (`MAXIMUM_BATCH_SIZE` in `aiohttp_mcp.admission`). A larger batch gets `400 Bad Request` and runs nothing.
- **Execution:** the requests run concurrently.
- **In SSE mode** each response, and each request's notifications, goes out as its own event on one stream, which ends after the last response.
- **With `json_response=True`** the client gets one JSON array of the responses, in request order, once the last request has finished.
- **Cancellation:** as for a single 2025-03-26 request, a client that disconnects does not cancel the requests, and shutdown does (see [Cancellation](#cancellation) and [Shutdown](http.md#shutdown)).
