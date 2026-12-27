# Protocol Versions

Examples that do not create their own `mcp` register on the `AiohttpMCP` of the [Quick Start](../README.md#quick-start) and use its imports.

## Protocol 2026-07-28

The server serves MCP 2026-07-28 next to the legacy versions 2025-11-25, 2025-06-18 and 2025-03-26, and answers each request at the version it names in its `MCP-Protocol-Version` header, or at 2025-03-26 if it names none; `initialize` answers at the legacy version it agrees on. A 2026-07-28 client sends no `initialize`: each request carries its protocol version and client capabilities in `params._meta`. The server answers `server/discover` with the versions it supports, and `subscriptions/listen` (see [Subscriptions](#subscriptions)). At protocol 2026-07-28 a method the server does not implement gets `404 Not Found` with a JSON-RPC `-32601` error, in both modes (see [Response Modes](http.md#response-modes)). Some features are not served yet, each tracked in an open issue: notifications on subscriptions ([#189](https://github.com/kulapard/aiohttp-mcp/issues/189)), elicitation through `input_required` ([#190](https://github.com/kulapard/aiohttp-mcp/issues/190)), `x-mcp-header` tool parameters ([#191](https://github.com/kulapard/aiohttp-mcp/issues/191)), setting `ttlMs` and `cacheScope` ([#192](https://github.com/kulapard/aiohttp-mcp/issues/192)), argument completion ([#193](https://github.com/kulapard/aiohttp-mcp/issues/193)) and pagination of list results ([#194](https://github.com/kulapard/aiohttp-mcp/issues/194)).

The official `mcp` client in its default `auto` mode asks the server for `server/discover` and, when it answers, uses 2026-07-28 for the whole connection. This affects deployments in five ways:

- **Upgrades:** replace every instance of a multi-instance deployment at once. During a rolling upgrade, a client that reached an upgraded instance first fails on the instances still running an earlier release, which reject 2026-07-28. After a rollback, connected clients fail until they reconnect. Clients created with `mode="legacy"` are not affected.
- **Cancellation:** a 2026-07-28 client cancels a request by closing its response stream, for example when its read timeout expires, and the server cancels the tool (see [Cancellation](#cancellation)).
- **Request headers:** a 2026-07-28 request names its method in `Mcp-Method`, and `tools/call`, `prompts/get` and `resources/read` also name the tool, prompt or resource URI in `Mcp-Name`, so that a gateway can route on them. The server refuses a request whose headers are missing, repeated, not plain ASCII or different from the body with `400 Bad Request` and `-32020` (`HeaderMismatch`), after decoding a Base64-encoded `Mcp-Name`. The official client sends both; a hand-written client must too. A proxy that routes on these headers should do so only for 2026-07-28 requests, which the server checks; a request with more than one `MCP-Protocol-Version` header gets 400 with `-32022` at every version. A tool parameter marked with `x-mcp-header` (for example `Field(json_schema_extra={"x-mcp-header": "Region"})`) raises `InvalidSignature` (`aiohttp_mcp.protocol.func_metadata`) at registration: the server cannot check the `Mcp-Param-{Name}` header yet ([#191](https://github.com/kulapard/aiohttp-mcp/issues/191)).
- **Long resource URIs:** the client copies the URI of `resources/read` into the `Mcp-Name` header, and aiohttp rejects a header longer than 8190 bytes with `400 Bad Request`. A non-ASCII URI is Base64-encoded and reaches the limit at about 6 KB. To raise it, pass `max_field_size` to `web.AppRunner(app, max_field_size=32768)`, or to `web.run_app` on aiohttp 3.13.1 and later. Under the Gunicorn worker, which takes neither, create the application yourself as `web.Application(handler_args={"max_field_size": 32768})` and add MCP with `setup_mcp_subapp()`. A reverse proxy in front may have its own header limit.
- **Log messages:** a 2026-07-28 request gets the messages of `ctx.log()`, `ctx.info()` and the other log methods only if it names a level in `params._meta` (`io.modelcontextprotocol/logLevel`), and then only those at that level or above, on the SSE stream of that request: with `json_response=True` the server sends no log messages. The official client sends none by default, so `ctx.info()` reaches it only when it is created with `Client(url, log_level="info")` (or another level). A level that is not one of `debug`, `info`, `notice`, `warning`, `error`, `critical`, `alert`, `emergency` gets `400 Bad Request` with `-32602`. Legacy versions apply no level filter, and `logging/setLevel` answers an empty result but changes nothing, since no state outlives a request. At every version a notification sent while the response is being prepared, such as a log message from an `on_response_prepare` hook or from a task it starts, is dropped. 2026-07-28 deprecates Logging; the library keeps it while the spec does.

## Cancellation

At 2026-07-28 a client cancels a request by closing its response stream, and the server must treat that as cancellation (MCP 2026-07-28, Streamable HTTP, Cancellation). The server checks once a second whether the client of a 2026-07-28 request is still connected, in SSE and JSON modes, and cancels the request once it is gone: the tool gets `asyncio.CancelledError` at its next `await`, and the client gets nothing more for that request. Work that must finish anyway goes into `asyncio.shield()`:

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

A sync tool (`def` instead of `async def`) cannot be interrupted: it runs in the event loop until it returns, and its result is dropped.

A request at a legacy version (2025-11-25, 2025-06-18, 2025-03-26) runs to completion after its client disconnects, since those revisions say a disconnect is not a cancellation; what it sends after the disconnect is dropped. Both hold under aiohttp's `handler_cancellation=True`, which cancels the handler when the client disconnects: a 2026-07-28 request is cancelled with it, a legacy one runs on. Any other cancel of the handler, such as a timeout in the application's middleware, cancels the request at every version; one that comes less than a second after the client has gone is taken for the disconnect.

See [Shutdown](http.md#shutdown) for the requests a shutdown cancels.

A client is gone once its connection is closed, by either side's FIN or RST: a client that half-closes its side and keeps reading counts as gone too. One that vanishes without closing it, such as when its network drops, is noticed only when the operating system reports the connection lost: once an SSE stream is open its pings make that happen sooner; before that, and in JSON mode, nothing is written until the response, and only TCP keepalive ends the connection.

## Subscriptions

A 2026-07-28 client can open a subscription with `subscriptions/listen`. The server supports no notification type yet ([#189](https://github.com/kulapard/aiohttp-mcp/issues/189)), so it acknowledges every subscription with an empty `notifications` filter and sends nothing more on it. The stream is always SSE, also with `json_response=True`, and stays open until the client closes it, which cancels it as any 2026-07-28 request: the server notices the close within about a second. When the application shuts down, each subscription gets its completion result and its stream closes, so shutdown does not wait for them; the server sends no `notifications/cancelled` for it, which the 2026-07-28 schema confines to stdio. See [Shutdown](http.md#shutdown) for what sets this up.

## Batches

A client of protocol 2025-03-26 (see [Protocol 2026-07-28](#protocol-2026-07-28) for which clients that is) may post a JSON-RPC batch: a JSON array of requests and notifications. A batch carries at most 100 elements (`MAXIMUM_BATCH_SIZE` in `aiohttp_mcp.admission`); a larger one gets `400 Bad Request` and runs nothing. The requests run concurrently. In SSE mode each response, and each request's notifications, goes out as its own event on one stream, which ends after the last response; with `json_response=True` the client gets one JSON array of the responses, in request order, once the last request has finished. Each request is cancelled as a single 2025-03-26 request is (see [Cancellation](#cancellation) and [Shutdown](http.md#shutdown)): a client that disconnects does not cancel it, shutdown does. Later protocol versions allow only a single message, so a batch at any of them gets `400 Bad Request`.
