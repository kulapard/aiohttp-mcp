# HTTP and Deployment

Examples that do not create their own `mcp` register on the `AiohttpMCP` of the [Quick Start](../README.md#quick-start) and use its imports.

## Response Modes

In SSE mode (the default) a response waits for the request's first message. A result or an error goes out as one JSON object; a notification opens the SSE stream, which then carries the request's notifications and its result; a tool that sends nothing for 15 s gets the stream opened then, so that pings keep the connection alive. MCP clients accept either content type.

With `json_response=True` the server answers a request with JSON alone, once the request has finished, and drops its notifications, so a tool's `ctx.info()` and `ctx.report_progress()` reach no client (for subscriptions and batches, see [Subscriptions](protocol.md#subscriptions) and [Batches](protocol.md#batches)). `setup_mcp_subapp()` and `AppBuilder` take the same argument:

```python
app = build_mcp_app(mcp, path="/mcp", json_response=True)
```

## Authentication

The server checks no credentials. To require them, route the MCP path to a handler of your own that checks each request before it passes the request on. This one resolves the request's bearer token to a user, answers `401 Unauthorized` when the token belongs to no user, and records the verified user on the request. `user_for_token()` stands for your own lookup, such as a query of your token store: it returns the user's ID, or `None` for a token that belongs to no user.

```python
from aiohttp import web

from aiohttp_mcp import AiohttpMCP, AppBuilder

mcp = AiohttpMCP()
app_builder = AppBuilder(mcp=mcp, path="/mcp")


async def authenticated_handler(request: web.Request) -> web.StreamResponse:
    """Pass the request to MCP only if its bearer token belongs to a user, and record that user on it."""
    scheme, _, token = request.headers.get("Authorization", "").partition(" ")
    user_id = await user_for_token(token) if scheme.lower() == "bearer" and token else None
    if user_id is None:
        raise web.HTTPUnauthorized(headers={"WWW-Authenticate": "Bearer"})
    request["user_id"] = user_id  # the verified user, for tools to read
    return await app_builder.streamable_http_handler(request)


app = web.Application()
app.router.add_route("*", "/mcp", authenticated_handler)
app_builder.end_requests_on_shutdown(app)  # see Shutdown
web.run_app(app)
```

Tools read the verified user as `ctx.request["user_id"]`, which only this handler sets, and the rest of the request from `ctx.request` (see [Context Access](context.md#context-access)). [`examples/server_auth.py`](../examples/server_auth.py) checks a bearer token or an API key inside a tool instead, and shows which headers and cookies a request has.

Do not return the values of request headers or cookies from a tool: its result goes to the client and its model, and the user or a gateway may have put credentials on the request.

## Allowed Origins

The server checks the `Origin` header of every request before anything else, as MCP's Streamable HTTP transport requires against DNS rebinding: a web page that rebinds its own domain to `127.0.0.1` could otherwise call a server on your machine. A request whose `Origin` is not allowed gets `403 Forbidden` with a JSON-RPC error without an `id`. A request without `Origin`, as non-browser clients such as the official `mcp` client send it, always passes.

`allowed_origins`, on `build_mcp_app()`, `setup_mcp_subapp()` and `AppBuilder`, decides which origins pass:

| Value | Allowed origins |
|---|---|
| `None` (default) | `http` or `https` on `localhost`, `127.0.0.1` and `[::1]`, any port |
| a list | exactly those origins, such as `["https://app.example.com"]` |
| a list with `"*"` | any origin, for a server whose proxy already checks it |

A browser app on another domain, or served by the same application, must be listed: its pages send `Origin` on a `POST`, and the server does not accept an origin because it equals the `Host` header, since under DNS rebinding both name the attacker's domain. Write each origin as the browser sends it, `scheme://host` with a port only when it is not the default, in lowercase and with no trailing slash: the list is matched exactly. Pass a list or tuple, not a single string, which raises `TypeError`. `Origin: null`, which sandboxed pages and `file://` documents send, passes only with `"*"`: any web page can send it from a sandboxed frame, so listing `"null"` does not allow it. A request with more than one `Origin` header gets 403, since an origin is one value (RFC 6454, section 7.3).

```python
app = build_mcp_app(mcp, path="/mcp", allowed_origins=["https://app.example.com"])
```

The check does not add CORS headers. A browser app on another origin needs the application to set `Access-Control-Allow-Origin` and to answer the CORS preflight `OPTIONS` itself, for example in a middleware: the MCP handler answers `OPTIONS` from an allowed origin with `405 Method Not Allowed`.

## No Sessions

The server keeps no state between requests, at every protocol version: it serves each `POST` on its own, never sends an `Mcp-Session-Id` header and ignores one a client sends. Any instance of a load-balanced or multi-instance deployment can serve any request (for upgrades, see [Protocol 2026-07-28](protocol.md#protocol-2026-07-28)). Notifications a tool sends while it runs, such as `ctx.info()` and `ctx.report_progress()`, reach the client on the SSE stream of that tool's request.

## HTTP Methods

`GET` and `DELETE` from an allowed origin (see [Allowed Origins](#allowed-origins)) get `405 Method Not Allowed` with `Allow: POST`: there is no standalone `GET` stream for messages outside a request, no session for `DELETE` to end, and no stream to resume with `Last-Event-ID`. MCP 2026-07-28 removes all three, and 2025-11-25 lets a server leave them out. Applications upgrading from 0.7.x: see [Upgrading from 0.7.x](upgrading.md#upgrading-from-07x).

## Shutdown

A shutdown cancels every request still running, at every version: aiohttp cancels the handlers whose clients are still connected, and the application's clean-up then cancels the requests routed through it that ran on after their client had gone, before the application's own `on_cleanup` and `cleanup_ctx` run, so a tool never uses a resource they have closed. Clean-up waits until every cancelled tool has stopped, without a time limit: a tool whose clean-up awaits holds back the application's clean-up until it ends.

`AppBuilder.end_requests_on_shutdown(app)` sets this up together with the end of the subscriptions (see [Subscriptions](protocol.md#subscriptions)), and ends only the subscriptions and requests routed through `app`; `build_mcp_app()`, `setup_mcp_subapp()`, `AppBuilder.build()` and `AppBuilder.setup_routes()` call it. An application that routes to `AppBuilder.streamable_http_handler` from its own handler calls it itself, before the application starts ([`examples/server_custom.py`](../examples/server_custom.py), and [Authentication](#authentication) for the whole application around this snippet):

```python
app_builder = AppBuilder(mcp=mcp, path="/mcp")
app.router.add_route("*", "/mcp", authenticated_handler)  # calls app_builder.streamable_http_handler
app_builder.end_requests_on_shutdown(app)
```

Without it, its subscriptions get no completion result and hold shutdown for twice aiohttp's shutdown timeout (120 seconds at the default 60), until aiohttp cancels them. A subscription whose handler is still awaiting something before the subscription starts when shutdown starts, such as an async middleware, misses the hook the same way.

A sub-application cleans up after its parent's `cleanup_ctx`, so one added by hand with `app.add_subapp(prefix, build_mcp_app(mcp, is_subapp=True))` cancels its requests only after the parent's resources have closed: use `setup_mcp_subapp()`, or build it with an `AppBuilder` and call `app_builder.end_requests_on_shutdown(parent)`.
