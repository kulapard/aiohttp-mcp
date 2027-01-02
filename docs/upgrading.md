# Upgrading from 0.7.x

1.0 implements MCP itself instead of delegating to FastMCP, and serves without sessions. An application that needs sessions stays on 0.7.x, which gets security fixes only, for six months after 1.0.0.

This page lists what an application changes. [CHANGELOG.md](../CHANGELOG.md) has every change.

## Sessions

Stateful mode is removed, with no deprecation period.

In 0.7.x the Streamable HTTP transport was stateful unless given `stateless=True`. An application that chose this transport without that argument loses its sessions as well: no `Mcp-Session-Id`, no `GET` stream, no `DELETE` and no `Last-Event-ID` (see [No Sessions](http.md#no-sessions) and [HTTP Methods](http.md#http-methods)).

| Remove | From |
|---|---|
| `stateless` | `build_mcp_app()`, `setup_mcp_subapp()`, `AppBuilder` |
| `event_store` | `AiohttpMCP` |
| the import of `EventStore` | your code |
| `session_idle_timeout`, `InMemoryEventStore` | your code, if you used a 1.0 release candidate |

Passing a removed argument raises `TypeError`, and importing a removed name raises `ImportError`.

## Transport

Streamable HTTP is the only transport. `transport_mode`, `TransportMode`, `AppBuilder.sse_handler` and `AppBuilder.message_handler` are gone.

0.7.x served the HTTP+SSE transport by default (`TransportMode.SSE`). An application that took the default now serves Streamable HTTP at the same path, and its clients must use Streamable HTTP.

## Context

`ctx.request_context` is gone, and so is `lifespan`. A tool that still reads `ctx.request_context` fails when it is called, not when the application starts.

| 0.7.x | 1.0 |
|---|---|
| `ctx.request_context.request` | `ctx.request` |
| `ctx.request_context.lifespan_context.x` | `ctx.app["x"]`, set up in `app.cleanup_ctx` (see [Context Access](context.md#context-access)) |
| the same, set up by the parent application of `setup_mcp_subapp()` | `ctx.request.config_dict["x"]` (see [Resources of a Parent Application](context.md#resources-of-a-parent-application)) |

`Context` takes no type parameters.

## API

| 0.7.x | 1.0 |
|---|---|
| `mcp_registry=` of `build_mcp_app()` and `setup_mcp_subapp()` | `mcp=` |
| `log_level` of `AiohttpMCP` | gone |
| `warn_on_duplicate_resources`, `warn_on_duplicate_tools`, `warn_on_duplicate_prompts` of `AiohttpMCP`, by position | by keyword only |
| `meta` and `structured_output` of `mcp.tool()` and `mcp.add_tool()` | gone; a tool's `outputSchema` follows its return annotation (see [Structured Return Types](results.md#structured-return-types)) |
| the `aiohttp_mcp.types` module | import `Context` and the models from `aiohttp_mcp`, or from `aiohttp_mcp.protocol.models` |
| `AiohttpMCP.completion()`, `AiohttpMCP.custom_route()` | gone |
| `add_resource()` and `add_prompt()` with a FastMCP object | `add_resource(fn, uri, **kwargs)` and `add_prompt(fn, **kwargs)`, with the function |

- `AiohttpMCP` takes only `name`, `instructions` and `debug` by position. A call with four or more positional arguments raises `TypeError`.
- `AiohttpMCP.call_tool()` returns a `CallToolResult` with `content` and, for a tool with an output schema, `structuredContent`, instead of the content blocks alone.

## Registration

These now raise `InvalidSignature` at registration (see [Callable Forms](callable-forms.md#callable-forms)):

- a positional-only parameter;
- `*args` or `**kwargs` of a tool;
- a callable without a signature;
- a resource whose function and URI do not match, or a static resource with a URI that the URL parser used by `resources/list` rejects, such as `notes.txt`;
- an annotation that does not resolve in the module of its function, such as `-> list["Missing"]`, or `Box["Payload"]` for a generic pydantic model;
- an annotation the library does not support, such as a `TypeVar` or a `Callable`.

## Arguments

A parameter without an annotation receives a string such as `"[1]"` as sent, not parsed as JSON. To get the parsed value, annotate it, as `list[int]` or `Any` (see [JSON Strings as Arguments](tools-resources-prompts.md#json-strings-as-arguments)).

## Errors

The client no longer gets the text of an exception other than `ToolError`, from a tool, a resource or a prompt. A tool that raises an exception such as `ValueError("...")` as feedback to the model must raise `ToolError("...")` instead (see [Errors](results.md#errors)).

## Responses

- **Content type:** in SSE mode a request that sends no notification and answers within 15 s, such as `tools/list`, gets `Content-Type: application/json` instead of an SSE stream with one event (see [Response Modes](http.md#response-modes)).
- **Scalars and lists:** at legacy versions a tool that returns one no longer sends `structuredContent` wrapped as `{"result": ...}`, as FastMCP did. A client that read it parses the text instead. That text is one block with the JSON of the value, where FastMCP sent one block per item of a list.
- **Checked results:** a value that does not match the return annotation is a tool error (see [Structured Return Types](results.md#structured-return-types)).

## Browser clients

A request whose `Origin` is not `http` or `https` on `localhost`, `127.0.0.1` or `[::1]` gets `403 Forbidden`, unless `allowed_origins` lists it (see [Allowed Origins](http.md#allowed-origins)).

## Custom handlers

An application that routes to `AppBuilder.streamable_http_handler` from its own handler calls `app_builder.end_requests_on_shutdown(app)` (see [Shutdown](http.md#shutdown)).

## 2026-07-28 clients

The official `mcp` client uses 2026-07-28 by default (see [Protocol 2026-07-28](protocol.md#protocol-2026-07-28)):

- Replace every instance of a multi-instance deployment at once.
- Create the client with a `log_level` to get `ctx.info()` and the other log messages.
- Put work that must finish into `asyncio.shield()` (see [Cancellation](protocol.md#cancellation)).

## Requirements

Lift a pin below the lower bounds in [Requirements](../README.md#requirements). The bound of `pydantic` is the one 0.7.x already needed through `mcp`.

`mcp` and `anyio` are no longer installed with aiohttp-mcp. Install them yourself if your code imports them.
