# Tools, Resources and Prompts

Examples that do not create their own `mcp` register on the `AiohttpMCP` of the [Quick Start](../README.md#quick-start) and use its imports.

A decorator on `AiohttpMCP` registers a function as a tool, a resource or a prompt, and its docstring becomes the description clients see unless the decorator gets a `description`:

```python
from aiohttp import web

from aiohttp_mcp import AiohttpMCP, build_mcp_app

mcp = AiohttpMCP()


@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


@mcp.resource("greeting://{name}")
def greeting(name: str) -> str:
    """A greeting for a name."""
    return f"Hello, {name}!"


@mcp.prompt()
def review_code(code: str, language: str = "Python") -> str:
    """Ask for a review of a piece of code."""
    return f"Review this {language} code and list its bugs:\n\n{code}"


web.run_app(build_mcp_app(mcp, path="/mcp"))
```

A tool's parameters, except an injected `Context` (see [Context Access](context.md#context-access)), become its input schema, from their type hints. A resource URI with `{name}` in it is a template, whose parts fill the parameters of the same name. A prompt's parameters that a client passes by name, which leaves out `*args`, `**kwargs` and an injected `Context`, become its arguments, required when they have no default.

The annotations of a resource or prompt decide what its function receives and what a client gets, as those of a tool do (see [Structured Return Types](results.md#structured-return-types)). URI parameters and prompt arguments arrive as strings and are converted: `n: int` gets `5` for `"5"`, and a list or a model is read from its JSON. A prompt argument that does not convert gets `-32602`; a URI whose parameter does not convert matches no resource, unless a template registered later takes it. A result whose annotation has an output schema is checked against it and sent without the fields the annotation does not declare, and one that does not match gets `-32603`. What each kind of value becomes:

| The function returns | A resource sends | A prompt sends |
|---|---|---|
| a string | the string, `text/plain` | one user message with the string |
| `bytes` | a base64 `blob`, `application/octet-stream` | one user message with the text they hold |
| any other data | its JSON, `application/json` | one user message with its JSON |
| a content block, or a list of them | its JSON, `application/json` | one user message for each block |
| `PNG` or `WAV`, declared so | refused at registration: only a tool can return them | refused at registration |
| `GetPromptResult`, a `PromptMessage` or a list of them (`aiohttp_mcp.protocol.models`), declared so, also in a union, or without an annotation | its JSON, `application/json` | those messages |

A resource registered with a `mime_type` sends that one instead.

`resources/list` sends the URI of a resource normalized: `https://example.com/` for `https://example.com`, `file:///my%20notes.txt` for `file:///my notes.txt`. Both forms read the resource.

## Functions in Other Modules

A decorator registers its function when Python imports the module that holds it. `setup_mcp_subapp()` imports the modules you name in `package_names`: a package with all its modules and subpackages, or a single module.

```python
setup_mcp_subapp(app, mcp, prefix="/mcp", package_names=["my_app.tools"])
```

Without `package_names` it imports every package, a directory with an `__init__.py`, next to the script that Python runs, with all modules in it, whether they register anything or not: a `tests` package there is imported too. How the server is started therefore decides what it finds:

- `python main.py`: the packages next to `main.py`.
- `python -m my_app`: it looks inside `my_app`, but imports `my_app/tools/` under the bare name `tools`. Usually there is no such package, so it logs an error and registers nothing. If another package named `tools` can be imported, it imports that one, with all its modules.
- a launcher in another directory, such as `gunicorn`: none of your packages.

Name the packages in the last two cases, and to keep other packages from being imported; `package_names=[]` imports nothing. When a module raises `ImportError`, the error is logged at `ERROR` and the import goes on after it, for a package without the modules in it: functions registered before the error stay available to clients, later ones are missing. Any other exception comes out of `setup_mcp_subapp()`.

`build_mcp_app()` and `AppBuilder` import nothing: import the modules yourself.

## JSON Strings as Arguments

Some clients send an array or an object as a JSON string, `"[1,2]"` for a `list[int]`. When a string argument of a tool holds a JSON array, object or `null`, the server parses it if the parameter's schema in `inputSchema` allows that type, and otherwise passes it on as sent: `str | None` receives the text `{"a":1}`, and `Json[list[int]]` decodes the string itself. A parameter without an annotation is published as a string, so it receives the string.

## Resource Composition

Tools can read registered resources during execution via `ctx.read_resource(uri)`, avoiding logic duplication:

```python
from aiohttp_mcp import AiohttpMCP, get_current_context

mcp = AiohttpMCP()


@mcp.resource("config://{service}")
async def get_config(service: str) -> str:
    """Service configuration exposed as a resource."""
    return load_config(service)  # load_config stands for your own code


@mcp.tool()
async def deploy_config(service: str) -> str:
    """Return the config a deployment of the service would use, read from its resource."""
    ctx = get_current_context()
    [config] = await ctx.read_resource(f"config://{service}")  # the resource's contents: one text item here
    return f"{service} deploys with {config.text}"
```

This calls back into the resource registry using the same URI that MCP clients use — tools only need the URI, not a direct reference to the resource function.

## Server Name and Version

`name` and `version`, the version of your server rather than of the MCP protocol, identify your server to clients:

```python
mcp = AiohttpMCP(name="weather", version="2.1.0")
```

Clients get them as `serverInfo`: in the `initialize` result, and in the `_meta` of every result served at 2026-07-28, `server/discover` included (`io.modelcontextprotocol/serverInfo`). Without them the server reports `aiohttp-mcp` and `1.0.0`. A `version` that is not a string raises `pydantic.ValidationError` when `AiohttpMCP` is created. The value is self-reported, meant for display, logging and debugging: clients should not change their behavior or base security decisions on it (2026-07-28, Schema, `ResultMetaObject`).
