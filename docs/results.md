# Results and Errors

Examples that do not create their own `mcp` register on the `AiohttpMCP` of the [Quick Start](../README.md#quick-start) and use its imports.

## Structured Return Types

Tools can return Pydantic `BaseModel` or `dataclass` instances — they are automatically serialized to JSON and generate `outputSchema` in `tools/list` responses:

```python
import dataclasses
from pydantic import BaseModel
from aiohttp_mcp import AiohttpMCP

mcp = AiohttpMCP()


@dataclasses.dataclass
class UserData:
    name: str
    email: str
    age: int = 25


class UserResult(BaseModel):
    id: str
    name: str
    email: str


@mcp.tool()
async def build_user(data: UserData) -> UserResult:
    """Build a user record from the input, with a fixed example ID."""
    # Input: dataclass validated from dict/JSON automatically
    # Output: BaseModel serialized to JSON, outputSchema auto-generated
    return UserResult(id="123", name=data.name, email=data.email)
```

A tool whose return annotation has an output schema is checked against it at every protocol version, also at those that cannot publish the schema: the value is serialized as the annotation declares, so a field it does not declare stays out, such as those of a subclass of the model. The value goes out as one text block with its JSON: `["a","b"]` for a `list[str]`, `null` for `None`, `"hi"` with quotes for a `str | None`. A value that does not match the annotation is reported as a tool error.

A tool without an output schema (no return annotation, `str`, `bytes`, `None`, `Any`, or content blocks) is not checked, and its value goes out by what it is: a string or UTF-8 `bytes` as text, a content block as that block, and any other value as its JSON. In a list that holds a content block, or is declared to, each item is a block of its own.

`outputSchema` is the JSON Schema of the return annotation. Which tools publish it, and send the value as `structuredContent` next to the text, depends on the protocol version a client uses:

- **2025-06-18 and 2025-11-25:** only a schema with `type: "object"` at the root, as these versions require: `BaseModel`, `dataclass`, `TypedDict`, `dict[str, ...]`. Scalars, lists, `Optional[...]` and recursive models (their schema root is a `$ref`) get none. 2025-03-26 has no `outputSchema`.
- **2026-07-28:** any return type, since this version allows any JSON value as `structuredContent`: `int`, `list[str]`, `int | None`, recursive models and the object types above. A tool declared `-> int | None` that returns `None` sends `"structuredContent": null`.

At every version, `str`, `bytes`, `None` and `Any` get no schema, since `structuredContent` would only repeat the text. Content blocks (`TextContent`, `ImageContent`, `AudioContent`, `EmbeddedResource`, `ResourceLink`) get none either, alone or in a list, `Sequence`, `Iterable`, a generator annotation such as `AsyncIterator`, or union (also through a type alias). A block, or a `list` or tuple of blocks, goes to `content` as it is, with the fields the client's version defines (see [Fields by Protocol Version](#fields-by-protocol-version)), so an image reaches the client as an image; a tool declared to return a `tuple[...]` has an `outputSchema`, and its blocks are data. A model declared next to a block, as in `-> User | TextContent`, has no `outputSchema`, so it goes out unchecked and with every field it has, also those of a subclass. The exception is a `ResourceLink` sent to a 2025-03-26 client (see [Protocol 2026-07-28](protocol.md#protocol-2026-07-28) for which clients that is): that revision has no `resource_link` block, so the link goes out in its place as a text block `<name>: <uri>`, in `tools/call` and `prompts/get` alike.

A float that is NaN or infinite is a tool error too, since JSON cannot carry it, with one limit: under a serializer without a return type (`field_serializer`, `PlainSerializer`, `WrapSerializer`, a wrap `model_serializer`) pydantic writes it as `null` before the server sees it, and `null` goes out against `"type": "number"`. Give the serializer a return type (`-> float`) to get the tool error.

The value is checked against the return type when it is converted, and an instance of a model or dataclass is sent as it is: pydantic does not validate it again. A model changed after construction, such as `x.n = -1` for `n: int = Field(gt=0)`, goes out with the value that breaks the constraint, and so does a stdlib dataclass built with such a value, which nothing validates. `model_config = ConfigDict(validate_assignment=True)` makes such an assignment raise inside the tool, and the call becomes a tool error. It covers assignment to that model's own fields only: not `model_construct()`, `model_copy(update=...)`, a change inside a list or dict field, or a nested model without the setting.

`mcp.list_tools()` returns each tool with its full `outputSchema`, and `mcp.call_tool(name, arguments)` a `CallToolResult` with `content` and, for a tool with an output schema, `structuredContent` (`None` for any other tool): what the function gives, before the server converts it for a client.

### Images and Audio

To return an image or audio, wrap its raw bytes in `PNG` or `WAV`. The client gets an `ImageContent` with `image/png` or an `AudioContent` with `audio/wav`, at every version:

```python
from aiohttp_mcp import PNG


@mcp.tool()
async def chart(query: str) -> PNG:
    return PNG(data=await render_chart(query))
```

They count as content blocks: no `outputSchema`, also in a list or union, next to other blocks. As with other blocks, a declared `tuple[...]` or a field of a model is data, which cannot hold raw bytes: use a list. `data` must be `bytes`, and the library does not check that they are a PNG or WAV file. For another format, build `ImageContent` or `AudioContent` from `aiohttp_mcp.protocol.models` with base64 `data`. Only tools can return `PNG` and `WAV`: a resource or prompt declared to return one is refused with `InvalidSignature`. A resource returns the `bytes` themselves, with a `mime_type`.

### Fields by Protocol Version

A function returns the same classes whatever version the client uses. The server sends each client only the fields the client's version defines, in tools, resources, prompts, content blocks and prompt messages, and removes the rest:

- **2025-03-26:** no `title` (except in a tool's `annotations`), `icons`, `annotations.lastModified`, nor `_meta` on anything but a result itself
- **2025-06-18:** no `icons`
- **every version:** no field that a subclass of an MCP class declares

The classes refuse a field they do not declare, such as `TextContent(text="hi", score=1)` or `mimetype=` for `mimeType=`, with `pydantic.ValidationError`. Put your own data into `_meta`, as `TextContent(text="hi", _meta={"example.com/score": 1})`: its contents are not changed.

A content block that a function returns is serialized by its own class, so a serializer of a subclass applies. An object nested in another one, such as the content of a `PromptMessage`, the `resource` of an `EmbeddedResource` or the `content` of a `CallToolResult`, is serialized by the class its field declares, as in any pydantic model: a serializer of a subclass does not apply there, and what it hides reaches the client. Remove such a value before you build the object.

With `AiohttpMCP(debug=True)`, or the logger `aiohttp_mcp.protocol.versions` at `DEBUG`, each removed field and replaced block is logged by its path in the result, such as `Protocol 2025-06-18: removed content[0].icons`, without its value. The own fields of a subclass of a nested object do not reach a client either, but are not logged.

## Errors

To tell the model what went wrong, so that it can correct its call, raise `ToolError` in a tool. The client gets its text:

```python
from datetime import date

from aiohttp_mcp import ToolError


@mcp.tool()
def book(day: date) -> str:
    """Book a table."""
    if day < date.today():
        raise ToolError(f"{day} is in the past: pick a later day")
    return f"Booked for {day}"
```

When a resource function finds that the requested resource does not exist, such as no record with the id in the URI, raise `ResourceNotFoundError` in it, without arguments. The client gets the same error as for a URI that no resource or template matches:

```python
from aiohttp_mcp import ResourceNotFoundError

REPORTS = {1: "Sales went up"}


@mcp.resource("report://{id}")
def report(id: int) -> str:
    """A report by its number."""
    if id not in REPORTS:
        raise ResourceNotFoundError()
    return REPORTS[id]
```

The text of any other exception can hold details of the server, such as a connection string or a path, so the client gets a fixed message and the server log gets the exception with its traceback:

| What fails | The client gets |
|---|---|
| A tool raises `ToolError` | a tool error (`isError: true`) with its text |
| The arguments of a tool do not match its input schema | a tool error with the validation error |
| A tool raises any other exception | a tool error, `Error executing tool '<name>'` |
| The result of a tool does not match its output schema | a tool error, `Tool output does not match its output schema` |
| The result of a tool without an output schema cannot be serialized | a tool error, `Failed to serialize tool output` |
| No resource or template matches the URI, or the resource raises `ResourceNotFoundError()` | `-32602` at 2026-07-28, `-32002` at legacy versions: `Unknown resource: <uri>`, with the URI in `data` |
| A resource raises any other exception, `ToolError` included, or does not catch the `ResourceNotFoundError` of another resource it reads | `-32603`, `Internal error` |
| A prompt raises any exception, or the result of a resource or prompt does not match its annotation | `-32603`, `Internal error` |
| Anything else fails in the server, such as writing a response that is not valid Unicode | `-32603`, `Internal error` |

`mcp.call_tool()` raises `ToolError` with the same text, and the original exception as its `__cause__`. `mcp.read_resource()` and `ctx.read_resource()` raise `ResourceNotFoundError` for a resource that does not exist, with the URI that was read as its `uri`.
