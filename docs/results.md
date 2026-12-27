# Results and Errors

Examples that do not create their own `mcp` register on the `AiohttpMCP` of the [Quick Start](../README.md#quick-start) and use its imports.

## Structured Return Types

A tool can return a Pydantic `BaseModel` or a `dataclass`. The value is serialized to JSON, and the tool gets an `outputSchema` in `tools/list`:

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

The return annotation decides both what is checked and what the client gets:

| | Return annotation with an output schema | Return annotation without one |
|---|---|---|
| Which | models, dataclasses, `TypedDict`, `dict[str, ...]`, scalars, lists, unions such as `int \| None` | none at all, `str`, `bytes`, `None`, `Any`, content blocks |
| Checked | yes, at every protocol version; a value that does not match is a tool error | no |
| Text the client gets | one block with the value's JSON | a string or UTF-8 `bytes` as text, a content block as that block, any other value as its JSON |

With an output schema:

- The value is serialized as the annotation declares. A field it does not declare stays out, such as one that a subclass of the model adds.
- The JSON of a `list[str]` is `["a","b"]`, of `None` it is `null`, and of a `str | None` it is `"hi"`, with quotes.

`str`, `bytes`, `None` and `Any` have no output schema because `structuredContent` would only repeat the text.

#### Output schema by protocol version

`outputSchema` is the JSON Schema of the return annotation. The version a client uses decides which tools publish it. Those tools also send the value as `structuredContent`, next to the text.

| Version | Tools that publish `outputSchema` |
|---|---|
| 2026-07-28 | All with an output schema, since this version allows any JSON value as `structuredContent`: `int`, `list[str]`, `int \| None`, recursive models and the object types below |
| 2025-06-18 and 2025-11-25 | Only those whose schema has `type: "object"` at the root, as these versions require: `BaseModel`, `dataclass`, `TypedDict`, `dict[str, ...]`. Scalars, lists, `Optional[...]` and recursive models, whose schema root is a `$ref`, do not |
| 2025-03-26 | None: this version has no `outputSchema` |

At 2026-07-28 a tool declared `-> int | None` that returns `None` sends `"structuredContent": null`.

#### Content blocks

The content blocks are `TextContent`, `ImageContent`, `AudioContent`, `EmbeddedResource` and `ResourceLink`. A return annotation of blocks has no output schema: a block alone, in a list, `Sequence`, `Iterable` or a generator annotation such as `AsyncIterator`, or in a union, also through a type alias.

- **A block, or a `list` or tuple of blocks,** goes to `content` as it is, so an image reaches the client as an image. It has the fields the client's version defines (see [Fields by Protocol Version](#fields-by-protocol-version)).
- **A list that holds a block, or is declared to,** sends each item as a block of its own.
- **A tool declared to return a `tuple[...]`** has an `outputSchema`, and its blocks are data.
- **A model declared next to a block,** as in `-> User | TextContent`, has no `outputSchema`. It goes out unchecked, with every field it has, also those of a subclass.
- **A `ResourceLink` for a 2025-03-26 client** goes out as a text block `<name>: <uri>`, in `tools/call` and `prompts/get` alike, since that version has no `resource_link` block. [Protocol 2026-07-28](protocol.md#protocol-2026-07-28) says which clients use that version.

#### NaN and infinity

A float that is NaN or infinite is a tool error, since JSON cannot carry it.

There is one limit. Under a serializer without a return type (`field_serializer`, `PlainSerializer`, `WrapSerializer`, a wrap `model_serializer`) pydantic writes the float as `null` before the server sees it, and `null` goes out against `"type": "number"`. Give the serializer a return type, `-> float`, to get the tool error.

#### Models changed after construction

The server checks the value against the return type when it converts it, but pydantic does not validate an instance of a model or dataclass again. These values therefore go out although they break a constraint:

- a model changed after construction, such as `x.n = -1` for `n: int = Field(gt=0)`;
- a stdlib dataclass built with such a value, which nothing validates.

With `model_config = ConfigDict(validate_assignment=True)` such an assignment raises inside the tool, and the call becomes a tool error. This covers only assignment to the model's own fields. It does not cover `model_construct()`, `model_copy(update=...)`, a change inside a list or dict field, or a nested model without the setting.

#### Calling tools from Python

- `mcp.list_tools()` returns each tool with its full `outputSchema`.
- `mcp.call_tool(name, arguments)` returns a `CallToolResult` with `content` and `structuredContent`, which is `None` for a tool without an output schema.

Both give what the function gives, before the server converts it for a client.

### Images and Audio

To return an image or audio, wrap its raw bytes in `PNG` or `WAV`. The client gets an `ImageContent` with `image/png` or an `AudioContent` with `audio/wav`, at every version:

```python
from aiohttp_mcp import PNG


@mcp.tool()
async def chart(query: str) -> PNG:
    return PNG(data=await render_chart(query))
```

- `data` must be `bytes`. The library does not check that they are a PNG or WAV file.
- `PNG` and `WAV` count as [content blocks](#content-blocks): they have no `outputSchema`, also in a list or union, next to other blocks.
- Return several in a list. As with other blocks, a declared `tuple[...]` or a field of a model is data, and data cannot hold raw bytes.
- For another format, build `ImageContent` or `AudioContent` from `aiohttp_mcp.protocol.models` with base64 `data`.
- Only tools can return them. A resource or prompt declared to return one is refused with `InvalidSignature`. A resource returns the `bytes` themselves, with a `mime_type`.

### Fields by Protocol Version

A function returns the same classes whatever version the client uses. The server sends each client only the fields the client's version defines, in tools, resources, prompts, content blocks and prompt messages, and removes the rest:

- **2025-03-26:** no `title` (except in a tool's `annotations`), `icons`, `annotations.lastModified`, nor `_meta` on anything but a result itself
- **2025-06-18:** no `icons`
- **every version:** no field that a subclass of an MCP class declares

**Your own data** goes into `_meta`, whose contents are not changed: `TextContent(text="hi", _meta={"example.com/score": 1})`. The classes refuse a field they do not declare, such as `TextContent(text="hi", score=1)` or `mimetype=` for `mimeType=`, with `pydantic.ValidationError`.

**Serializers of a subclass** apply only to a content block that the function returns itself. An object nested in another one is serialized by the class its field declares, as in any pydantic model. Examples are the content of a `PromptMessage`, the `resource` of an `EmbeddedResource` and the `content` of a `CallToolResult`. What the serializer of a subclass hides there reaches the client, so remove such a value before you build the object.

**To see what is removed,** use `AiohttpMCP(debug=True)`, or set the logger `aiohttp_mcp.protocol.versions` to `DEBUG`. Each removed field and replaced block is logged by its path in the result, without its value, such as `Protocol 2025-06-18: removed content[0].icons`. The own fields of a subclass of a nested object do not reach a client either, but they are not logged.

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

The text of any other exception can hold details of the server, such as a connection string or a path. The client therefore gets a fixed message, and the server log gets the exception with its traceback:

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

When you call these from Python:

- `mcp.call_tool()` raises `ToolError` with the same text, and with the original exception as its `__cause__`.
- `mcp.read_resource()` and `ctx.read_resource()` raise `ResourceNotFoundError` for a resource that does not exist. Its `uri` is the URI that was read.
