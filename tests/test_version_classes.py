"""What a client at each protocol version gets: only the fields its ``schema.json`` defines (issue #257).

``schemas/`` holds the official files, unchanged, from commit 8c5d07c80753556fa05e3f0445da224241a0c094 of
https://github.com/modelcontextprotocol/modelcontextprotocol (``schema/<version>/schema.json``).
"""

import inspect
import json
import logging
import pathlib
from collections.abc import Iterator
from typing import Any, get_args

import pytest
from pydantic import AnyUrl, BaseModel, TypeAdapter, field_serializer

from aiohttp_mcp.protocol.models import (
    VERSION_RULES,
    Annotations,
    AudioContent,
    BlobResourceContents,
    Content,
    EmbeddedResource,
    ErrorData,
    GetPromptResult,
    Icon,
    ImageContent,
    Implementation,
    Prompt,
    PromptArgument,
    PromptMessage,
    ResourceLink,
    TextContent,
    TextResourceContents,
    Tool,
    ToolAnnotations,
    ToolExecution,
)
from aiohttp_mcp.protocol.registry import Registry
from aiohttp_mcp.protocol.server import MCPServer
from aiohttp_mcp.protocol.versions import VERSION_MODULES, dump_for_version

from .utils import request_result

VERSIONS = list(VERSION_RULES)
# Fields whose content is not the server's to describe or change
OPAQUE = {"_meta", "inputSchema", "outputSchema", "structuredContent"}


def _official(version: str) -> dict[str, Any]:
    schema = json.loads((pathlib.Path(__file__).parent / "schemas" / f"{version}.json").read_text(encoding="utf-8"))
    definitions: dict[str, Any] = schema.get("$defs") or schema["definitions"]
    return definitions


OFFICIAL = {version: _official(version) for version in VERSIONS}


# -- The classes against schema.json --


def _shape(schema: dict[str, Any], definitions: dict[str, Any]) -> Any:
    """A property's type in the terms both schemas share: the class it names, its values, or its JSON type.

    A union of blocks and an enum are read through, since only one side may name them.
    """
    if "$ref" in schema:
        name = schema["$ref"].rsplit("/", 1)[1]
        target = definitions[name]
        return name if "properties" in target else _shape(target, definitions)
    if "anyOf" in schema:
        # Pydantic adds null to an optional field, which the server leaves out instead of sending
        shapes = {_shape(s, definitions) for s in schema["anyOf"] if s != {"type": "null"}}
        return shapes.pop() if len(shapes) == 1 else frozenset(shapes)
    if "const" in schema or "enum" in schema:
        return frozenset(schema.get("enum", [schema.get("const")]))
    if "oneOf" in schema:
        return _shape({"anyOf": schema["oneOf"]}, definitions)
    return ("array", _shape(schema["items"], definitions)) if schema["type"] == "array" else schema["type"]


def _fields(definition: dict[str, Any], definitions: dict[str, Any]) -> dict[str, Any]:
    return {
        name: "opaque" if name in OPAQUE else _shape(schema, definitions)
        for name, schema in definition["properties"].items()
    }


CLASSES = [
    pytest.param(version, name, cls, id=f"{version}-{name}")
    for version, module in VERSION_MODULES.items()
    for name, cls in inspect.getmembers(module, inspect.isclass)
    if cls.__module__ == module.__name__
]


@pytest.mark.parametrize(("version", "name", "cls"), CLASSES)
def test_class_has_the_fields_of_the_official_schema(version: str, name: str, cls: type[BaseModel]) -> None:
    official = OFFICIAL[version][name]
    ours = cls.model_json_schema(mode="serialization")

    assert _fields(ours, ours.get("$defs", {})) == _fields(official, OFFICIAL[version])
    # The class fills in resultType, which serialization mode counts as required, as the official schema does
    required = {field.alias or key for key, field in cls.model_fields.items() if field.is_required()}
    filled_in = {"resultType"} if version == "2026-07-28" and name == "GetPromptResult" else set()
    assert required | filled_in == set(official.get("required", []))


def _models_in(annotation: Any) -> Iterator[type[BaseModel]]:
    if inspect.isclass(annotation) and issubclass(annotation, BaseModel):
        yield annotation
    for arg in get_args(annotation):
        yield from _models_in(arg)


@pytest.mark.parametrize(("version", "name", "cls"), CLASSES)
def test_nested_classes_are_of_the_same_version(version: str, name: str, cls: type[BaseModel]) -> None:
    nested = [model for field in cls.model_fields.values() for model in _models_in(field.annotation)]

    assert {model.__module__ for model in nested} <= {VERSION_MODULES[version].__name__}
    assert cls.__bases__ == (BaseModel,)


@pytest.mark.parametrize("version", VERSIONS)
def test_every_public_entity_the_official_schema_has_has_a_class(version: str) -> None:
    public = {
        *("Annotations", "AudioContent", "BlobResourceContents", "EmbeddedResource", "GetPromptResult", "Icon"),
        *("ImageContent", "Implementation", "Prompt", "PromptArgument", "PromptMessage", "Resource", "ResourceLink"),
        *("ResourceTemplate", "TextContent", "TextResourceContents", "Tool", "ToolAnnotations", "ToolExecution"),
    }

    assert {p.values[1] for p in CLASSES if p.values[0] == version} == public & OFFICIAL[version].keys()


@pytest.mark.parametrize("version", VERSIONS)
def test_content_blocks_are_those_of_the_official_schema(version: str) -> None:
    ours = TypeAdapter(VERSION_MODULES[version].ContentBlock).json_schema()
    official = OFFICIAL[version]["CallToolResult"]["properties"]["content"]["items"]

    assert _shape(ours, ours["$defs"]) == _shape(official, OFFICIAL[version])


# -- What the server sends --

# Every field the public classes have, and at each level one no version has
EXTRA: dict[str, Any] = {"undefined": "secret"}


def extra(**fields: Any) -> dict[str, Any]:
    """Fields a class does not declare, which a type checker refuses as arguments."""
    return fields


META = {"example.com/key": {"undefined": "kept", "none": None}}
ANNOTATIONS = Annotations(audience=["user"], priority=0.5, lastModified="2027-01-01T00:00:00Z", **EXTRA)
ICON = Icon(src="https://example.com/i.png", mimeType="image/png", sizes=["any"], theme="dark", **EXTRA)
COMMON: dict[str, Any] = {"annotations": ANNOTATIONS, "_meta": META, **EXTRA}
URI = AnyUrl("file:///notes.txt")
LINK = ResourceLink(
    name="notes", title="Notes", uri=URI, description="d", mimeType="text/plain", size=1, icons=[ICON], **COMMON
)
BLOCKS: list[Content] = [
    TextContent(text="hi", **COMMON),
    ImageContent(data="aGk=", mimeType="image/png", **COMMON),
    AudioContent(data="aGk=", mimeType="audio/wav", **COMMON),
    EmbeddedResource(
        resource=TextResourceContents(uri=URI, mimeType="text/plain", text="t", _meta=META, **EXTRA), **COMMON
    ),
    EmbeddedResource(
        resource=BlobResourceContents(uri=URI, mimeType="text/plain", blob="aGk=", _meta=META, **EXTRA), **COMMON
    ),
    LINK,
]


@pytest.fixture
def server() -> MCPServer:
    registry = Registry()

    def blocks() -> list[Content]:
        return BLOCKS

    def prompt(x: str = "") -> GetPromptResult:
        messages = [PromptMessage(role="user", content=block, **EXTRA) for block in BLOCKS]
        return GetPromptResult(description="d", messages=messages, _meta=META, **EXTRA)

    def resource() -> str:
        return "text"

    hints = ToolAnnotations(title="T", readOnlyHint=True, **EXTRA)
    registry.register_tool(blocks, title="Blocks", description="d", icons=[ICON], annotations=hints)
    registry.register_prompt(prompt, title="Prompt", description="d", icons=[ICON])
    for uri in ("r://static", "r://{x}"):
        fn = resource if uri == "r://static" else lambda x: x
        registry.register_resource(
            fn, uri, name="r", title="R", mime_type="text/plain", icons=[ICON], annotations=ANNOTATIONS
        )
    return MCPServer(registry=registry)


# Method, params, and the definition of its result
REQUESTS = [
    ("tools/list", {}, "ListToolsResult"),
    ("tools/call", {"name": "blocks"}, "CallToolResult"),
    ("prompts/list", {}, "ListPromptsResult"),
    ("prompts/get", {"name": "prompt"}, "GetPromptResult"),
    ("resources/list", {}, "ListResourcesResult"),
    ("resources/templates/list", {}, "ListResourceTemplatesResult"),
    ("resources/read", {"uri": "r://static"}, "ReadResourceResult"),
]


def _violations(value: Any, schema: dict[str, Any], definitions: dict[str, Any], path: str = "") -> Iterator[str]:
    """The paths in ``value`` that ``schema`` does not define or whose required fields are missing."""
    if "$ref" in schema:
        schema = definitions[schema["$ref"].rsplit("/", 1)[1]]
    if "anyOf" in schema:
        found = [list(_violations(value, branch, definitions, path)) for branch in schema["anyOf"]]
        yield from min(found, key=len)
    elif schema.get("type") == "array":
        for i, item in enumerate(value):
            yield from _violations(item, schema["items"], definitions, f"{path}[{i}]")
    elif "properties" in schema:
        yield from (f"{path}.{name} is missing" for name in schema.get("required", []) if name not in value)
        for name, item in value.items():
            if name not in schema["properties"]:
                yield f"{path}.{name}"
            elif name not in OPAQUE:
                yield from _violations(item, schema["properties"][name], definitions, f"{path}.{name}")
    elif "const" in schema and value != schema["const"]:
        yield f"{path} is {value}"


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("method", "params", "result_name"), REQUESTS, ids=[method for method, _, _ in REQUESTS])
async def test_result_has_only_fields_the_version_defines(
    server: MCPServer, method: str, params: dict[str, Any], result_name: str, version: str
) -> None:
    result = await request_result(server, method, params, version)

    assert list(_violations(result, OFFICIAL[version][result_name], OFFICIAL[version])) == []
    assert "secret" not in json.dumps(result)


@pytest.mark.parametrize("version", VERSIONS)
async def test_result_keeps_every_field_the_version_defines(server: MCPServer, version: str) -> None:
    result = await request_result(server, "tools/call", {"name": "blocks"}, version)

    annotations = {"audience": ["user"], "priority": 0.5}
    meta: dict[str, Any] = {}
    if version != "2025-03-26":
        annotations["lastModified"] = "2027-01-01T00:00:00Z"
        meta = {"_meta": META}
    contents = {"uri": "file:///notes.txt", "mimeType": "text/plain", **meta}
    link: dict[str, Any] = {"type": "text", "text": "notes: file:///notes.txt"}
    if version != "2025-03-26":
        link = {"type": "resource_link", "name": "notes", "title": "Notes", "description": "d", "size": 1, **contents}
        link["annotations"] = annotations
    if version in ("2025-11-25", "2026-07-28"):
        link["icons"] = [
            {"src": "https://example.com/i.png", "mimeType": "image/png", "sizes": ["any"], "theme": "dark"}
        ]
    assert result["content"] == [
        {"type": "text", "text": "hi", "annotations": annotations, **meta},
        {"type": "image", "data": "aGk=", "mimeType": "image/png", "annotations": annotations, **meta},
        {"type": "audio", "data": "aGk=", "mimeType": "audio/wav", "annotations": annotations, **meta},
        {"type": "resource", "resource": {**contents, "text": "t"}, "annotations": annotations, **meta},
        {"type": "resource", "resource": {**contents, "blob": "aGk="}, "annotations": annotations, **meta},
        link,
    ]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(
    ("method", "field"),
    [
        ("tools/list", "tools"),
        ("prompts/list", "prompts"),
        ("resources/list", "resources"),
        ("resources/templates/list", "resourceTemplates"),
    ],
)
async def test_list_keeps_every_field_the_version_defines(
    server: MCPServer, method: str, field: str, version: str
) -> None:
    newest = (await request_result(server, method, {}, "2026-07-28"))[field][0]
    dropped = {"2025-03-26": {"title", "icons"}, "2025-06-18": {"icons"}}

    sent = (await request_result(server, method, {}, version))[field][0]

    assert {"title", "icons"} <= newest.keys()
    assert sent.keys() == newest.keys() - dropped.get(version, set())


# A field of one kind of contents, as an extra on the other: the class decides, not the fields (review of #257)
CONTENTS = [
    pytest.param(BlobResourceContents(uri=URI, blob="aGk=", **extra(text="x")), "blob", "aGk=", id="blob"),
    pytest.param(TextResourceContents(uri=URI, text="t", **extra(blob="aGk=")), "text", "t", id="text"),
]


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(("contents", "field", "value"), CONTENTS)
async def test_embedded_contents_keep_their_kind(
    contents: TextResourceContents | BlobResourceContents, field: str, value: str, version: str
) -> None:
    block = EmbeddedResource(resource=contents)
    registry = Registry()
    registry.register_tool(lambda: block, name="t")
    registry.register_prompt(lambda: PromptMessage(role="user", content=block), name="p")
    server = MCPServer(registry=registry)

    called = await request_result(server, "tools/call", {"name": "t"}, version)
    prompt = await request_result(server, "prompts/get", {"name": "p"}, version)

    expected = {"type": "resource", "resource": {"uri": "file:///notes.txt", field: value}}
    assert (called["content"], prompt["messages"][0]["content"]) == ([expected], expected)


@pytest.mark.parametrize("version", VERSIONS)
def test_serializer_of_a_subclass_applies(version: str) -> None:
    class Masked(TextContent):
        @field_serializer("text")
        def mask(self, text: str) -> str:
            return "***"

    message = PromptMessage(role="user", content=Masked(text="secret"))

    assert dump_for_version(message, version)["content"] == {"type": "text", "text": "***"}


def test_removed_field_need_not_be_json() -> None:
    icon = Icon(src="s", **extra(custom=object()))

    assert dump_for_version(Tool(name="t", inputSchema={}, icons=[icon]), "2025-06-18") == {
        "name": "t",
        "inputSchema": {},
    }
    assert dump_for_version(icon, "2026-07-28") == {"src": "s"}


@pytest.mark.parametrize("version", VERSIONS)
async def test_the_meta_of_a_prompt_result_stays(server: MCPServer, version: str) -> None:
    result = await request_result(server, "prompts/get", {"name": "prompt"}, version)

    assert result["_meta"]["example.com/key"] == META["example.com/key"]


@pytest.mark.parametrize("version", VERSIONS)
def test_contents_of_a_schema_are_not_touched(version: str) -> None:
    schema = {"type": "object", "$defs": {"A": {"type": "null"}}, "properties": {"x": {"default": None, "$ref": "A"}}}

    assert dump_for_version(Tool(name="t", inputSchema=schema), version)["inputSchema"] == schema


@pytest.mark.parametrize("version", VERSIONS)
def test_subclass_goes_out_as_its_public_class(version: str) -> None:
    class Secret(TextContent):
        secret: str

    assert dump_for_version(Secret(text="hi", secret="s"), version) == {"type": "text", "text": "hi"}


@pytest.mark.parametrize("version", VERSIONS)
def test_type_without_a_class_is_an_error(version: str) -> None:
    with pytest.raises(TypeError, match=f"ErrorData has no class at protocol version {version}"):
        dump_for_version(ErrorData(code=1, message="m"), version)


# -- The log --

LOGGER = "aiohttp_mcp.protocol.versions"


async def test_removed_fields_and_replaced_blocks_are_logged_by_path(caplog: pytest.LogCaptureFixture) -> None:
    def notes() -> list[Content]:
        return [TextContent(text="secret", annotations=ANNOTATIONS), LINK]

    registry = Registry()
    registry.register_tool(notes)
    caplog.set_level(logging.DEBUG, logger=LOGGER)

    await request_result(MCPServer(registry=registry), "tools/call", {"name": "notes"}, "2025-03-26")

    assert caplog.messages == [
        "Protocol 2025-03-26: removed content[0].annotations.lastModified",
        "Protocol 2025-03-26: removed content[0].annotations.undefined",
        "Protocol 2025-03-26: replaced content[1]",
    ]


class Scored(Annotations):
    score: int


class Noted(TextContent):
    note: str


@pytest.mark.parametrize(
    ("block", "paths"),
    [
        pytest.param(TextContent(text="hi", annotations=Scored(score=1)), ["annotations.score"], id="nested"),
        pytest.param(Noted(text="hi", note="n"), ["note"], id="block"),
        # Only a content block is replaced, whatever type another model has
        pytest.param(
            TextContent(text="hi", annotations=Annotations(**extra(type="x", a=1, unset=None))),
            ["annotations.type", "annotations.a"],
            id="extra-named-type",
        ),
    ],
)
async def test_every_removed_field_of_a_nested_model_is_logged(
    block: TextContent, paths: list[str], caplog: pytest.LogCaptureFixture
) -> None:
    registry = Registry()
    registry.register_prompt(lambda: PromptMessage(role="user", content=block), name="p")
    caplog.set_level(logging.DEBUG, logger=LOGGER)

    await request_result(MCPServer(registry=registry), "prompts/get", {"name": "p"}, "2026-07-28")

    assert caplog.messages == [f"Protocol 2026-07-28: removed messages[0].content.{path}" for path in paths]


@pytest.mark.parametrize(
    ("version", "removed"),
    [("2025-03-26", True), ("2025-06-18", True), ("2025-11-25", True), ("2026-07-28", False)],
)
async def test_unpublished_output_schema_and_structured_content_are_logged(
    version: str, removed: bool, caplog: pytest.LogCaptureFixture
) -> None:
    registry = Registry()
    registry.register_tool(_count, name="count")
    server = MCPServer(registry=registry)
    caplog.set_level(logging.DEBUG, logger=LOGGER)

    await request_result(server, "tools/list", {}, version)
    await request_result(server, "tools/call", {"name": "count"}, version)

    expected = [f"Protocol {version}: removed {p}" for p in ("tools[0].outputSchema", "structuredContent")]
    assert caplog.messages == (expected if removed else [])


async def test_nothing_is_logged_above_debug(server: MCPServer, caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.INFO, logger=LOGGER)

    await request_result(server, "tools/call", {"name": "blocks"}, "2025-03-26")

    assert caplog.messages == []


async def test_tool_removed_while_it_runs_still_answers() -> None:
    registry = Registry()

    async def count() -> int:
        registry.remove_tool("count")
        return 3

    registry.register_tool(count)

    result = await request_result(MCPServer(registry=registry), "tools/call", {"name": "count"}, "2026-07-28")

    assert result["structuredContent"] == 3


def _count() -> int:
    return 3


# -- Public fields no function sets through the server yet --


@pytest.mark.parametrize(
    ("obj", "field", "versions"),
    [
        (Tool(name="t", inputSchema={}, execution=ToolExecution(taskSupport="optional")), "execution", {"2025-11-25"}),
        (Implementation(name="s", version="1", websiteUrl="w"), "websiteUrl", {"2025-11-25", "2026-07-28"}),
        (Implementation(name="s", version="1", description="d"), "description", {"2025-11-25", "2026-07-28"}),
        (Prompt(name="p", arguments=[PromptArgument(name="a")]), "arguments", set(VERSIONS)),
    ],
    ids=["execution", "websiteUrl", "description", "arguments"],
)
def test_field_goes_out_only_at_the_versions_that_define_it(obj: BaseModel, field: str, versions: set[str]) -> None:
    assert {version for version in VERSIONS if field in dump_for_version(obj, version)} == versions
