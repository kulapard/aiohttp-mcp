"""PNG and WAV, which a tool returns with raw bytes (issue #274)."""

import base64
import json
from collections.abc import AsyncIterator, Callable, Sequence
from typing import Annotated, Any

import pytest
from pydantic import ValidationError
from typing_extensions import TypeAliasType

from aiohttp_mcp import PNG, WAV, AiohttpMCP
from aiohttp_mcp.protocol.func_metadata import InvalidSignature
from aiohttp_mcp.protocol.models import VERSION_RULES, AudioContent, ImageContent, TextContent
from aiohttp_mcp.protocol.registry import Registry
from aiohttp_mcp.protocol.server import MCPServer

from .utils import request_result

VERSIONS = list(VERSION_RULES)
# The PNG signature and the start of a RIFF header, neither of which is UTF-8, with their base64 from `base64`(1)
PNG_BYTES, PNG_BASE64 = b"\x89PNG\r\n\x1a\n", "iVBORw0KGgo="
WAV_BYTES, WAV_BASE64 = b"RIFF\xff\x00\x00\x00WAVE", "UklGRv8AAABXQVZF"
IMAGE_BLOCK = {"type": "image", "data": PNG_BASE64, "mimeType": "image/png"}
AUDIO_BLOCK = {"type": "audio", "data": WAV_BASE64, "mimeType": "audio/wav"}
TEXT_BLOCK = {"type": "text", "text": "hi"}

Picture = TypeAliasType("Picture", PNG)
MaybePicture = TypeAliasType("MaybePicture", "PNG | None")


def returning(annotation: Any, value: Any) -> Callable[[], Any]:
    def fn() -> Any:
        return value

    if annotation is None:
        del fn.__annotations__["return"]
    else:
        fn.__annotations__["return"] = annotation
    return fn


async def called(registry: Registry, version: str) -> tuple[dict[str, Any], dict[str, Any]]:
    """The registry's one tool as ``tools/list`` gives it, and the result of its call."""
    server = MCPServer(registry=registry)
    [tool] = (await request_result(server, "tools/list", {}, version))["tools"]
    return tool, await request_result(server, "tools/call", {"name": tool["name"], "arguments": {}}, version)


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize(
    ("annotation", "value", "content"),
    [
        pytest.param(PNG, PNG(PNG_BYTES), [IMAGE_BLOCK], id="png"),
        pytest.param(WAV, WAV(data=WAV_BYTES), [AUDIO_BLOCK], id="wav"),
        pytest.param(None, PNG(PNG_BYTES), [IMAGE_BLOCK], id="png-not-annotated"),
        pytest.param(None, WAV(WAV_BYTES), [AUDIO_BLOCK], id="wav-not-annotated"),
        pytest.param(Annotated[PNG, "chart"], PNG(PNG_BYTES), [IMAGE_BLOCK], id="annotated"),
        pytest.param(Picture, PNG(PNG_BYTES), [IMAGE_BLOCK], id="alias"),
        pytest.param(MaybePicture, PNG(PNG_BYTES), [IMAGE_BLOCK], id="alias-of-a-string"),
        pytest.param(PNG | WAV, WAV(WAV_BYTES), [AUDIO_BLOCK], id="union"),
        pytest.param(list[PNG], [PNG(PNG_BYTES), PNG(PNG_BYTES)], [IMAGE_BLOCK, IMAGE_BLOCK], id="list"),
        pytest.param(
            Sequence[PNG | WAV | TextContent],
            (TextContent(text="hi"), PNG(PNG_BYTES), WAV(WAV_BYTES)),
            [TEXT_BLOCK, IMAGE_BLOCK, AUDIO_BLOCK],
            id="mixed-with-blocks",
        ),
        pytest.param(
            None, [WAV(WAV_BYTES), "hi", PNG(PNG_BYTES)], [AUDIO_BLOCK, TEXT_BLOCK, IMAGE_BLOCK], id="mixed-list"
        ),
    ],
)
async def test_binary_content_of_a_tool_is_a_content_block(
    annotation: Any, value: Any, content: list[dict[str, Any]], version: str, caplog: pytest.LogCaptureFixture
) -> None:
    registry = Registry()
    registry.register_tool(returning(annotation, value), name="tool")

    tool, result = await called(registry, version)

    assert "outputSchema" not in tool
    assert result["content"] == content
    assert result["isError"] is False
    assert "structuredContent" not in result
    assert caplog.messages == []


async def test_binary_content_a_generator_yields_is_a_block_each() -> None:
    mcp = AiohttpMCP()

    @mcp.tool()
    async def parts() -> AsyncIterator[PNG | WAV]:
        yield PNG(PNG_BYTES)
        yield WAV(WAV_BYTES)

    assert (await mcp.call_tool("parts", {})).content == [
        ImageContent(data=PNG_BASE64, mimeType="image/png"),
        AudioContent(data=WAV_BASE64, mimeType="audio/wav"),
    ]


@pytest.mark.parametrize("cls", [PNG, WAV])
def test_every_byte_survives_the_encoding(cls: type[PNG] | type[WAV]) -> None:
    data = bytes(range(256))

    assert base64.b64decode(cls(data).block().data, validate=True) == data


@pytest.mark.parametrize("cls", [PNG, WAV])
@pytest.mark.parametrize("data", ["text", bytearray(b"x"), memoryview(b"x"), [1], None])
def test_data_that_is_not_bytes_is_refused(cls: type[PNG] | type[WAV], data: Any) -> None:
    with pytest.raises(ValidationError, match="Input should be a valid bytes"):
        cls(data)


@pytest.mark.parametrize("cls", [PNG, WAV])
def test_there_is_no_parameter_but_data(cls: Any) -> None:
    with pytest.raises(TypeError, match="mimeType"):
        cls(data=b"x", mimeType="image/gif")


@pytest.mark.parametrize("version", VERSIONS)
async def test_data_that_is_not_bytes_is_a_tool_error(version: str) -> None:
    registry = Registry()

    def chart() -> PNG:
        data: Any = "text"
        return PNG(data)

    registry.register_tool(chart)

    _, result = await called(registry, version)

    assert result["content"] == [{"type": "text", "text": "Error executing tool 'chart'"}]
    assert result["isError"] is True


# -- Resources and prompts --


@pytest.mark.parametrize(
    "annotation",
    [
        pytest.param(PNG, id="png"),
        pytest.param(WAV, id="wav"),
        pytest.param(list[TextContent | PNG], id="list-with-a-block"),
        pytest.param(Sequence[PNG], id="sequence"),
        pytest.param(MaybePicture, id="alias-of-a-string"),
    ],
)
def test_resource_or_prompt_declared_to_return_binary_content_is_refused(annotation: Any) -> None:
    registry = Registry()
    fn = returning(annotation, None)

    with pytest.raises(InvalidSignature) as of_prompt:
        registry.register_prompt(fn, name="chart")
    with pytest.raises(InvalidSignature) as of_resource:
        registry.register_resource(fn, "chart://1", name="chart")

    assert str(of_prompt.value) == "Prompt 'chart' returns PNG or WAV, which only a tool can return"
    assert str(of_resource.value) == "Resource 'chart://1' returns PNG or WAV, which only a tool can return"


async def test_binary_content_a_prompt_returns_undeclared_is_not_converted() -> None:
    registry = Registry()
    registry.register_prompt(returning(None, PNG(b"x")), name="chart")

    result = await registry.get_prompt("chart", {})

    [message] = result.messages
    assert isinstance(message.content, TextContent)
    assert json.loads(message.content.text) == {"data": "x"}
