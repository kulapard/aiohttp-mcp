"""What an MCP 2025-03-26 client can get: the classes of schema/2025-03-26/schema.ts, under their names there."""

from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, Field


class Annotations(BaseModel):
    audience: list[Literal["user", "assistant"]] | None = None
    priority: float | None = None


class ToolAnnotations(BaseModel):
    title: str | None = None
    readOnlyHint: bool | None = None
    destructiveHint: bool | None = None
    idempotentHint: bool | None = None
    openWorldHint: bool | None = None


class Tool(BaseModel):
    name: str
    description: str | None = None
    inputSchema: dict[str, Any]
    annotations: ToolAnnotations | None = None


class PromptArgument(BaseModel):
    name: str
    description: str | None = None
    required: bool | None = None


class Prompt(BaseModel):
    name: str
    description: str | None = None
    arguments: list[PromptArgument] | None = None


class Resource(BaseModel):
    name: str
    uri: str
    description: str | None = None
    mimeType: str | None = None
    size: int | None = None
    annotations: Annotations | None = None


class ResourceTemplate(BaseModel):
    name: str
    uriTemplate: str
    description: str | None = None
    mimeType: str | None = None
    annotations: Annotations | None = None


class TextContent(BaseModel):
    type: Literal["text"]
    text: str
    annotations: Annotations | None = None


class ImageContent(BaseModel):
    type: Literal["image"]
    data: str
    mimeType: str
    annotations: Annotations | None = None


class AudioContent(BaseModel):
    type: Literal["audio"]
    data: str
    mimeType: str
    annotations: Annotations | None = None


class TextResourceContents(BaseModel):
    uri: str
    mimeType: str | None = None
    text: str


class BlobResourceContents(BaseModel):
    uri: str
    mimeType: str | None = None
    blob: str


class EmbeddedResource(BaseModel):
    type: Literal["resource"]
    resource: TextResourceContents | BlobResourceContents
    annotations: Annotations | None = None


def _link_as_text(block: Any) -> Any:
    """A ``resource_link`` block, which this version does not have, as a text block ``<name>: <uri>``.

    ``CallToolResult.content`` and ``PromptMessage.content`` allow only text, image, audio and embedded resource
    blocks (``schema.json``). The text keeps the link visible to the model (issue #152).
    """
    if block["type"] == "resource_link":
        return {"type": "text", "text": f"{block['name']}: {block['uri']}"}
    return block


ContentBlock = Annotated[
    TextContent | ImageContent | AudioContent | EmbeddedResource,
    Field(discriminator="type"),
    BeforeValidator(_link_as_text),
]


class PromptMessage(BaseModel):
    role: Literal["user", "assistant"]
    content: ContentBlock


class GetPromptResult(BaseModel):
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")
    description: str | None = None
    messages: list[PromptMessage]


class Implementation(BaseModel):
    name: str
    version: str
