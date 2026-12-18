"""Version-specific response models for MCP protocol compatibility.

Each protocol version has its own set of response models containing only
the fields that existed in that version. The full models (2025-11-25)
are used internally; these are used only for serialization to older clients.
A content block type that a version lacks is replaced, not dropped: at
2025-03-26 a resource_link block goes out as a text block.
"""

from typing import Any

from pydantic import AnyUrl, BaseModel, ConfigDict, Field

from .models import (
    LATEST_PROTOCOL_VERSION,
    Annotations,
    GetPromptResult,
    Icon,
    Implementation,
    Prompt,
    PromptArgument,
    Resource,
    ResourceLink,
    ResourceTemplate,
    TextContent,
    Tool,
    ToolAnnotations,
)

# ============================================================================
# 2025-03-26 response models
# Original spec: no title/icons/outputSchema/execution on Tool,
# no title/icons/websiteUrl/description on Implementation, no resource_link
# content block (dump_for_version sends it as text), etc.
# ============================================================================


class Tool_2025_03_26(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    description: str | None = None
    inputSchema: dict[str, Any]
    annotations: ToolAnnotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class Implementation_2025_03_26(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    version: str


class Resource_2025_03_26(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    uri: AnyUrl
    description: str | None = None
    mimeType: str | None = None
    size: int | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ResourceTemplate_2025_03_26(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    uriTemplate: str
    description: str | None = None
    mimeType: str | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class Prompt_2025_03_26(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    description: str | None = None
    arguments: list[PromptArgument] | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


# ============================================================================
# 2025-06-18 response models
# Adds: title, outputSchema, ResourceLink content type, structuredContent
# Still missing: icons, execution (Tool), icons (Implementation)
# ============================================================================


class Tool_2025_06_18(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    description: str | None = None
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any] | None = None
    annotations: ToolAnnotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class Implementation_2025_06_18(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    version: str
    websiteUrl: str | None = None


class Resource_2025_06_18(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    uri: AnyUrl
    description: str | None = None
    mimeType: str | None = None
    size: int | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ResourceTemplate_2025_06_18(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    uriTemplate: str
    description: str | None = None
    mimeType: str | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class Prompt_2025_06_18(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    description: str | None = None
    arguments: list[PromptArgument] | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


# ============================================================================
# 2026-07-28 response models
# Same shape as the full (2025-11-25) models, except that Tool has no
# execution field in this revision.
# Result-level 2026-07-28 fields (resultType, ttlMs/cacheScope, serverInfo)
# are added by MCPServer._with_modern_fields; entity changes land in these
# models. Which outputSchema a tool has at a version is the registry's choice
# (Registry.list_tools, #101).
# ============================================================================


class Tool_2026_07_28(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    description: str | None = None
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any] | None = None
    icons: list[Icon] | None = None
    annotations: ToolAnnotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class Implementation_2026_07_28(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    version: str
    websiteUrl: str | None = None
    icons: list[Icon] | None = None


class Resource_2026_07_28(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    uri: AnyUrl
    description: str | None = None
    mimeType: str | None = None
    size: int | None = None
    icons: list[Icon] | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ResourceTemplate_2026_07_28(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    uriTemplate: str
    description: str | None = None
    mimeType: str | None = None
    icons: list[Icon] | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class Prompt_2026_07_28(BaseModel):
    model_config = ConfigDict(extra="ignore")

    name: str
    title: str | None = None
    description: str | None = None
    arguments: list[PromptArgument] | None = None
    icons: list[Icon] | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


# ============================================================================
# Version model registry
# ============================================================================

# Maps (model_class, version) -> versioned_model_class
_VERSION_MODELS: dict[tuple[type[BaseModel], str], type[BaseModel]] = {
    # 2025-03-26
    (Tool, "2025-03-26"): Tool_2025_03_26,
    (Implementation, "2025-03-26"): Implementation_2025_03_26,
    (Resource, "2025-03-26"): Resource_2025_03_26,
    (ResourceTemplate, "2025-03-26"): ResourceTemplate_2025_03_26,
    (Prompt, "2025-03-26"): Prompt_2025_03_26,
    # 2025-06-18
    (Tool, "2025-06-18"): Tool_2025_06_18,
    (Implementation, "2025-06-18"): Implementation_2025_06_18,
    (Resource, "2025-06-18"): Resource_2025_06_18,
    (ResourceTemplate, "2025-06-18"): ResourceTemplate_2025_06_18,
    (Prompt, "2025-06-18"): Prompt_2025_06_18,
    # 2026-07-28
    (Tool, "2026-07-28"): Tool_2026_07_28,
    (Implementation, "2026-07-28"): Implementation_2026_07_28,
    (Resource, "2026-07-28"): Resource_2026_07_28,
    (ResourceTemplate, "2026-07-28"): ResourceTemplate_2026_07_28,
    (Prompt, "2026-07-28"): Prompt_2026_07_28,
}


def _resource_link_as_text(link: ResourceLink) -> TextContent:
    """The block a 2025-03-26 client gets for ``link``.

    The 2025-03-26 schema has no resource_link block: ``CallToolResult.content`` and ``PromptMessage.content``
    allow only text, image, audio and embedded resource blocks. The spec does not say what replaces it. A text
    block that names the link keeps it visible to the model, where dropping it could leave a tool result with no
    content (issue #152).
    """
    return TextContent(text=f"{link.name}: {link.uri}")


def _resource_links_as_text(obj: BaseModel) -> BaseModel:
    """``obj`` with a resource_link block, alone or as a prompt message's content, replaced by a text block."""
    if isinstance(obj, ResourceLink):
        return _resource_link_as_text(obj)
    if isinstance(obj, GetPromptResult):
        messages = [
            m.model_copy(update={"content": _resource_link_as_text(m.content)})
            if isinstance(m.content, ResourceLink)
            else m
            for m in obj.messages
        ]
        return obj.model_copy(update={"messages": messages})
    return obj


def dump_for_version(obj: BaseModel, version: str) -> dict[str, Any]:
    """Serialize a pydantic model using the appropriate version-specific model.

    For the latest version, dumps directly. For older versions, validates the
    data through a version-specific model that only contains supported fields.
    At 2025-03-26 a resource_link block, alone or in a prompt message, goes out
    as a text block.
    """
    if version == "2025-03-26":
        obj = _resource_links_as_text(obj)
    if version == LATEST_PROTOCOL_VERSION:
        return obj.model_dump(mode="json", by_alias=True, exclude_none=True)

    versioned_cls = _VERSION_MODELS.get((type(obj), version))
    if versioned_cls is None:
        # No version-specific model — dump as-is (e.g. TextContent, ErrorData)
        return obj.model_dump(mode="json", by_alias=True, exclude_none=True)

    # Convert through the versioned model to drop unsupported fields
    raw = obj.model_dump(by_alias=True)
    versioned = versioned_cls.model_validate(raw)
    return versioned.model_dump(mode="json", by_alias=True, exclude_none=True)
