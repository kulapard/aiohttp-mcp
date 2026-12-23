"""MCP protocol Pydantic models: the public classes an application uses, and the JSON-RPC messages.

Defines all JSON-RPC and MCP entity types needed for the protocol,
replacing imports from the `mcp` package.
"""

from collections.abc import Mapping
from dataclasses import dataclass, replace
from datetime import datetime
from enum import StrEnum
from http import HTTPStatus
from typing import Annotated, Any, Literal, NotRequired, TypedDict, get_args

from pydantic import AnyUrl, BaseModel, ConfigDict, Field, RootModel, field_validator, model_validator

from .typedefs import RequestId

# ---------------------------------------------------------------------------
# JSON-RPC 2.0 error codes
# ---------------------------------------------------------------------------
PARSE_ERROR: int = -32700
INVALID_REQUEST: int = -32600
METHOD_NOT_FOUND: int = -32601
INVALID_PARAMS: int = -32602
INTERNAL_ERROR: int = -32603
# Legacy versions only: 2026-07-28 answers an unknown resource with INVALID_PARAMS
RESOURCE_NOT_FOUND: int = -32002
# 2026-07-28 error codes; UnsupportedProtocolVersion was renumbered from -32004
# (see https://modelcontextprotocol.io/specification/2026-07-28/changelog)
HEADER_MISMATCH: int = -32020
MISSING_REQUIRED_CLIENT_CAPABILITY: int = -32021
UNSUPPORTED_PROTOCOL_VERSION: int = -32022


# ---------------------------------------------------------------------------
# Protocol version constants
# ---------------------------------------------------------------------------
class StructuredOutput(StrEnum):
    """Which tool return types get an ``outputSchema`` in ``tools/list`` and ``structuredContent`` from a call."""

    # 2025-03-26 defines neither
    NONE = "none"
    # Legacy versions define structuredContent as a JSON object: only schemas with type "object" at the root
    OBJECT = "object"
    # 2026-07-28 allows any JSON value
    ANY = "any"


@dataclass(frozen=True, slots=True, kw_only=True)
class VersionRules:
    """What changes with the version a request is served at."""

    # A modern version (GLOSSARY.md): every request carries its protocol version and client capabilities in
    # params["_meta"], and there is no initialize handshake
    request_meta: bool
    # Every request carries Mcp-Method, and tools/call, resources/read and prompts/get Mcp-Name, which must match
    # the body (Streamable HTTP, Standard Request Headers)
    standard_headers: bool
    # server/discover exists
    discover: bool
    # subscriptions/listen exists
    subscriptions: bool
    # Each result carries resultType and serverInfo in _meta, and a cacheable result ttlMs and cacheScope
    result_fields: bool
    # The error code of resources/read for a URI no resource matches
    unknown_resource_code: int
    structured_output: StructuredOutput
    # A request asks for log messages with params["_meta"] LOG_LEVEL_META_KEY and gets none without it, and
    # logging/setLevel does not exist. At the other versions a request gets every log message
    request_log_level: bool
    # ping exists. 2026-07-28 removes it (Key Changes, Major changes, item 5)
    ping: bool
    # A POST body may be a JSON array batching requests and notifications, or responses (2025-03-26, Streamable HTTP,
    # Sending Messages to the Server, item 3); later revisions require a single message. A batch's requests are not
    # checked for standard_headers and get 200 whatever error_statuses says: only a version without either may set it
    batches: bool
    # The HTTP status of a handler error whose code the revision ties to one; every other response gets 200
    error_statuses: Mapping[int, HTTPStatus]
    # A client that disconnects cancels its request; otherwise the request runs on and its messages are dropped
    disconnect_cancels: bool


_LEGACY = VersionRules(
    request_meta=False,
    standard_headers=False,
    discover=False,
    subscriptions=False,
    result_fields=False,
    request_log_level=False,
    unknown_resource_code=RESOURCE_NOT_FOUND,
    structured_output=StructuredOutput.OBJECT,
    ping=True,
    batches=False,
    # A legacy revision ties no status to an error code
    error_statuses={},
    # 2025-11-25, Streamable HTTP, Sending Messages to the Server, item 6: "Disconnection SHOULD NOT be interpreted
    # as the client cancelling its request"
    disconnect_cancels=False,
)

# Every version the server speaks, newest first, and how a request served at it is handled
VERSION_RULES: dict[str, VersionRules] = {
    "2026-07-28": VersionRules(
        request_meta=True,
        standard_headers=True,
        discover=True,
        subscriptions=True,
        result_fields=True,
        request_log_level=True,
        # 2026-07-28 retired -32002 for -32602 (SEP-2164)
        unknown_resource_code=INVALID_PARAMS,
        structured_output=StructuredOutput.ANY,
        ping=False,
        batches=False,
        # Streamable HTTP, Protocol Version Header: "If the server does not implement the requested RPC method, it
        # **MUST** respond with `404 Not Found`". Basic, `_meta`: for a MissingRequiredClientCapabilityError "On
        # HTTP, the response status **MUST** be `400 Bad Request`"; nothing returns it yet (#190)
        error_statuses={
            METHOD_NOT_FOUND: HTTPStatus.NOT_FOUND,
            MISSING_REQUIRED_CLIENT_CAPABILITY: HTTPStatus.BAD_REQUEST,
        },
        # 2026-07-28, Streamable HTTP, Cancellation: "Closing the SSE response stream MUST be treated by the server
        # as cancellation of that request"
        disconnect_cancels=True,
    ),
    "2025-11-25": _LEGACY,
    "2025-06-18": _LEGACY,
    "2025-03-26": replace(_LEGACY, structured_output=StructuredOutput.NONE, batches=True),
}

# Latest version the initialize handshake can negotiate
LATEST_PROTOCOL_VERSION: str = "2025-11-25"
# Revisions without initialize: each request carries its version in params["_meta"]
MODERN_PROTOCOL_VERSIONS: list[str] = [version for version, rules in VERSION_RULES.items() if rules.request_meta]
LEGACY_PROTOCOL_VERSIONS: list[str] = [version for version, rules in VERSION_RULES.items() if not rules.request_meta]
SUPPORTED_PROTOCOL_VERSIONS: list[str] = list(VERSION_RULES)
# 2026-07-28 request fields, required in every request's params["_meta"]
PROTOCOL_VERSION_META_KEY: str = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_META_KEY: str = "io.modelcontextprotocol/clientCapabilities"
# 2026-07-28 minimum level of the log messages a request asks for, in its params["_meta"]
LOG_LEVEL_META_KEY: str = "io.modelcontextprotocol/logLevel"
# Logging, Log Levels: the syslog severities, least severe first
LoggingLevel = Literal["debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"]
LOG_LEVELS: tuple[LoggingLevel, ...] = get_args(LoggingLevel)
# 2026-07-28 server identity in each result's _meta
SERVER_INFO_META_KEY: str = "io.modelcontextprotocol/serverInfo"
# 2026-07-28 subscription ID: the JSON-RPC id of the subscriptions/listen request, in the _meta of every message on
# its stream
SUBSCRIPTION_ID_META_KEY: str = "io.modelcontextprotocol/subscriptionId"
# 2026-07-28 methods whose results carry the ttlMs and cacheScope caching hints
CACHEABLE_METHODS: frozenset[str] = frozenset(
    {"server/discover", "tools/list", "prompts/list", "resources/list", "resources/templates/list", "resources/read"}
)
# The served version of a request without an MCP-Protocol-Version header (GLOSSARY.md, Served version)
DEFAULT_SERVED_VERSION: str = "2025-03-26"
MCP_PROTOCOL_VERSION_HEADER: str = "mcp-protocol-version"
MCP_METHOD_HEADER: str = "Mcp-Method"
MCP_NAME_HEADER: str = "Mcp-Name"

# ---------------------------------------------------------------------------
# JSON-RPC 2.0 message types
# ---------------------------------------------------------------------------


class ErrorData(BaseModel):
    model_config = ConfigDict(extra="allow")

    code: int
    message: str
    data: Any | None = None


class JSONRPCRequest(BaseModel):
    model_config = ConfigDict(extra="allow")

    jsonrpc: Literal["2.0"] = "2.0"
    id: RequestId
    method: str
    params: dict[str, Any] | None = None


class JSONRPCNotification(BaseModel):
    model_config = ConfigDict(extra="allow")

    jsonrpc: Literal["2.0"] = "2.0"
    method: str
    params: dict[str, Any] | None = None


class JSONRPCResponse(BaseModel):
    model_config = ConfigDict(extra="allow")

    jsonrpc: Literal["2.0"] = "2.0"
    id: RequestId
    result: dict[str, Any]


class JSONRPCError(BaseModel):
    model_config = ConfigDict(extra="allow")

    jsonrpc: Literal["2.0"] = "2.0"
    # Unset when the error answers no request, or its id could not be read; left out of the JSON then
    id: str | int | None = None
    error: ErrorData

    @field_validator("id", mode="before")
    @classmethod
    def _id_is_not_null(cls, value: Any) -> Any:
        # The MCP schema has id?: string | number: an error may leave the id out, but not send null
        if value is None:
            raise ValueError("id must be a string or a number when present")
        return value


class JSONRPCMessage(RootModel[JSONRPCRequest | JSONRPCNotification | JSONRPCResponse | JSONRPCError]):
    """Discriminated union of all JSON-RPC message types."""

    pass


# ---------------------------------------------------------------------------
# MCP entity types
# ---------------------------------------------------------------------------


class Icon(BaseModel):
    model_config = ConfigDict(extra="allow")

    src: str
    mimeType: str | None = None
    sizes: list[str] | None = None
    theme: Literal["light", "dark"] | None = None


class Annotations(BaseModel):
    model_config = ConfigDict(extra="allow")

    audience: list[Literal["user", "assistant"]] | None = None
    priority: Annotated[float, Field(ge=0.0, le=1.0)] | None = None
    # The schema has a string that should be ISO 8601: a datetime checks the value, and goes out as such a string
    lastModified: datetime | None = None


class ToolAnnotations(BaseModel):
    model_config = ConfigDict(extra="allow")

    title: str | None = None
    readOnlyHint: bool | None = None
    destructiveHint: bool | None = None
    idempotentHint: bool | None = None
    openWorldHint: bool | None = None


class ToolExecution(BaseModel):
    model_config = ConfigDict(extra="allow")

    taskSupport: Literal["forbidden", "optional", "required"] | None = None


class Tool(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    title: str | None = None
    description: str | None = None
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any] | None = None
    icons: list[Icon] | None = None
    annotations: ToolAnnotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")
    execution: ToolExecution | None = None


class PromptArgument(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    description: str | None = None
    required: bool | None = None


class Prompt(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    title: str | None = None
    description: str | None = None
    arguments: list[PromptArgument] | None = None
    icons: list[Icon] | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class Resource(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    title: str | None = None
    uri: AnyUrl
    description: str | None = None
    mimeType: str | None = None
    size: int | None = None
    icons: list[Icon] | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ResourceTemplate(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    title: str | None = None
    uriTemplate: str
    description: str | None = None
    mimeType: str | None = None
    icons: list[Icon] | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


# ---------------------------------------------------------------------------
# Content types
# ---------------------------------------------------------------------------


class TextContent(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: Literal["text"] = "text"
    text: str
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ImageContent(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: Literal["image"] = "image"
    data: str
    mimeType: str
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class AudioContent(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: Literal["audio"] = "audio"
    data: str
    mimeType: str
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


def _refuse_extra(model: BaseModel, name: str) -> None:
    """Refuse the field that tells the other kind of contents: a client could not tell which kind it got."""
    if (model.model_extra or {}).get(name) is not None:
        raise ValueError(f"{type(model).__name__} cannot have {name}: embedded contents are either text or a blob")


class TextResourceContents(BaseModel):
    model_config = ConfigDict(extra="allow")

    uri: AnyUrl
    mimeType: str | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")
    text: str

    @model_validator(mode="after")
    def _is_not_a_blob(self) -> "TextResourceContents":
        _refuse_extra(self, "blob")
        return self


class BlobResourceContents(BaseModel):
    model_config = ConfigDict(extra="allow")

    uri: AnyUrl
    mimeType: str | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")
    blob: str

    @model_validator(mode="after")
    def _is_not_text(self) -> "BlobResourceContents":
        _refuse_extra(self, "text")
        return self


ReadResourceContents = TextResourceContents | BlobResourceContents


class EmbeddedResource(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: Literal["resource"] = "resource"
    resource: TextResourceContents | BlobResourceContents
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


class ResourceLink(BaseModel):
    model_config = ConfigDict(extra="allow")

    type: Literal["resource_link"] = "resource_link"
    name: str
    title: str | None = None
    uri: AnyUrl
    description: str | None = None
    mimeType: str | None = None
    size: int | None = None
    icons: list[Icon] | None = None
    annotations: Annotations | None = None
    meta: dict[str, Any] | None = Field(default=None, alias="_meta")


# Union of all content block types
Content = TextContent | ImageContent | AudioContent | ResourceLink | EmbeddedResource


class CallToolResult(TypedDict):
    """A tool's ``content`` and, if it has an output schema, ``structuredContent``.

    ``structuredContent`` is absent for a tool without an output schema, and ``None`` when the value is JSON null: a
    dict tells the two apart, which a pydantic model's ``==`` does not.
    """

    content: list[Content]
    structuredContent: NotRequired[Any]


# ---------------------------------------------------------------------------
# Prompt results
# ---------------------------------------------------------------------------


class PromptMessage(BaseModel):
    model_config = ConfigDict(extra="allow")

    role: Literal["user", "assistant"]
    content: Content = Field(discriminator="type")


class GetPromptResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    meta: dict[str, Any] | None = Field(default=None, alias="_meta")
    description: str | None = None
    messages: list[PromptMessage]


# ---------------------------------------------------------------------------
# Server capabilities and initialization
# ---------------------------------------------------------------------------


class PromptsCapability(BaseModel):
    model_config = ConfigDict(extra="allow")

    listChanged: bool | None = None


class ResourcesCapability(BaseModel):
    model_config = ConfigDict(extra="allow")

    subscribe: bool | None = None
    listChanged: bool | None = None


class ToolsCapability(BaseModel):
    model_config = ConfigDict(extra="allow")

    listChanged: bool | None = None


class LoggingCapability(BaseModel):
    model_config = ConfigDict(extra="allow")


class CompletionsCapability(BaseModel):
    model_config = ConfigDict(extra="allow")


class ServerCapabilities(BaseModel):
    model_config = ConfigDict(extra="allow")

    experimental: dict[str, dict[str, Any]] | None = None
    logging: LoggingCapability | None = None
    prompts: PromptsCapability | None = None
    resources: ResourcesCapability | None = None
    tools: ToolsCapability | None = None
    completions: CompletionsCapability | None = None


class Implementation(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    title: str | None = None
    version: str
    websiteUrl: str | None = None
    description: str | None = None
    icons: list[Icon] | None = None


class InitializeResult(BaseModel):
    model_config = ConfigDict(extra="allow")

    protocolVersion: str
    capabilities: ServerCapabilities
    serverInfo: Implementation
    instructions: str | None = None


class DiscoverResult(BaseModel):
    """Result of ``server/discover`` (2026-07-28).

    The server adds ``resultType``, ``ttlMs``, ``cacheScope`` and the
    ``serverInfo`` ``_meta`` entry as it does to every cacheable 2026-07-28 result.
    """

    model_config = ConfigDict(extra="allow")

    supportedVersions: list[str]
    capabilities: ServerCapabilities
    instructions: str | None = None
