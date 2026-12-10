"""Native MCP JSON-RPC dispatch engine.

Replaces mcp.server.lowlevel.Server - reads SessionMessage from a stream,
dispatches to handlers, and writes responses back.
"""

import asyncio
import logging
from typing import Any

from .context import Context, RequestContext, set_current_context
from .messages import ServerMessageMetadata, SessionMessage
from .models import (
    CACHEABLE_METHODS,
    DEFAULT_NEGOTIATED_VERSION,
    HANDSHAKE_PROTOCOL_VERSIONS,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    LATEST_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION_HEADER,
    METHOD_NOT_FOUND,
    MODERN_PROTOCOL_VERSIONS,
    RESOURCE_NOT_FOUND,
    SERVER_INFO_META_KEY,
    SUPPORTED_PROTOCOL_VERSIONS,
    DiscoverResult,
    ErrorData,
    Implementation,
    InitializeResult,
    JSONRPCError,
    JSONRPCMessage,
    JSONRPCNotification,
    JSONRPCRequest,
    JSONRPCResponse,
    PromptsCapability,
    ResourcesCapability,
    ServerCapabilities,
    ToolsCapability,
)
from .registry import Registry, ResourceNotFoundError, ToolError
from .streams import ClosedStreamError, StreamReader, StreamWriter
from .versions import dump_for_version

logger = logging.getLogger(__name__)


class MCPServer:
    """Native MCP protocol server with JSON-RPC dispatch.

    Reads SessionMessage objects from a read stream, dispatches JSON-RPC
    methods to registered handlers, and writes responses to a write stream.
    """

    def __init__(
        self,
        name: str | None = None,
        version: str = "1.0.0",
        instructions: str | None = None,
        registry: Registry | None = None,
    ) -> None:
        self.name = name or "aiohttp-mcp"
        self.version = version
        self.instructions = instructions
        self.registry = registry or Registry()

    async def run(  # noqa: C901
        self,
        read_stream: StreamReader[SessionMessage | Exception],
        write_stream: StreamWriter[SessionMessage],
        raise_exceptions: bool = False,
    ) -> None:
        """Main dispatch loop - reads messages and dispatches to handlers."""
        negotiated_version: str | None = None

        async def send_response(
            msg: JSONRPCResponse | JSONRPCError,
            metadata: ServerMessageMetadata | None = None,
        ) -> None:
            session_msg = SessionMessage(
                message=JSONRPCMessage(root=msg),
                metadata=metadata,
            )
            try:
                await write_stream.send(session_msg)
            except ClosedStreamError:
                logger.debug("Client disconnected before the response for id=%s was sent", msg.id)

        async def send_error(
            request_id: str | int,
            code: int,
            message: str,
            metadata: ServerMessageMetadata | None = None,
            data: Any | None = None,
        ) -> None:
            await send_response(
                JSONRPCError(
                    id=request_id,
                    error=ErrorData(code=code, message=message, data=data),
                ),
                metadata=metadata,
            )

        async def handle_message(session_message: SessionMessage) -> None:  # noqa: C901
            nonlocal negotiated_version

            message = session_message.message
            http_request = None
            if session_message.metadata and isinstance(session_message.metadata, ServerMessageMetadata):
                http_request = session_message.metadata.request

            root = message.root

            # Handle notifications (no response needed)
            if isinstance(root, JSONRPCNotification):
                if root.method == "notifications/initialized":
                    logger.debug("Client sent initialized notification")
                elif root.method == "notifications/cancelled":
                    logger.debug("Received cancellation notification")
                else:
                    logger.debug("Received notification: %s", root.method)
                return

            # Handle responses from client (rare, for server-initiated requests)
            if isinstance(root, JSONRPCResponse | JSONRPCError):
                logger.debug("Received client response/error for id=%s", root.id)
                return

            # Handle requests
            if not isinstance(root, JSONRPCRequest):
                return

            request_id = root.id
            method = root.method
            params = root.params or {}

            # Build response metadata
            response_metadata = ServerMessageMetadata(
                related_request_id=request_id,
                request=http_request,
            )

            try:
                if method == "initialize":
                    result, negotiated_version = self._handle_initialize(params)
                    await send_response(
                        JSONRPCResponse(id=request_id, result=result),
                        metadata=response_metadata,
                    )
                    return

                header_version = http_request.headers.get(MCP_PROTOCOL_VERSION_HEADER) if http_request else None
                version = self._resolve_request_version(negotiated_version, header_version)

                if method == "ping":
                    await send_response(
                        JSONRPCResponse(
                            id=request_id,
                            result=self._with_modern_fields({}, method, version),
                        ),
                        metadata=response_metadata,
                    )
                    return

                # Set context for tool/resource/prompt calls
                async def _send_notification(method_name: str, params: dict[str, Any] | None) -> None:
                    notif = JSONRPCNotification(method=method_name, params=params)
                    msg = SessionMessage(
                        message=JSONRPCMessage(root=notif),
                        metadata=ServerMessageMetadata(related_request_id=request_id),
                    )
                    try:
                        await write_stream.send(msg)
                    except ClosedStreamError:
                        # An ended session closes the stream while its tools run on: the tool must not fail for it
                        logger.debug("Client disconnected before %s for id=%s was sent", method_name, request_id)

                ctx: Context = Context(
                    RequestContext(
                        request_id=request_id,
                        request=http_request,
                        protocol_version=version,
                        progress_token=_progress_token(params),
                    ),
                    send_notification=_send_notification,
                    read_resource=self.registry.read_resource,
                )
                set_current_context(ctx)

                try:
                    result = await self._dispatch(method, params, version)
                    await send_response(
                        JSONRPCResponse(id=request_id, result=self._with_modern_fields(result, method, version)),
                        metadata=response_metadata,
                    )
                finally:
                    set_current_context(None)

            except _MethodNotFoundError as e:
                await send_error(
                    request_id,
                    METHOD_NOT_FOUND,
                    str(e),
                    metadata=response_metadata,
                )

            except _InvalidParamsError as e:
                await send_error(
                    request_id,
                    INVALID_PARAMS,
                    str(e),
                    metadata=response_metadata,
                )

            except _ResourceNotFoundError as e:
                await send_error(
                    request_id,
                    e.code,
                    str(e),
                    metadata=response_metadata,
                    data={"uri": e.uri},
                )

            except Exception as e:
                logger.exception("Error handling request %s: %s", method, e)
                if raise_exceptions:
                    raise
                await send_error(
                    request_id,
                    INTERNAL_ERROR,
                    str(e),
                    metadata=response_metadata,
                )

        # Main message loop
        async with asyncio.TaskGroup() as tg:
            async for message in read_stream:
                if isinstance(message, Exception):
                    logger.error("Received exception from stream: %s", message)
                    if raise_exceptions:
                        raise message
                    continue

                tg.create_task(handle_message(message))

    def _server_info_dict(self, version: str) -> dict[str, Any]:
        """Server identity, serialized for the given protocol version."""
        return dump_for_version(Implementation(name=self.name, version=self.version), version)

    def _resolve_request_version(self, negotiated_version: str | None, header_version: str | None) -> str:
        """Resolve the protocol version a request is served at.

        A 2026-07-28 request has no handshake. The transport has already
        checked that its ``params["_meta"]`` version equals the header, so
        the header wins over a session's negotiated version for this request
        only, and a later 2025-xx request keeps the negotiated version.
        """
        if header_version in MODERN_PROTOCOL_VERSIONS:
            return header_version
        if negotiated_version is not None:
            return negotiated_version
        if header_version in SUPPORTED_PROTOCOL_VERSIONS:
            return header_version
        return DEFAULT_NEGOTIATED_VERSION

    def _with_modern_fields(self, result: dict[str, Any], method: str, version: str) -> dict[str, Any]:
        """Add the fields a 2026-07-28 result carries.

        ``resultType`` is required on every result, ``ttlMs`` and
        ``cacheScope`` on the results of ``CACHEABLE_METHODS``; ``serverInfo``
        in ``_meta`` is a SHOULD. 2025-xx results are left untouched so their
        exact shape is preserved for existing clients and tests.
        """
        if version not in MODERN_PROTOCOL_VERSIONS:
            return result
        meta = result.get("_meta")
        if not isinstance(meta, dict):
            meta = {}
            result["_meta"] = meta
        meta.setdefault(SERVER_INFO_META_KEY, self._server_info_dict(version))
        result.setdefault("resultType", "complete")
        if method in CACHEABLE_METHODS:
            # Immediately stale and never shared across callers: no client serves an outdated or
            # another user's result. Letting applications set them is issue #96
            result.setdefault("ttlMs", 0)
            result.setdefault("cacheScope", "private")
        return result

    def _handle_initialize(self, params: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Handle the initialize request. Returns (result_dict, negotiated_version)."""
        client_version = params.get("protocolVersion", LATEST_PROTOCOL_VERSION)

        # initialize selects only handshake-era versions: 2026-07-28 has no handshake
        if client_version in HANDSHAKE_PROTOCOL_VERSIONS:
            negotiated_version = client_version
        else:
            negotiated_version = LATEST_PROTOCOL_VERSION

        capabilities = ServerCapabilities(
            prompts=PromptsCapability(listChanged=True),
            resources=ResourcesCapability(subscribe=False, listChanged=True),
            tools=ToolsCapability(listChanged=True),
        )

        server_info = Implementation(
            name=self.name,
            version=self.version,
        )

        result = InitializeResult(
            protocolVersion=negotiated_version,
            capabilities=capabilities,
            serverInfo=server_info,
            instructions=self.instructions,
        )

        # Serialize with version-aware field handling
        result_dict = result.model_dump(by_alias=True, exclude_none=True)
        result_dict["serverInfo"] = dump_for_version(server_info, negotiated_version)

        return result_dict, negotiated_version

    def _handle_discover(self) -> dict[str, Any]:
        """Handle a 2026-07-28 ``server/discover`` request."""
        # No listChanged/subscribe: 2026-07-28 delivers those notifications only via subscriptions/listen (#98)
        capabilities = ServerCapabilities(
            prompts=PromptsCapability(),
            resources=ResourcesCapability(),
            tools=ToolsCapability(),
        )
        result = DiscoverResult(
            supportedVersions=SUPPORTED_PROTOCOL_VERSIONS,
            capabilities=capabilities,
            instructions=self.instructions,
        )
        return result.model_dump(mode="json", exclude_none=True)

    async def _dispatch(self, method: str, params: dict[str, Any], version: str) -> dict[str, Any]:
        """Dispatch a JSON-RPC method to the appropriate handler."""
        # server/discover exists only in 2026-07-28: a 2025-xx request gets method not found
        if method == "server/discover" and version in MODERN_PROTOCOL_VERSIONS:
            return self._handle_discover()

        if method == "tools/list":
            tools = await self.registry.list_tools()
            return {"tools": [dump_for_version(t, version) for t in tools]}

        elif method == "tools/call":
            return await self._call_tool(params, version)

        elif method == "resources/list":
            resources = await self.registry.list_resources()
            return {"resources": [dump_for_version(r, version) for r in resources]}

        elif method == "resources/read":
            return await self._read_resource(params, version)

        elif method == "resources/templates/list":
            templates = await self.registry.list_resource_templates()
            return {"resourceTemplates": [dump_for_version(t, version) for t in templates]}

        elif method == "prompts/list":
            prompts = await self.registry.list_prompts()
            return {"prompts": [dump_for_version(p, version) for p in prompts]}

        elif method == "prompts/get":
            name = params.get("name", "")
            arguments = params.get("arguments")
            result = await self.registry.get_prompt(name, arguments)
            return dump_for_version(result, version)

        else:
            raise _MethodNotFoundError(f"Method not found: {method}")

    async def _read_resource(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        uri = params.get("uri")
        if not isinstance(uri, str):
            raise _InvalidParamsError("Invalid params: uri must be a string")
        try:
            contents = await self.registry.read_resource(uri)
        except ResourceNotFoundError as e:
            # A resource function that reads another unknown URI is a server error, not a missing resource
            if e.uri != uri:
                raise
            # 2026-07-28 retired -32002 for -32602 (SEP-2164); 2025-xx clients keep -32002
            code = INVALID_PARAMS if version in MODERN_PROTOCOL_VERSIONS else RESOURCE_NOT_FOUND
            raise _ResourceNotFoundError(e.uri, code) from e
        return {
            "contents": [dump_for_version(c, version) for c in contents],
        }

    async def _call_tool(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        name = params.get("name", "")
        arguments = params.get("arguments", {})

        try:
            structured_content: dict[str, Any] | None = None
            if version == "2025-03-26":
                content = await self.registry.call_tool(name, arguments)
            else:
                content, structured_content = await self.registry.call_tool_structured(name, arguments)

            call_result: dict[str, Any] = {
                "content": [dump_for_version(c, version) for c in content],
                "isError": False,
            }
            if structured_content is not None:
                call_result["structuredContent"] = structured_content
            return call_result
        except ToolError as e:
            logger.warning("Tool '%s' execution error: %s", name, e)
            return {
                "content": [{"type": "text", "text": str(e)}],
                "isError": True,
            }


class _MethodNotFoundError(Exception):
    """Internal error for unknown methods."""

    pass


class _InvalidParamsError(Exception):
    """Internal error for request params that do not match the method's schema."""


class _ResourceNotFoundError(Exception):
    """Internal error for a resources/read URI that matches no resource."""

    def __init__(self, uri: str, code: int) -> None:
        super().__init__(f"Unknown resource: {uri}")
        self.uri = uri
        self.code = code


def _progress_token(params: dict[str, Any]) -> str | int | None:
    """The request's ``params._meta.progressToken``, or None if absent or not a string or integer.

    ``bool`` is rejected because it subclasses ``int``: ``true`` would alias token ``1``.
    """
    match params:
        case {"_meta": {"progressToken": str() | int() as token}} if not isinstance(token, bool):
            return token
    return None
