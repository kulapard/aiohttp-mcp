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
    CLIENT_CAPABILITIES_META_KEY,
    CLIENT_INFO_META_KEY,
    DEFAULT_NEGOTIATED_VERSION,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    LATEST_PROTOCOL_VERSION,
    MCP_PROTOCOL_VERSION_HEADER,
    METHOD_NOT_FOUND,
    PROTOCOL_VERSION_META_KEY,
    RESOURCE_NOT_FOUND,
    SERVER_INFO_META_KEY,
    SUPPORTED_PROTOCOL_VERSIONS,
    UNSUPPORTED_PROTOCOL_VERSION,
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
                version, meta_version, client_capabilities, client_info = self._resolve_request_version(
                    params, negotiated_version, header_version
                )

                if method == "ping":
                    await send_response(
                        JSONRPCResponse(
                            id=request_id,
                            result=self._with_server_info({}, version),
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
                    await write_stream.send(msg)

                ctx: Context = Context(
                    RequestContext(
                        request_id=request_id,
                        request=http_request,
                        protocol_version=meta_version or version,
                        client_capabilities=client_capabilities,
                        client_info=client_info,
                    ),
                    send_notification=_send_notification,
                    read_resource=self.registry.read_resource,
                )
                set_current_context(ctx)

                try:
                    result = await self._dispatch(method, params, version)
                    await send_response(
                        JSONRPCResponse(id=request_id, result=self._with_server_info(result, version)),
                        metadata=response_metadata,
                    )
                finally:
                    set_current_context(None)

            except _UnsupportedProtocolVersionError as e:
                await send_error(
                    request_id,
                    UNSUPPORTED_PROTOCOL_VERSION,
                    str(e),
                    metadata=response_metadata,
                )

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
                    RESOURCE_NOT_FOUND,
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

    def _resolve_request_version(
        self,
        params: dict[str, Any],
        negotiated_version: str | None,
        header_version: str | None,
    ) -> tuple[str, str | None, dict[str, Any] | None, dict[str, Any] | None]:
        """Resolve the protocol version for one request.

        Returns (version, meta_version, client_capabilities, client_info).

        2026-07-28 has no initialize handshake: the version is carried
        per request in ``params["_meta"]`` and takes precedence over any
        session-negotiated version, but it is not stored back into the
        session, so a later request without ``_meta`` falls back to the
        negotiated/header version. A ``_meta`` version that is not
        supported, or that disagrees with the ``Mcp-Protocol-Version``
        header, raises ``_UnsupportedProtocolVersionError`` (-32022).
        """
        meta = params.get("_meta")
        meta_dict = meta if isinstance(meta, dict) else {}
        meta_version = meta_dict.get(PROTOCOL_VERSION_META_KEY)
        client_capabilities = meta_dict.get(CLIENT_CAPABILITIES_META_KEY)
        client_info = meta_dict.get(CLIENT_INFO_META_KEY)
        if not isinstance(client_capabilities, dict):
            client_capabilities = None
        if not isinstance(client_info, dict):
            client_info = None

        if meta_version is not None:
            if not isinstance(meta_version, str) or meta_version not in SUPPORTED_PROTOCOL_VERSIONS:
                raise _UnsupportedProtocolVersionError(meta_version)
            if header_version is not None and header_version != meta_version:
                raise _UnsupportedProtocolVersionError(meta_version)
            return meta_version, meta_version, client_capabilities, client_info

        if negotiated_version is not None:
            version = negotiated_version
        elif header_version in SUPPORTED_PROTOCOL_VERSIONS:
            version = header_version
        else:
            version = DEFAULT_NEGOTIATED_VERSION
        return version, None, client_capabilities, client_info

    def _with_server_info(self, result: dict[str, Any], version: str) -> dict[str, Any]:
        """Add ``serverInfo`` to a 2026-07-28 result's ``_meta`` (SHOULD).

        2025-xx results are left untouched so their exact shape is
        preserved for existing clients and tests.
        """
        if version != "2026-07-28":
            return result
        meta = result.get("_meta")
        if not isinstance(meta, dict):
            meta = {}
            result["_meta"] = meta
        meta.setdefault(SERVER_INFO_META_KEY, self._server_info_dict(version))
        return result

    def _handle_initialize(self, params: dict[str, Any]) -> tuple[dict[str, Any], str]:
        """Handle the initialize request. Returns (result_dict, negotiated_version)."""
        client_version = params.get("protocolVersion", LATEST_PROTOCOL_VERSION)

        # Negotiate version: use client's version if supported, else our latest
        if client_version in SUPPORTED_PROTOCOL_VERSIONS:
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

    async def _dispatch(self, method: str, params: dict[str, Any], version: str) -> dict[str, Any]:
        """Dispatch a JSON-RPC method to the appropriate handler."""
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
            raise _ResourceNotFoundError(e.uri) from e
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


class _UnsupportedProtocolVersionError(Exception):
    """A 2026-07-28 per-request version that is not supported, or that
    disagrees with the Mcp-Protocol-Version header."""

    def __init__(self, version: object) -> None:
        super().__init__(
            f"Unsupported protocol version: {version}. Supported versions: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)}"
        )
        self.version = version


class _MethodNotFoundError(Exception):
    """Internal error for unknown methods."""

    pass


class _InvalidParamsError(Exception):
    """Internal error for request params that do not match the method's schema."""


class _ResourceNotFoundError(Exception):
    """Internal error for a resources/read URI that matches no resource."""

    def __init__(self, uri: str) -> None:
        super().__init__(f"Unknown resource: {uri}")
        self.uri = uri
