"""Native MCP JSON-RPC dispatch engine.

Replaces mcp.server.lowlevel.Server: handles one JSON-RPC request and returns its response.
"""

import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from .context import Context, RequestContext, reset_current_context, set_current_context
from .models import (
    CACHEABLE_METHODS,
    HANDSHAKE_PROTOCOL_VERSIONS,
    INTERNAL_ERROR,
    INVALID_PARAMS,
    LATEST_PROTOCOL_VERSION,
    LOG_LEVEL_META_KEY,
    LOG_LEVELS,
    METHOD_NOT_FOUND,
    SERVER_INFO_META_KEY,
    SUBSCRIPTION_ID_META_KEY,
    SUPPORTED_PROTOCOL_VERSIONS,
    VERSION_RULES,
    DiscoverResult,
    ErrorData,
    Implementation,
    InitializeResult,
    JSONRPCError,
    JSONRPCNotification,
    JSONRPCRequest,
    JSONRPCResponse,
    LoggingCapability,
    LoggingLevel,
    PromptsCapability,
    ResourcesCapability,
    ServerCapabilities,
    ToolsCapability,
)
from .registry import PromptArgumentError, PromptNotFoundError, Registry, ResourceNotFoundError, ToolError
from .typedefs import RequestId
from .versions import dump_for_version

if TYPE_CHECKING:
    from aiohttp.web import Request

logger = logging.getLogger(__name__)

# Where a request's notifications go while it runs
NotificationSink = Callable[[JSONRPCNotification], Awaitable[None]]

SUBSCRIPTIONS_LISTEN = "subscriptions/listen"

_LIST_METHODS = frozenset({"tools/list", "prompts/list", "resources/list", "resources/templates/list"})


@dataclass(frozen=True, slots=True)
class Subscription:
    """An accepted ``subscriptions/listen`` request: the message that opens its stream and the one that ends it."""

    # notifications/subscriptions/acknowledged, the first message on the stream
    acknowledgement: JSONRPCNotification
    # The response to the request, sent when the server ends the subscription (Subscriptions, Graceful Closure)
    completion: JSONRPCResponse


class MCPServer:
    """Native MCP protocol server with JSON-RPC dispatch.

    Handles one JSON-RPC request at a time per call: the HTTP handler calls ``handle_request`` for each POST.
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

    @property
    def supported_versions(self) -> list[str]:
        """The versions the server serves: admission checks each request against them, and server/discover lists
        them, so the two never differ."""
        return SUPPORTED_PROTOCOL_VERSIONS

    async def handle_request(
        self,
        request: JSONRPCRequest,
        served_version: str,
        *,
        http_request: "Request | None" = None,
        send_notification: NotificationSink | None = None,
    ) -> JSONRPCResponse | JSONRPCError:
        """Handle one JSON-RPC request at ``served_version`` and return its response.

        The request's notifications, such as a tool's ``ctx.info()``, go to ``send_notification`` while it runs;
        without one they are dropped. ``http_request`` is passed through to the tool's context.
        """
        request_id = request.id
        method = request.method
        params = request.params or {}

        try:
            if method == "initialize":
                result, _ = self._handle_initialize(params)
                return JSONRPCResponse(id=request_id, result=result)

            # 2026-07-28 removes logging/setLevel: a request asks for its own log level in _meta
            if method == "logging/setLevel" and not VERSION_RULES[served_version].request_log_level:
                return JSONRPCResponse(id=request_id, result=_set_level(params))

            if method == "ping":
                return JSONRPCResponse(id=request_id, result=self._with_modern_fields({}, method, served_version))

            async def _send_notification(method_name: str, notification_params: dict[str, Any] | None) -> None:
                if send_notification is not None:
                    await send_notification(JSONRPCNotification(method=method_name, params=notification_params))

            ctx: Context = Context(
                RequestContext(
                    request_id=request_id,
                    request=http_request,
                    protocol_version=served_version,
                    progress_token=_progress_token(params),
                    log_level=_log_level(params, served_version),
                ),
                send_notification=_send_notification,
                read_resource=self.registry.read_resource,
            )
            token = set_current_context(ctx)
            try:
                result = await self._dispatch(method, params, served_version)
            finally:
                reset_current_context(token)
            return JSONRPCResponse(id=request_id, result=self._with_modern_fields(result, method, served_version))

        except _MethodNotFoundError as e:
            return _error(request_id, METHOD_NOT_FOUND, str(e))
        except _InvalidParamsError as e:
            return _error(request_id, INVALID_PARAMS, str(e))
        except _ResourceNotFoundError as e:
            return _error(request_id, e.code, str(e), data={"uri": e.uri})
        except Exception as e:
            logger.exception("Error handling request %s: %s", method, e)
            return _error(request_id, INTERNAL_ERROR, str(e))

    def open_subscription(self, request: JSONRPCRequest, served_version: str) -> Subscription | JSONRPCError | None:
        """Accept a ``subscriptions/listen`` request, or refuse it with ``-32602`` if it has no ``notifications``.

        None for any other request, and for ``subscriptions/listen`` at a version without it: ``handle_request``
        answers those. Call it before ``handle_request``, which answers ``-32601`` to every ``subscriptions/listen``.
        The server supports no notification type yet (#189), so the acknowledgement grants none: Subscriptions,
        Acknowledgment: "Notification types the server does not support are omitted."
        """
        if request.method != SUBSCRIPTIONS_LISTEN or not VERSION_RULES[served_version].subscriptions:
            return None
        params = request.params or {}
        if not isinstance(params.get("notifications"), dict):
            # The spec names no error for a missing filter; -32602 is this project's choice (#181)
            return _error(request.id, INVALID_PARAMS, "Invalid params: notifications must be an object")
        # Subscriptions, Receiving Notifications: the subscription ID "is the JSON-RPC ID of the
        # subscriptions/listen request"
        meta = {SUBSCRIPTION_ID_META_KEY: request.id}
        return Subscription(
            acknowledgement=JSONRPCNotification(
                method="notifications/subscriptions/acknowledged", params={"_meta": meta, "notifications": {}}
            ),
            completion=JSONRPCResponse(
                id=request.id,
                result=self._with_modern_fields({"_meta": dict(meta)}, request.method, served_version),
            ),
        )

    def _server_info_dict(self, version: str) -> dict[str, Any]:
        """Server identity, serialized for the given protocol version."""
        return dump_for_version(Implementation(name=self.name, version=self.version), version)

    def _with_modern_fields(self, result: dict[str, Any], method: str, version: str) -> dict[str, Any]:
        """Add the fields a 2026-07-28 result carries.

        ``resultType`` is required on every result, ``ttlMs`` and
        ``cacheScope`` on the results of ``CACHEABLE_METHODS``; ``serverInfo``
        in ``_meta`` is a SHOULD. 2025-xx results are left untouched so their
        exact shape is preserved for existing clients and tests.
        """
        if not VERSION_RULES[version].result_fields:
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
            # Logging, Capabilities: "Servers that emit log message notifications MUST declare the logging capability"
            logging=LoggingCapability(),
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
        # No listChanged/subscribe: 2026-07-28 delivers those notifications only via subscriptions/listen, which carries
        # none yet (#189)
        capabilities = ServerCapabilities(
            logging=LoggingCapability(),
            prompts=PromptsCapability(),
            resources=ResourcesCapability(),
            tools=ToolsCapability(),
        )
        result = DiscoverResult(
            supportedVersions=self.supported_versions,
            capabilities=capabilities,
            instructions=self.instructions,
        )
        return result.model_dump(mode="json", exclude_none=True)

    async def _dispatch(self, method: str, params: dict[str, Any], version: str) -> dict[str, Any]:
        """Dispatch a JSON-RPC method to the appropriate handler."""
        # server/discover exists only in 2026-07-28: a 2025-xx request gets method not found
        if method == "server/discover" and VERSION_RULES[version].discover:
            return self._handle_discover()

        # Lists are not paginated (#194), so the server has issued no cursor it could accept
        if method in _LIST_METHODS and "cursor" in params:
            raise _InvalidParamsError("Invalid params: invalid cursor")

        if method == "tools/list":
            tools = await self.registry.list_tools(version)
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
            return await self._get_prompt(params, version)

        else:
            raise _MethodNotFoundError(f"Method not found: {method}")

    async def _get_prompt(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise _InvalidParamsError("Invalid params: name must be a string")
        try:
            result = await self.registry.get_prompt(name, params.get("arguments"))
        except (PromptNotFoundError, PromptArgumentError) as e:
            # A prompt function that fails on another prompt is a server error
            if e.name != name:
                raise
            raise _InvalidParamsError(str(e)) from e
        return dump_for_version(result, version)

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
            raise _ResourceNotFoundError(e.uri, VERSION_RULES[version].unknown_resource_code) from e
        return {
            "contents": [dump_for_version(c, version) for c in contents],
        }

    async def _call_tool(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise _InvalidParamsError("Invalid params: name must be a string")
        arguments = params.get("arguments", {})

        try:
            result = await self.registry.call_tool_result(name, arguments, version)
            call_result: dict[str, Any] = {"content": [dump_for_version(c, version) for c in result["content"]]}
            # Absent and null differ: at 2026-07-28 a tool declared -> int | None returns "structuredContent": null
            if "structuredContent" in result:
                call_result["structuredContent"] = result["structuredContent"]
            call_result["isError"] = False
            return call_result
        except ToolError as e:
            logger.warning("Tool '%s' execution error: %s", name, e)
            return {
                "content": [{"type": "text", "text": str(e)}],
                "isError": True,
            }


def _error(request_id: RequestId, code: int, message: str, data: Any = None) -> JSONRPCError:
    return JSONRPCError(id=request_id, error=ErrorData(code=code, message=message, data=data))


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


def _log_level(params: dict[str, Any], version: str) -> LoggingLevel | None:
    """The least severe level of the log messages the request gets, or None if it gets none.

    At 2026-07-28 that is the level in ``params._meta``, absent when the request asks for no log messages (admission
    refuses an unknown one); legacy versions have no per-request level and send every message.
    """
    if not VERSION_RULES[version].request_log_level:
        return "debug"
    meta = params.get("_meta")
    return _known_level(meta.get(LOG_LEVEL_META_KEY) if isinstance(meta, dict) else None)


def _set_level(params: dict[str, Any]) -> dict[str, Any]:
    """Answer a legacy ``logging/setLevel``: an empty result for a log level, -32602 otherwise.

    Without sessions no later request keeps the level: every legacy request gets every log message.
    """
    if _known_level(params.get("level")) is None:
        raise _InvalidParamsError("Invalid params: unknown log level")
    return {}


def _known_level(value: Any) -> LoggingLevel | None:
    """``value`` if it is a log level, else None."""
    return cast(LoggingLevel, value) if value in LOG_LEVELS else None
