"""Native MCP JSON-RPC dispatch engine.

Replaces mcp.server.lowlevel.Server: handles one JSON-RPC request and returns its response.
"""

import logging
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, cast

from pydantic import BaseModel

from .context import Context, RequestContext, reset_current_context, set_current_context
from .models import (
    CACHEABLE_METHODS,
    INTERNAL_ERROR,
    INTERNAL_ERROR_MESSAGE,
    INVALID_PARAMS,
    LATEST_PROTOCOL_VERSION,
    LEGACY_PROTOCOL_VERSIONS,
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
    StructuredOutput,
    ToolsCapability,
)
from .registry import (
    PromptArgumentError,
    PromptNotFoundError,
    Registry,
    ResourceNotFoundError,
    ToolError,
)
from .typedefs import RequestId
from .versions import dump_for_version, log_change

if TYPE_CHECKING:
    from aiohttp.web import Request

logger = logging.getLogger(__name__)

# Where a request's notifications go while it runs
NotificationSink = Callable[[JSONRPCNotification], Awaitable[None]]

# A method's handler: its params and the served version in, its result out
_Handler = Callable[[dict[str, Any], str], Awaitable[dict[str, Any]]]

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
        # Built here, so that a version that is not a string raises when the server is built, not on every request
        self._server_info = Implementation(name=name or "aiohttp-mcp", version=version)
        self.instructions = instructions
        self.registry = registry or Registry()

    @property
    def name(self) -> str:
        return self._server_info.name

    @property
    def version(self) -> str:
        return self._server_info.version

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
        method_found: Callable[[], None] | None = None,
    ) -> JSONRPCResponse | JSONRPCError:
        """Handle one JSON-RPC request at ``served_version`` and return its response.

        The request's notifications, such as a tool's ``ctx.info()``, go to ``send_notification`` while it runs;
        without one, or once it is handled, they are dropped. ``http_request`` is passed through to the tool's context.
        ``method_found`` is called once the dispatcher has found the method, before it runs it: from then on the
        response cannot be method not found (ADR 0002).
        """
        request_id = request.id
        try:
            return await self._answer(request, served_version, http_request, send_notification, method_found)
        except _MethodNotFoundError as e:
            return _error(request_id, METHOD_NOT_FOUND, str(e))
        except _InvalidParamsError as e:
            return _error(request_id, INVALID_PARAMS, str(e))
        except _ResourceNotFoundError as e:
            return _error(request_id, e.code, str(e), data={"uri": e.uri})
        except Exception:
            logger.exception("Error handling request %s", request.method)
            return _error(request_id, INTERNAL_ERROR, INTERNAL_ERROR_MESSAGE)

    async def _answer(
        self,
        request: JSONRPCRequest,
        served_version: str,
        http_request: "Request | None",
        send_notification: NotificationSink | None,
        method_found: Callable[[], None] | None,
    ) -> JSONRPCResponse:
        """The response to ``request``, for ``handle_request``, which answers the errors this raises."""
        request_id = request.id
        method = request.method
        params = request.params or {}

        if method == "initialize":
            return JSONRPCResponse(id=request_id, result=self._handle_initialize(params))

        # 2026-07-28 removes logging/setLevel: a request asks for its own log level in _meta
        if method == "logging/setLevel" and not VERSION_RULES[served_version].request_log_level:
            return JSONRPCResponse(id=request_id, result=_set_level(params))

        running = True

        async def _send_notification(method_name: str, notification_params: dict[str, Any] | None) -> None:
            # Dropped once the request is handled: a task the tool left running must not reach the client
            # after the response, which the caller may write before that task next runs
            if send_notification is not None and running:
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
            result = await self._dispatch(method, params, served_version, method_found)
        finally:
            # None is as falsy as False, and ``and running`` is all that reads it
            running = False  # pragma: no mutate
            reset_current_context(token)
        return JSONRPCResponse(id=request_id, result=self._with_modern_fields(result, method, served_version))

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
        # `subscriptions/listen` request"
        meta = {SUBSCRIPTION_ID_META_KEY: request.id}
        # subscriptions/listen is not a CACHEABLE_METHODS member, so a method of None adds the same fields
        completed = self._with_modern_fields({"_meta": dict(meta)}, request.method, served_version)  # pragma: no mutate
        return Subscription(
            acknowledgement=JSONRPCNotification(
                method="notifications/subscriptions/acknowledged", params={"_meta": meta, "notifications": {}}
            ),
            completion=JSONRPCResponse(
                id=request.id,
                result=completed,
            ),
        )

    def _server_info_dict(self, version: str) -> dict[str, Any]:
        """Server identity, serialized for the given protocol version."""
        return dump_for_version(self._server_info, version)

    def _with_modern_fields(self, result: dict[str, Any], method: str, version: str) -> dict[str, Any]:
        """Add the fields a 2026-07-28 result carries.

        ``resultType`` is required on every result, ``ttlMs`` and
        ``cacheScope`` on the results of ``CACHEABLE_METHODS``; ``serverInfo``
        in ``_meta`` is a SHOULD. Legacy results are left untouched so their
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
            # another user's result. Letting applications set them is #192
            result.setdefault("ttlMs", 0)
            result.setdefault("cacheScope", "private")
        return result

    def _handle_initialize(self, params: dict[str, Any]) -> dict[str, Any]:
        """Handle the initialize request."""
        client_version = params.get("protocolVersion")

        # initialize agrees only on a legacy version: 2026-07-28 has no handshake
        if client_version in LEGACY_PROTOCOL_VERSIONS:
            negotiated_version = client_version
        else:
            negotiated_version = LATEST_PROTOCOL_VERSION

        capabilities = ServerCapabilities(
            # Logging, Capabilities: "Servers that emit log message notifications MUST declare the logging capability"
            logging=LoggingCapability(),
            # No listChanged or subscribe: without sessions nothing reaches a legacy client outside its own request
            # (ADR 0003), so the server sends no list_changed or resources/updated notification (#145)
            prompts=PromptsCapability(),
            resources=ResourcesCapability(),
            tools=ToolsCapability(),
        )

        result = InitializeResult(
            protocolVersion=negotiated_version,
            capabilities=capabilities,
            serverInfo=self._server_info,
            instructions=self.instructions,
        )

        # Serialize with version-aware field handling
        result_dict = result.model_dump(exclude_none=True)
        result_dict["serverInfo"] = self._server_info_dict(negotiated_version)

        return result_dict

    async def _handle_discover(self, params: dict[str, Any], version: str) -> dict[str, Any]:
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
        return result.model_dump(exclude_none=True)

    async def _dispatch(
        self, method: str, params: dict[str, Any], version: str, method_found: Callable[[], None] | None = None
    ) -> dict[str, Any]:
        """Find the method's handler, report that it was found, then run it."""
        handler = self._handler(method, version)
        if handler is None:
            raise _MethodNotFoundError(f"Method not found: {method}")
        if method_found is not None:
            method_found()

        # Lists are not paginated (#194), so the server has issued no cursor it could accept
        if method in _LIST_METHODS and "cursor" in params:
            raise _InvalidParamsError("Invalid params: invalid cursor")

        return await handler(params, version)

    def _handler(self, method: str, version: str) -> _Handler | None:
        """The handler of ``method`` at ``version``, or None if the server does not implement it there."""
        rules = VERSION_RULES[version]
        # server/discover exists only in 2026-07-28: a legacy request gets method not found
        if method == "server/discover" and rules.discover:
            return self._handle_discover
        if method == "ping" and rules.ping:
            return self._ping
        handlers: dict[str, _Handler] = {
            "tools/list": self._list_tools,
            "tools/call": self._call_tool,
            "resources/list": self._list_resources,
            "resources/read": self._read_resource,
            "resources/templates/list": self._list_resource_templates,
            "prompts/list": self._list_prompts,
            "prompts/get": self._get_prompt,
        }
        return handlers.get(method)

    async def _ping(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        return {}

    async def _list_tools(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        tools = await self.registry.list_tools()
        listed = []
        for i, tool in enumerate(tools):
            if tool.outputSchema is not None and not _publishes(tool.outputSchema, version):
                log_change(version, "removed", f"tools[{i}].outputSchema")
                tool = tool.model_copy(update={"outputSchema": None})
            listed.append(dump_for_version(tool, version, f"tools[{i}]"))
        return {"tools": listed}

    async def _list_resources(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        resources = await self.registry.list_resources()
        return {"resources": _dump_all(resources, version, "resources")}

    async def _list_resource_templates(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        templates = await self.registry.list_resource_templates()
        return {"resourceTemplates": _dump_all(templates, version, "resourceTemplates")}

    async def _list_prompts(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        prompts = await self.registry.list_prompts()
        return {"prompts": _dump_all(prompts, version, "prompts")}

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
        # Nothing in the contents of a resource is removed at any version, so the path is never logged
        return {"contents": _dump_all(contents, version, "contents")}  # pragma: no mutate

    async def _call_tool(self, params: dict[str, Any], version: str) -> dict[str, Any]:
        name = params.get("name")
        if not isinstance(name, str):
            raise _InvalidParamsError("Invalid params: name must be a string")
        arguments = params.get("arguments", {})

        try:
            # Read before the call, which may remove or replace the tool
            output_schema = self.registry.output_schema(name)
            result = await self.registry.call_tool(name, arguments)
        except ToolError as e:
            # The text may leave out the exception behind the error (Registry.call_tool): the log has it
            logger.warning("Tool '%s' execution error: %s", name, e, exc_info=e.__cause__)
            return {
                "content": [{"type": "text", "text": str(e)}],
                "isError": True,
            }
        call_result: dict[str, Any] = {"content": _dump_all(result.content, version, "content")}
        # Absent and null differ: at 2026-07-28 a tool declared -> int | None returns "structuredContent": null
        if output_schema is not None:
            if _publishes(output_schema, version):
                call_result["structuredContent"] = result.structuredContent
            else:
                log_change(version, "removed", "structuredContent")
        call_result["isError"] = False
        return call_result


def _dump_all(objects: Iterable[BaseModel], version: str, field: str) -> list[dict[str, Any]]:
    """``objects``, the list ``field`` of a result, as a client at ``version`` gets them."""
    return [dump_for_version(obj, version, f"{field}[{i}]") for i, obj in enumerate(objects)]


def _publishes(output_schema: dict[str, Any], version: str) -> bool:
    """Whether a client at ``version`` gets a tool's ``output_schema``, and with it ``structuredContent``.

    2025-03-26 has neither field. Legacy versions up to 2025-11-25 require ``type: "object"`` at the root, and clients
    reject the whole ``tools/list`` otherwise; 2026-07-28 allows any JSON Schema.
    """
    rule = VERSION_RULES[version].structured_output
    return rule is StructuredOutput.ANY or (rule is StructuredOutput.OBJECT and output_schema.get("type") == "object")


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
    # cast(None, value) returns value: a cast does nothing at run time
    return cast(LoggingLevel, value) if value in LOG_LEVELS else None  # pragma: no mutate
