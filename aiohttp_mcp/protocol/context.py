"""Context system for MCP tools.

Provides request context propagation via contextvars, with support for
logging, progress reporting, and resource reading.
"""

from __future__ import annotations

import contextvars
import inspect
from collections.abc import Iterable
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, get_args, get_origin

if TYPE_CHECKING:
    from aiohttp.web import Application, Request

from .models import LOG_LEVELS, LoggingLevel
from .typedefs import NotificationSender, ResourceReader


@dataclass
class RequestContext:
    """Per-request context holding the aiohttp Request."""

    request_id: str | int | None = None
    request: Request | None = None
    # The version this request is served at: the one its MCP-Protocol-Version
    # header names, or 2025-03-26 if it names none.
    protocol_version: str | None = None
    # params._meta.progressToken; None when the request asks for no progress.
    progress_token: str | int | None = None
    # The least severe log level the request gets messages at; None when it asks for no log messages
    log_level: LoggingLevel | None = None


class Context:
    """MCP tool context providing access to request data, logging, and progress.

    Tools can declare a parameter of this type to receive the context::

        @mcp.tool()
        async def my_tool(arg: str, ctx: Context) -> str:
            await ctx.info(f"Processing {arg}")
            db = ctx.app["db_pool"]
            ...
    """

    def __init__(
        self,
        request_context: RequestContext | None = None,
        *,
        send_notification: NotificationSender | None = None,
        read_resource: ResourceReader | None = None,
    ) -> None:
        self._request_context = request_context or RequestContext()
        self._send_notification = send_notification
        self._read_resource = read_resource

    @property
    def request(self) -> Request:
        """The aiohttp Request for the current call.

        Raises ``RuntimeError`` outside of an HTTP request, such as in a tool called with ``mcp.call_tool()``.
        """
        request = self._request_context.request
        if request is None:
            raise RuntimeError("No HTTP request context available: ctx.request and ctx.app need an HTTP request")
        return request

    @property
    def request_id(self) -> str | int | None:
        """The JSON-RPC request ID for the current call."""
        return self._request_context.request_id

    @property
    def protocol_version(self) -> str | None:
        """The protocol version the current request is served at; None outside a server request."""
        return self._request_context.protocol_version

    @property
    def app(self) -> Application:
        """The aiohttp Application instance for the current request.

        Use this to access shared state stored on the app::

            @mcp.tool()
            async def my_tool(query: str) -> str:
                ctx = get_current_context()
                db_pool = ctx.app["db_pool"]
                ...

        It is the application whose router serves the MCP path: under ``setup_mcp_subapp()``, the MCP
        sub-application and not its parent. Read state the parent holds as ``ctx.request.config_dict["db_pool"]``,
        which looks in the sub-application first, then in its parents.

        Raises ``RuntimeError`` outside of an HTTP request, as ``request`` does.
        """
        return self.request.app

    # -- Logging methods (send notifications/message to client) --

    async def log(
        self,
        level: LoggingLevel,
        message: str,
        *,
        logger_name: str | None = None,
    ) -> None:
        """Send a log message to the MCP client.

        A no-op below the level the request asks for, and for a 2026-07-28 request that asks for no log messages.
        Raises ``ValueError`` for a ``level`` that is not a log level, whatever the request asks for.
        """
        if level not in LOG_LEVELS:
            raise ValueError(f"Unknown log level: {level!r}; expected one of {', '.join(LOG_LEVELS)}")
        sender = self._send_notification
        min_level = self._request_context.log_level
        if sender is None or min_level is None or LOG_LEVELS.index(level) < LOG_LEVELS.index(min_level):
            return
        params: dict[str, Any] = {"level": level, "data": message}
        if logger_name is not None:
            params["logger"] = logger_name
        await sender("notifications/message", params)

    async def debug(self, message: str) -> None:
        """Send a debug log message to the client."""
        await self.log("debug", message)

    async def info(self, message: str) -> None:
        """Send an info log message to the client."""
        await self.log("info", message)

    async def warning(self, message: str) -> None:
        """Send a warning log message to the client."""
        await self.log("warning", message)

    async def error(self, message: str) -> None:
        """Send an error log message to the client."""
        await self.log("error", message)

    # -- Progress reporting --

    async def report_progress(
        self,
        progress: float,
        total: float | None = None,
        message: str | None = None,
    ) -> None:
        """Report progress for the current operation.

        A no-op unless the request gave a progress token in ``params._meta``:
        the client asks for progress by sending one, and each notification
        carries it back.
        """
        sender = self._send_notification
        token = self._request_context.progress_token
        if sender is None or token is None:
            return
        params: dict[str, Any] = {"progressToken": token, "progress": progress}
        if total is not None:
            params["total"] = total
        if message is not None:
            params["message"] = message
        await sender("notifications/progress", params)

    # -- Resource reading --

    async def read_resource(self, uri: str) -> Iterable[Any]:
        """Read a resource by URI. Raises ``ResourceNotFoundError`` if it does not exist."""
        reader = self._read_resource
        if reader is None:
            raise RuntimeError("read_resource is not available outside of a server request")
        return await reader(uri)


# ContextVar for propagating the current context through async call chains
_current_context: contextvars.ContextVar[Context | None] = contextvars.ContextVar("_current_context", default=None)


def get_current_context() -> Context:
    """Get the current MCP context from the contextvar.

    Raises ValueError if no context is set.
    """
    ctx = _current_context.get()
    if ctx is None:
        raise ValueError("No MCP context is currently set")
    return ctx


def set_current_context(ctx: Context | None) -> contextvars.Token[Context | None]:
    """Set the current MCP context."""
    return _current_context.set(ctx)


def reset_current_context(token: contextvars.Token[Context | None]) -> None:
    """Restore the context that was current before ``set_current_context`` returned ``token``."""
    _current_context.reset(token)


def find_context_kwarg(signature: inspect.Signature) -> str | None:
    """The name of the parameter typed as Context in ``signature``, a function's resolved signature (#217)."""
    for param in signature.parameters.values():
        if _names_context(param.annotation):
            return param.name
    return None


def _names_context(annotation: Any) -> bool:
    """True if ``annotation`` is Context or a generic alias of it, or has one among its type arguments.

    ``Context | None`` and ``Annotated[Context, ...]`` match, and so does ``list[Context]``.
    """
    if annotation is inspect.Parameter.empty:
        return False
    if annotation is Context or get_origin(annotation) is Context:
        return True
    return any(arg is Context or get_origin(arg) is Context for arg in get_args(annotation))
