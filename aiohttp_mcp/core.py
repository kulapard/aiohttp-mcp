import logging
from collections.abc import Callable, Iterable, Sequence
from typing import Any, overload

from aiohttp import web
from pydantic import AnyUrl

from .protocol.context import Context
from .protocol.context import get_current_context as _get_current_context
from .protocol.models import (
    Annotations,
    CallToolResult,
    Content,
    GetPromptResult,
    Icon,
    Prompt,
    Resource,
    ResourceTemplate,
    TextResourceContents,
    Tool,
    ToolAnnotations,
)
from .protocol.registry import Registry, ToolError
from .protocol.server import MCPServer
from .protocol.typedefs import AnyFunction

# Re-export for public API
__all__ = ["AiohttpMCP", "ToolError"]


class AiohttpMCP:
    def __init__(
        self,
        name: str | None = None,
        instructions: str | None = None,
        debug: bool = False,
        # Keyword-only after debug: 0.7.x had log_level fourth, so a 0.7.x call with four or more positionals raises
        # TypeError instead of binding them one place left (#213; #177: old code fails loudly)
        *,
        warn_on_duplicate_resources: bool = True,
        warn_on_duplicate_tools: bool = True,
        warn_on_duplicate_prompts: bool = True,
        # The server's own version for serverInfo, not a protocol version
        version: str = "1.0.0",
    ) -> None:
        self._registry = Registry(
            warn_on_duplicate_tools=warn_on_duplicate_tools,
            warn_on_duplicate_resources=warn_on_duplicate_resources,
            warn_on_duplicate_prompts=warn_on_duplicate_prompts,
        )
        self._server = MCPServer(
            name=name,
            version=version,
            instructions=instructions,
            registry=self._registry,
        )
        self._app: web.Application | None = None

        if debug:
            logging.getLogger("aiohttp_mcp").setLevel(logging.DEBUG)

    @property
    def server(self) -> MCPServer:
        return self._server

    @property
    def app(self) -> web.Application:
        if self._app is None:
            raise RuntimeError("Application has not been built yet. Call `setup_app()` first.")
        return self._app

    def setup_app(self, app: web.Application) -> None:
        """Set the aiohttp application instance."""
        if self._app is not None:
            raise RuntimeError("Application has already been set. Cannot set it again.")
        self._app = app

    def tool(
        self,
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        annotations: ToolAnnotations | None = None,
        icons: list[Icon] | None = None,
    ) -> Callable[[AnyFunction], AnyFunction]:
        """Decorator to register a function as a tool."""

        def decorator(fn: AnyFunction) -> AnyFunction:
            self._registry.register_tool(
                fn,
                name=name,
                title=title,
                description=description,
                annotations=annotations,
                icons=icons,
            )
            return fn

        return decorator

    def add_tool(
        self,
        fn: AnyFunction,
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        annotations: ToolAnnotations | None = None,
        icons: list[Icon] | None = None,
    ) -> None:
        """Add a tool directly without using a decorator."""
        self._registry.register_tool(
            fn,
            name=name,
            title=title,
            description=description,
            annotations=annotations,
            icons=icons,
        )

    def remove_tool(self, name: str) -> None:
        """Remove a registered tool by name."""
        self._registry.remove_tool(name)

    def resource(
        self,
        uri: str,
        *,
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        mime_type: str | None = None,
        icons: list[Icon] | None = None,
        annotations: Annotations | None = None,
    ) -> Callable[[AnyFunction], AnyFunction]:
        """Decorator to register a function as a resource."""

        def decorator(fn: AnyFunction) -> AnyFunction:
            self._registry.register_resource(
                fn,
                uri=uri,
                name=name,
                title=title,
                description=description,
                mime_type=mime_type,
                icons=icons,
                annotations=annotations,
            )
            return fn

        return decorator

    def add_resource(self, fn: AnyFunction, uri: str, **kwargs: Any) -> None:
        """Add a resource directly without using a decorator."""
        self._registry.register_resource(fn, uri=uri, **kwargs)

    def prompt(
        self,
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        icons: list[Icon] | None = None,
    ) -> Callable[[AnyFunction], AnyFunction]:
        """Decorator to register a function as a prompt."""

        def decorator(fn: AnyFunction) -> AnyFunction:
            self._registry.register_prompt(
                fn,
                name=name,
                title=title,
                description=description,
                icons=icons,
            )
            return fn

        return decorator

    def add_prompt(self, fn: AnyFunction, **kwargs: Any) -> None:
        """Add a prompt directly without using a decorator."""
        self._registry.register_prompt(fn, **kwargs)

    async def list_tools(self, version: str | None = None) -> list[Tool]:
        """List all available tools, each with the ``outputSchema`` a client at protocol ``version`` gets.

        Without a version a tool has the schema a legacy version gets: only one with ``type: "object"`` at the root.
        A version the library does not know raises ``ValueError``.
        """
        return await self._registry.list_tools(version)

    async def list_resources(self) -> list[Resource]:
        """List all available resources."""
        return await self._registry.list_resources()

    async def list_resource_templates(self) -> list[ResourceTemplate]:
        """List all available resource templates."""
        return await self._registry.list_resource_templates()

    async def list_prompts(self) -> list[Prompt]:
        """List all available prompts."""
        return await self._registry.list_prompts()

    @overload
    async def call_tool(self, name: str, arguments: dict[str, Any], version: None = None) -> Sequence[Content]: ...

    @overload
    async def call_tool(self, name: str, arguments: dict[str, Any], version: str) -> CallToolResult: ...

    async def call_tool(
        self, name: str, arguments: dict[str, Any], version: str | None = None
    ) -> Sequence[Content] | CallToolResult:
        """Call a tool by name with arguments.

        Without a version, returns the content blocks the tool gives, without ``structuredContent``. With a protocol
        ``version``, returns the ``content`` and ``structuredContent`` a client at that version gets. A version the
        library does not know raises ``ValueError``.
        """
        if version is None:
            return await self._registry.call_tool(name, arguments)
        return await self._registry.call_tool_result(name, arguments, version)

    async def read_resource(self, uri: AnyUrl | str) -> Iterable[TextResourceContents]:
        """Read a resource by URI."""
        return await self._registry.read_resource(uri)

    async def get_prompt(self, name: str, arguments: dict[str, Any] | None = None) -> GetPromptResult:
        """Get a prompt by name with arguments."""
        return await self._registry.get_prompt(name, arguments)

    def get_context(self) -> Context:
        """Get the current request context."""
        return _get_current_context()
