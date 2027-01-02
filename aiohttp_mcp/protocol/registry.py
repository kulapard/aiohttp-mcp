"""Tool, Resource, and Prompt registries for MCP server.

Manages registration, listing, and execution of MCP primitives.
Replaces FastMCP's internal tool/resource/prompt management.
"""

import base64
import functools
import inspect
import logging
import re
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from pydantic import AnyUrl, ValidationError

from .context import Context, find_context_kwarg, get_current_context
from .contract import Contract, refuse_x_mcp_header
from .func_metadata import InvalidSignature, call_awaiting, resolved_signature
from .models import (
    Annotations,
    BinaryContent,
    BlobResourceContents,
    CallToolResult,
    GetPromptResult,
    Icon,
    Prompt,
    PromptArgument,
    PromptMessage,
    ReadResourceContents,
    Resource,
    ResourceTemplate,
    TextResourceContents,
    Tool,
    ToolAnnotations,
)
from .typedefs import get_fn_name

logger = logging.getLogger(__name__)


class ToolError(Exception):
    """A failed tool call, whose text the client gets.

    Raise it in a tool to send your own error text, such as what the model should correct: it is the only way. The text
    of any other exception stays in the server log, and the client gets a fixed message (``Registry.call_tool``).
    """


class ResourceNotFoundError(ValueError):
    """The requested resource does not exist.

    Raise it without arguments in a resource function that finds nothing to return, such as no record with the id in
    the URI: the client gets the same error as for a URI that no resource or template matches. The library sets
    ``uri``, the URI that was read (``Registry.read_resource``).
    """

    def __init__(self, *, uri: str | None = None) -> None:
        # The text is in __str__: pickle calls the class with the arguments of Exception, and it takes none
        super().__init__()
        self.uri = uri

    def __str__(self) -> str:
        return "Unknown resource" if self.uri is None else f"Unknown resource: {self.uri}"


class PromptNotFoundError(ValueError):
    """Raised when no registered prompt has the requested name."""

    def __init__(self, name: str) -> None:
        super().__init__(f"Unknown prompt: {name}")
        self.name = name


class PromptArgumentError(ValueError):
    """Raised when the arguments do not match the prompt's parameters."""

    def __init__(self, name: str, message: str) -> None:
        super().__init__(message)
        self.name = name


# ---------------------------------------------------------------------------
# Internal definitions
# ---------------------------------------------------------------------------


@dataclass
class ToolDef:
    fn: Callable[..., Any]
    name: str
    title: str | None
    description: str
    contract: Contract
    context_kwarg: str | None
    annotations: ToolAnnotations | None = None
    icons: list[Icon] | None = None


@dataclass
class ResourceDef:
    fn: Callable[..., Any]
    uri: str
    name: str
    title: str | None
    description: str | None
    mime_type: str | None
    is_template: bool
    contract: Contract
    context_kwarg: str | None
    icons: list[Icon] | None = None
    annotations: Annotations | None = None


@dataclass
class PromptDef:
    fn: Callable[..., Any]
    name: str
    title: str | None
    description: str | None
    contract: Contract
    context_kwarg: str | None
    icons: list[Icon] | None = None

    def parameters(self) -> list[inspect.Parameter]:
        """The parameters a client passes by name: not ``*args``, ``**kwargs`` or the context.

        Registration refuses a positional-only parameter (``_check_callable``).
        """
        return [
            p
            for p in inspect.signature(self.fn).parameters.values()
            if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY) and p.name != self.context_kwarg
        ]

    def check_arguments(self, arguments: Mapping[str, Any]) -> None:
        """Raise ``PromptArgumentError`` for a missing required argument, or an unknown one without ``**kwargs``."""
        params = self.parameters()
        missing = [p.name for p in params if p.default is p.empty and p.name not in arguments]
        if missing:
            raise PromptArgumentError(
                self.name, f"Missing required argument for prompt '{self.name}': {', '.join(missing)}"
            )
        if any(p.kind is p.VAR_KEYWORD for p in inspect.signature(self.fn).parameters.values()):
            return
        known = {p.name for p in params}
        unexpected = [key for key in arguments if key not in known]
        if unexpected:
            raise PromptArgumentError(
                self.name, f"Unexpected argument for prompt '{self.name}': {', '.join(unexpected)}"
            )


# ---------------------------------------------------------------------------
# URI template matching
# ---------------------------------------------------------------------------

_URI_PARAM_RE = re.compile(r"\{(\w+)\}")


def _extract_uri_params(uri_template: str) -> list[str]:
    """Extract parameter names from a URI template like 'echo://{message}'."""
    return _URI_PARAM_RE.findall(uri_template)  # ty: ignore[unsound-return]  # one group, so strings


def _match_uri(uri_template: str, uri: str) -> dict[str, str] | None:
    """Match a URI against a template, returning extracted params or None."""
    # split() alternates the text between parameters with their names: ['data://', 'org', '/', 'repo', '']
    parts = _URI_PARAM_RE.split(uri_template)
    pattern = "".join(f"(?P<{part}>[^/]+)" if i % 2 else re.escape(part) for i, part in enumerate(parts))
    # Not fullmatch: "$" also matches before a final newline, which decides the template for a URI that ends in one
    match = re.match(pattern + "$", uri)
    return match.groupdict() if match else None  # ty: ignore[unsound-return]  # every group takes part in a match


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


class Registry:
    """Registry for MCP tools, resources, and prompts."""

    def __init__(
        self,
        *,
        warn_on_duplicate_tools: bool = True,
        warn_on_duplicate_resources: bool = True,
        warn_on_duplicate_prompts: bool = True,
    ) -> None:
        self._tools: dict[str, ToolDef] = {}
        self._resources: dict[str, ResourceDef] = {}
        self._prompts: dict[str, PromptDef] = {}
        self._warn_on_duplicate_tools = warn_on_duplicate_tools
        self._warn_on_duplicate_resources = warn_on_duplicate_resources
        self._warn_on_duplicate_prompts = warn_on_duplicate_prompts

    # -- Tool registration --------------------------------------------------

    def register_tool(
        self,
        fn: Callable[..., Any],
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        annotations: ToolAnnotations | None = None,
        icons: list[Icon] | None = None,
    ) -> None:
        tool_name = name or get_fn_name(fn)
        label = f"Tool {tool_name!r}"
        signature = resolved_signature(fn, label)
        _check_callable(signature, label)
        tool_description = description or _docstring(fn)

        ctx_kwarg = find_context_kwarg(signature)
        contract = Contract.of(
            fn, signature, label, [p for p in signature.parameters if p == ctx_kwarg], ready=(BinaryContent,)
        )
        refuse_x_mcp_header(contract.input_schema, get_fn_name(fn))

        if tool_name in self._tools and self._warn_on_duplicate_tools:
            logger.warning("Tool '%s' is already registered, overwriting", tool_name)

        self._tools[tool_name] = ToolDef(
            fn=fn,
            name=tool_name,
            title=title,
            description=tool_description,
            contract=contract,
            context_kwarg=ctx_kwarg,
            annotations=annotations,
            icons=icons,
        )

    def remove_tool(self, name: str) -> None:
        if name not in self._tools:
            raise ValueError(f"Unknown tool: {name}")
        del self._tools[name]

    async def list_tools(self) -> list[Tool]:
        tools: list[Tool] = []
        for td in self._tools.values():
            tools.append(
                Tool(
                    name=td.name,
                    title=td.title,
                    description=td.description,
                    inputSchema=td.contract.input_schema,
                    outputSchema=td.contract.output_schema,
                    icons=td.icons,
                    annotations=td.annotations,
                )
            )
        return tools

    def output_schema(self, name: str) -> dict[str, Any] | None:
        """The output schema of a tool, or None if its result has no ``structuredContent``."""
        return self._tool(name).contract.output_schema

    def _tool(self, name: str) -> ToolDef:
        td = self._tools.get(name)
        if td is None:
            raise ToolError(f"Unknown tool: {name}")
        return td

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> CallToolResult:
        """Call a tool and return its result.

        A tool with an output schema also returns its value as ``structuredContent``, next to the one text block with
        the same JSON that 2026-07-28 (Tools, Structured Content) recommends.

        Every failure raises ``ToolError``, whose text goes to the client: the text of the function's own
        ``ToolError``, or what is wrong with the arguments. For any other exception, which may hold details of the
        server, the text is fixed and the exception is the ``__cause__``.
        """
        td = self._tool(name)
        try:
            value = await call_awaiting(td.fn, _tool_arguments(td, arguments) | _context_argument(td.context_kwarg))
        except ToolError:
            raise
        except Exception as e:
            raise ToolError(f"Error executing tool '{name}'") from e

        try:
            result = td.contract.result(value)
        except Exception as e:
            described = td.contract.output_schema is not None
            reason = "Tool output does not match its output schema" if described else "Failed to serialize tool output"
            raise ToolError(reason) from e

        return CallToolResult(content=result.content, structuredContent=result.data)

    # -- Resource registration ----------------------------------------------

    def register_resource(
        self,
        fn: Callable[..., Any],
        uri: str,
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        mime_type: str | None = None,
        icons: list[Icon] | None = None,
        annotations: Annotations | None = None,
    ) -> None:
        label = f"Resource {uri!r}"
        signature = resolved_signature(fn, label)
        _check_callable(signature, label, variadic=True)
        resource_name = name or get_fn_name(fn)
        uri_params = _extract_uri_params(uri)
        is_template = bool(uri_params)
        ctx_kwarg = find_context_kwarg(signature)
        _check_uri_parameters(signature, label, uri_params, ctx_kwarg)
        if not is_template:
            _check_static_uri(uri, label)
        # A parameter the URI does not name keeps its default
        contract = Contract.of(
            fn, signature, label, skip_names=[p for p in signature.parameters if p not in uri_params]
        )
        _check_argument_names(contract, [p for p in signature.parameters.values() if p.name in uri_params], label)

        if uri in self._resources and self._warn_on_duplicate_resources:
            logger.warning("Resource '%s' is already registered, overwriting", uri)

        self._resources[uri] = ResourceDef(
            fn=fn,
            uri=uri,
            name=resource_name,
            title=title,
            description=description or _docstring(fn),
            mime_type=mime_type,
            is_template=is_template,
            contract=contract,
            context_kwarg=ctx_kwarg,
            icons=icons,
            annotations=annotations,
        )

    async def list_resources(self) -> list[Resource]:
        resources: list[Resource] = []
        for rd in self._resources.values():
            if not rd.is_template:
                resources.append(
                    Resource(
                        uri=AnyUrl(rd.uri),
                        name=rd.name,
                        title=rd.title,
                        description=rd.description,
                        mimeType=rd.mime_type,
                        icons=rd.icons,
                        annotations=rd.annotations,
                    )
                )
        return resources

    async def list_resource_templates(self) -> list[ResourceTemplate]:
        templates: list[ResourceTemplate] = []
        for rd in self._resources.values():
            if rd.is_template:
                templates.append(
                    ResourceTemplate(
                        uriTemplate=rd.uri,
                        name=rd.name,
                        title=rd.title,
                        description=rd.description,
                        mimeType=rd.mime_type,
                        icons=rd.icons,
                        annotations=rd.annotations,
                    )
                )
        return templates

    async def read_resource(self, uri: AnyUrl | str) -> Iterable[ReadResourceContents]:
        """The contents of the resource at ``uri``.

        A template matches if its parameters convert to what the function declares: ``r://{n}`` with ``n: int`` has no
        resource at ``r://abc``, and a template registered after it may. Once a function is called it has answered:
        its ``ResourceNotFoundError`` is raised with ``uri``, and no later template is tried.
        """
        uri_str = str(uri)

        # Try exact match first (static resources)
        if static := self._resources.get(uri_str) or self._listed_at(uri_str):
            return await self._call_resource(static, uri_str, {})

        # Try template matching
        for rd in self._resources.values():
            if rd.is_template:
                params = _match_uri(rd.uri, uri_str)
                if params is None:
                    continue
                try:
                    arguments = rd.contract.arguments(params)
                except ValidationError:
                    continue
                return await self._call_resource(rd, uri_str, arguments)

        raise ResourceNotFoundError(uri=uri_str)

    def _listed_at(self, uri: str) -> ResourceDef | None:
        """The static resource that ``list_resources`` lists at ``uri``, which may not be the URI it registered with.

        ``AnyUrl`` normalizes the URI for a client: ``https://example.com/`` for ``https://example.com``.
        """
        return next((rd for rd in self._resources.values() if not rd.is_template and str(AnyUrl(rd.uri)) == uri), None)

    async def _call_resource(
        self, rd: ResourceDef, uri: str, arguments: dict[str, Any]
    ) -> Iterable[ReadResourceContents]:
        try:
            value = await call_awaiting(rd.fn, arguments | _context_argument(rd.context_kwarg))
        except ResourceNotFoundError as e:
            # With a URI it comes from another resource that the function read
            if e.uri is not None:
                raise
            # A new exception, since the function may raise the same object for another URI
            raise ResourceNotFoundError(uri=uri) from e
        body, mime_type = rd.contract.body(rd.contract.checked(value))
        mime_type = rd.mime_type or mime_type
        if isinstance(body, bytes):
            blob = base64.b64encode(body).decode()
            return [BlobResourceContents(uri=AnyUrl(uri), blob=blob, mimeType=mime_type)]
        return [TextResourceContents(uri=AnyUrl(uri), text=body, mimeType=mime_type)]

    # -- Prompt registration ------------------------------------------------

    def register_prompt(
        self,
        fn: Callable[..., Any],
        name: str | None = None,
        title: str | None = None,
        description: str | None = None,
        icons: list[Icon] | None = None,
    ) -> None:
        prompt_name = name or get_fn_name(fn)
        label = f"Prompt {prompt_name!r}"
        signature = resolved_signature(fn, label)
        _check_callable(signature, label, variadic=True)
        ctx_kwarg = find_context_kwarg(signature)
        contract = Contract.of(
            fn,
            signature,
            label,
            [p for p in signature.parameters if p == ctx_kwarg],
            ready=(PromptMessage, GetPromptResult),
        )
        _check_argument_names(contract, [p for p in signature.parameters.values() if p.name != ctx_kwarg], label)

        if prompt_name in self._prompts and self._warn_on_duplicate_prompts:
            logger.warning("Prompt '%s' is already registered, overwriting", prompt_name)

        self._prompts[prompt_name] = PromptDef(
            fn=fn,
            name=prompt_name,
            title=title,
            description=description or _docstring(fn),
            contract=contract,
            context_kwarg=ctx_kwarg,
            icons=icons,
        )

    async def list_prompts(self) -> list[Prompt]:
        prompts: list[Prompt] = []
        for pd in self._prompts.values():
            args = [PromptArgument(name=p.name, required=p.default is p.empty) for p in pd.parameters()]

            prompts.append(
                Prompt(
                    name=pd.name,
                    title=pd.title,
                    description=pd.description,
                    arguments=args if args else None,
                    icons=pd.icons,
                )
            )
        return prompts

    async def get_prompt(self, name: str, arguments: dict[str, Any] | None = None) -> GetPromptResult:
        pd = self._prompts.get(name)
        if pd is None:
            raise PromptNotFoundError(name)

        raw = dict(arguments or {})
        pd.check_arguments(raw)
        # A prompt with **kwargs takes any argument, but the Context is the server's
        if pd.context_kwarg:
            raw.pop(pd.context_kwarg, None)
        try:
            converted = pd.contract.arguments(raw)
        except ValidationError as e:
            raise PromptArgumentError(name, f"Invalid argument for prompt '{name}': {_problems(e)}") from e
        value = await call_awaiting(pd.fn, converted | _context_argument(pd.context_kwarg))

        checked = pd.contract.checked(value)
        # With an output schema the value is data, whatever class it has
        if pd.contract.output_schema is None and (ready := _ready_prompt(checked)):
            return ready
        return GetPromptResult(
            messages=[PromptMessage(role="user", content=block) for block in pd.contract.content(checked)]
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _docstring(fn: Callable[..., Any]) -> str:
    """The docstring of ``fn``, or ``""`` without one.

    A ``functools.partial`` without its own has that of the class ``functools.partial``: its function's counts.
    """
    while isinstance(fn, functools.partial) and fn.__doc__ == functools.partial.__doc__:
        fn = fn.func
    return fn.__doc__ or ""


def _tool_arguments(td: ToolDef, raw: dict[str, Any]) -> dict[str, Any]:
    """The arguments of a tool call; raises ``ToolError`` with the validation error if they do not match.

    Apart from the call, so that a ``ValidationError`` the function raises is not taken for one of its arguments.
    """
    try:
        return td.contract.arguments(raw)
    except ValidationError as e:
        raise ToolError(str(e)) from e


def _context_argument(name: str | None) -> dict[str, Any]:
    """The ``Context`` for the parameter ``name``, or nothing for a function without one."""
    if name is None:
        return {}
    try:
        return {name: get_current_context()}
    except ValueError:
        return {name: Context()}


def _ready_prompt(value: Any) -> GetPromptResult | None:
    """The result a prompt returned ready: whole, or as its messages, also as dicts. None for any other value."""
    if isinstance(value, GetPromptResult):
        return value
    messages = [value] if isinstance(value, PromptMessage) else value
    if isinstance(messages, list | tuple) and all(map(_is_message, messages)):
        return GetPromptResult(messages=list(messages))
    return None


def _is_message(item: Any) -> bool:
    return isinstance(item, PromptMessage) or (isinstance(item, dict) and {"role", "content"} <= item.keys())


def _check_argument_names(contract: Contract, parameters: Iterable[inspect.Parameter], label: str) -> None:
    """Refuse a parameter with an alias: a client knows it by the name in the URI or in the prompt's arguments."""
    for p in parameters:
        if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY) and contract.hides_name(p.name):
            raise InvalidSignature(f"{label} parameter {p.name} has an alias, but a client sends it as {p.name!r}")


def _problems(error: ValidationError) -> str:
    """What is wrong with each argument, without the values, on one line."""
    return "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors())


def _check_callable(signature: inspect.Signature, label: str, *, variadic: bool = False) -> None:
    """Raise ``InvalidSignature`` for a callable with ``signature`` that would register and then fail or answer wrongly.

    A positional-only parameter has a name the call cannot take: a tool's input schema or a resource template's
    URI names it, and a call that sets it fails. Unless ``variadic``, as for a tool, whose input schema cannot
    describe them, ``*args`` and ``**kwargs`` are refused too. A resource or a prompt takes them: ``*args`` stays
    empty, a URI template's parameters fill a resource's ``**kwargs``, and a prompt with ``**kwargs`` takes any
    argument (#173). ``label`` names what is registered in the error (#226). ``resolved_signature`` refuses a callable
    without a signature.
    """
    for parameter in signature.parameters.values():
        if reason := _unpassable(parameter, variadic=variadic):
            raise InvalidSignature(f"{label} {reason}")


def _check_uri_parameters(
    signature: inspect.Signature, label: str, uri_params: list[str], context_kwarg: str | None
) -> None:
    """Raise ``InvalidSignature`` for a resource whose URI and function signature do not match.

    The URI names each parameter once, and not the injected ``Context`` parameter, whose value would replace the
    URI's. Each parameter without a default must be in the URI, and each URI parameter must be a parameter of the
    function, unless it takes ``**kwargs``. The parameters are those of ``signature``, from ``inspect.signature``,
    which a ``functools.wraps`` wrapper takes from the function it wraps unless it sets ``__signature__`` (#226).
    """
    if repeated := next((p for i, p in enumerate(uri_params) if p in uri_params[:i]), None):
        raise InvalidSignature(f"{label} names URI parameter {repeated} more than once")
    if context_kwarg in uri_params:
        raise InvalidSignature(f"{label} URI parameter {context_kwarg} is the injected Context parameter")
    parameters = signature.parameters.values()
    named = {p.name for p in parameters if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY)} - {context_kwarg}
    if missing := [p.name for p in parameters if p.name in named and p.default is p.empty and p.name not in uri_params]:
        raise InvalidSignature(f"{label} parameter {missing[0]} is not in its URI")
    takes_any = any(p.kind is p.VAR_KEYWORD for p in parameters)
    if extra := [p for p in uri_params if p not in named and not takes_any]:
        raise InvalidSignature(f"{label} URI parameter {extra[0]} is not a parameter of its function")


def _check_static_uri(uri: str, label: str) -> None:
    """Raise ``InvalidSignature`` for a resource whose URI ``Resource.uri`` refuses, such as ``notes.txt``.

    It could not be read, and it would fail the whole ``resources/list``. Not for a template, whose URI is known only
    once its parameters are filled in.
    """
    try:
        AnyUrl(uri)
    except ValidationError as e:
        raise InvalidSignature(f"{label} has an invalid URI: {e.errors()[0]['msg']}") from e


def _unpassable(parameter: inspect.Parameter, *, variadic: bool) -> str | None:
    """Why ``parameter`` cannot be registered, or None if it can."""
    if parameter.kind is parameter.POSITIONAL_ONLY:
        return f"parameter {parameter.name} is positional-only, which a client cannot pass by name"
    if variadic:
        return None
    if parameter.kind is parameter.VAR_POSITIONAL:
        return f"takes *{parameter.name}, which a tool's input schema cannot describe"
    if parameter.kind is parameter.VAR_KEYWORD:
        return f"takes **{parameter.name}, which a tool's input schema cannot describe"
    return None
