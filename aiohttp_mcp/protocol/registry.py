"""Tool, Resource, and Prompt registries for MCP server.

Manages registration, listing, and execution of MCP primitives.
Replaces FastMCP's internal tool/resource/prompt management.
"""

import base64
import inspect
import logging
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from pydantic import AnyUrl, ValidationError

from .context import Context, find_context_kwarg, get_current_context
from .contract import Contract, Result, refuse_x_mcp_header
from .func_metadata import InvalidSignature, call_awaiting, resolved_signature
from .models import (
    SUPPORTED_PROTOCOL_VERSIONS,
    VERSION_RULES,
    Annotations,
    BlobResourceContents,
    CallToolResult,
    Content,
    GetPromptResult,
    Icon,
    Prompt,
    PromptArgument,
    PromptMessage,
    ReadResourceContents,
    Resource,
    ResourceLink,
    ResourceTemplate,
    StructuredOutput,
    TextContent,
    TextResourceContents,
    Tool,
    ToolAnnotations,
)
from .typedefs import get_fn_name

logger = logging.getLogger(__name__)


class ToolError(Exception):
    """Raised when a tool execution fails."""


class ResourceNotFoundError(ValueError):
    """Raised when no registered resource or template matches a URI."""

    def __init__(self, uri: str) -> None:
        super().__init__(f"Unknown resource: {uri}")
        self.uri = uri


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
    return _URI_PARAM_RE.findall(uri_template)


def _is_uri_template(uri: str) -> bool:
    return bool(_URI_PARAM_RE.search(uri))


def _match_uri(uri_template: str, uri: str) -> dict[str, str] | None:
    """Match a URI against a template, returning extracted params or None."""
    regex_parts = []
    last_end = 0
    for m in _URI_PARAM_RE.finditer(uri_template):
        regex_parts.append(re.escape(uri_template[last_end : m.start()]))
        regex_parts.append(f"(?P<{m.group(1)}>[^/]+)")
        last_end = m.end()
    regex_parts.append(re.escape(uri_template[last_end:]))
    full_pattern = "^" + "".join(regex_parts) + "$"

    match = re.match(full_pattern, uri)
    if match:
        return match.groupdict()
    return None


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
        _check_callable(signature, label, variadic=False)
        tool_description = description or fn.__doc__ or ""

        if tool_name in self._tools and self._warn_on_duplicate_tools:
            logger.warning("Tool '%s' is already registered, overwriting", tool_name)

        ctx_kwarg = find_context_kwarg(signature)
        skip_names = (ctx_kwarg,) if ctx_kwarg else ()

        contract = Contract.of(fn, signature, label, skip_names=skip_names)
        refuse_x_mcp_header(contract.input_schema, get_fn_name(fn))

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

    async def list_tools(self, version: str | None = None) -> list[Tool]:
        """The registered tools, each with the ``outputSchema`` a client at ``version`` gets.

        Without a version a tool has the schema a legacy version gets.
        """
        if version is not None:
            _check_version(version)
        tools: list[Tool] = []
        for td in self._tools.values():
            tools.append(
                Tool(
                    name=td.name,
                    title=td.title,
                    description=td.description,
                    inputSchema=td.contract.input_schema,
                    outputSchema=_output_schema_at(td.contract, version),
                    icons=td.icons,
                    annotations=td.annotations,
                )
            )
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Sequence[Content]:
        _, result = await self._call_tool(name, arguments)
        return result.content

    async def call_tool_result(self, name: str, arguments: dict[str, Any], version: str) -> CallToolResult:
        """Call a tool and return what a client at protocol ``version`` gets.

        The version changes the packaging, not the data (ADR 0005): a tool that advertises an ``outputSchema`` at
        ``version`` also returns its value as ``structuredContent``, next to the one text block with the same JSON
        that 2026-07-28 (Tools, Structured Content) recommends.
        """
        _check_version(version)
        contract, result = await self._call_tool(name, arguments)
        content = [_block_at(block, version) for block in result.content]
        if _output_schema_at(contract, version) is None:
            return {"content": content}
        return {"content": content, "structuredContent": result.data}

    async def _call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[Contract, Result]:
        td = self._tools.get(name)
        if td is None:
            raise ToolError(f"Unknown tool: {name}")

        try:
            value = await call_awaiting(td.fn, td.contract.arguments(arguments) | _context_argument(td.context_kwarg))
        except ToolError:
            raise
        except Exception as e:
            raise ToolError(str(e)) from e

        try:
            return td.contract, td.contract.result(value)
        except Exception as e:
            described = td.contract.output_schema is not None
            reason = "Tool output does not match its output schema" if described else "Failed to serialize tool output"
            raise ToolError(f"{reason}: {e}") from e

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
        is_template = _is_uri_template(uri)
        uri_params = _extract_uri_params(uri) if is_template else []
        ctx_kwarg = find_context_kwarg(signature)
        _check_uri_parameters(signature, label, uri_params, ctx_kwarg)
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
            description=description or fn.__doc__ or "",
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
        resource at ``r://abc``, and a template registered after it may.
        """
        uri_str = str(uri)

        # Try exact match first (static resources)
        if uri_str in self._resources:
            rd = self._resources[uri_str]
            return await self._call_resource(rd, uri_str, {})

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

        raise ResourceNotFoundError(uri_str)

    async def _call_resource(
        self, rd: ResourceDef, uri: str, arguments: dict[str, Any]
    ) -> Iterable[ReadResourceContents]:
        value = await call_awaiting(rd.fn, arguments | _context_argument(rd.context_kwarg))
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
        if prompt_name in self._prompts and self._warn_on_duplicate_prompts:
            logger.warning("Prompt '%s' is already registered, overwriting", prompt_name)

        ctx_kwarg = find_context_kwarg(signature)
        contract = Contract.of(fn, signature, label, skip_names=(ctx_kwarg,) if ctx_kwarg else ())
        _check_argument_names(contract, [p for p in signature.parameters.values() if p.name != ctx_kwarg], label)

        self._prompts[prompt_name] = PromptDef(
            fn=fn,
            name=prompt_name,
            title=title,
            description=description or fn.__doc__ or "",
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
        if isinstance(checked, GetPromptResult):
            return checked
        if isinstance(checked, list) and _are_messages(checked, pd.contract.output_schema):
            return GetPromptResult(messages=checked)
        return GetPromptResult(
            messages=[PromptMessage(role="user", content=block) for block in pd.contract.content(checked)]
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _context_argument(name: str | None) -> dict[str, Any]:
    """The ``Context`` for the parameter ``name``, or nothing for a function without one."""
    if name is None:
        return {}
    try:
        return {name: get_current_context()}
    except ValueError:
        return {name: Context()}


def _are_messages(items: list[Any], output_schema: dict[str, Any] | None) -> bool:
    """Whether a list a prompt returned is its messages, not data.

    The return type decides: only without an output schema is a dict with the keys of a message one, and an empty
    list no messages, unless the schema is of ``PromptMessage``.
    """
    if output_schema is not None and not items:
        return PromptMessage.__name__ in output_schema.get("$defs", {})
    return all(
        isinstance(item, PromptMessage)
        or (output_schema is None and isinstance(item, dict) and {"role", "content"} <= item.keys())
        for item in items
    )


def _check_argument_names(contract: Contract, parameters: Iterable[inspect.Parameter], label: str) -> None:
    """Refuse a parameter with an alias: a client knows it by the name in the URI or in the prompt's arguments."""
    for p in parameters:
        if p.kind in (p.POSITIONAL_OR_KEYWORD, p.KEYWORD_ONLY) and p.name not in contract.json_types:
            raise InvalidSignature(f"{label} parameter {p.name} has an alias, but a client sends it as {p.name!r}")


def _problems(error: ValidationError) -> str:
    """What is wrong with each argument, without the values, on one line."""
    return "; ".join(f"{'.'.join(map(str, e['loc']))}: {e['msg']}" for e in error.errors())


def _check_callable(signature: inspect.Signature, label: str, *, variadic: bool) -> None:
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


def _check_version(version: str) -> None:
    if version not in SUPPORTED_PROTOCOL_VERSIONS:
        raise ValueError(
            f"Unknown protocol version: {version}. Known versions: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)}"
        )


def _output_schema_at(contract: Contract, version: str | None) -> dict[str, Any] | None:
    """The ``outputSchema`` a tool advertises at ``version``, or None for a legacy version without one.

    2025-03-26 has no ``outputSchema``. Legacy versions up to 2025-11-25 require ``type: "object"`` at the root,
    and clients reject the whole ``tools/list`` otherwise; 2026-07-28 allows any JSON Schema.
    """
    rule = VERSION_RULES[version].structured_output if version is not None else StructuredOutput.OBJECT
    if contract.output_schema is None or rule is StructuredOutput.NONE:
        return None
    if rule is StructuredOutput.ANY or contract.output_schema.get("type") == "object":
        return contract.output_schema
    return None


def prompt_at(result: GetPromptResult, version: str) -> GetPromptResult:
    """``result`` as a client at ``version`` gets it, as a copy (``_block_at``)."""
    messages = [m.model_copy(update={"content": _block_at(m.content, version)}) for m in result.messages]
    return result.model_copy(update={"messages": messages})


def _block_at(block: Content, version: str) -> Content:
    """``block`` as a client at ``version`` gets it: a ``ResourceLink`` becomes a text block ``<name>: <uri>`` at a
    version without resource_link blocks (``VersionRules.resource_links``), and every other block stays.
    """
    if isinstance(block, ResourceLink) and not VERSION_RULES[version].resource_links:
        return TextContent(text=f"{block.name}: {block.uri}")
    return block
