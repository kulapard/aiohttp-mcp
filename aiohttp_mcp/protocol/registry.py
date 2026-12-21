"""Tool, Resource, and Prompt registries for MCP server.

Manages registration, listing, and execution of MCP primitives.
Replaces FastMCP's internal tool/resource/prompt management.
"""

import contextlib
import dataclasses
import functools
import inspect
import json as _json_module
import logging
import operator
import re
import sys
import types
import typing
import warnings
from collections.abc import Callable, Generator, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Annotated, Any, ForwardRef, Literal, Union, get_args, get_origin, get_type_hints

from pydantic import AnyUrl, BaseModel, PydanticUndefinedAnnotation, TypeAdapter

from .context import Context, find_context_kwarg, get_current_context
from .func_metadata import FuncMetadata, InvalidSignature, call_awaiting, func_metadata
from .models import (
    SUPPORTED_PROTOCOL_VERSIONS,
    VERSION_RULES,
    Annotations,
    AudioContent,
    CallToolResult,
    Content,
    EmbeddedResource,
    GetPromptResult,
    Icon,
    ImageContent,
    Prompt,
    PromptArgument,
    PromptMessage,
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
    fn_metadata: FuncMetadata
    context_kwarg: str | None
    annotations: ToolAnnotations | None = None
    icons: list[Icon] | None = None
    output_schema: dict[str, Any] | None = None
    output_adapter: TypeAdapter[Any] | None = None
    structured_adapter: TypeAdapter[Any] | None = None


@dataclass
class ResourceDef:
    fn: Callable[..., Any]
    uri: str
    name: str
    title: str | None
    description: str | None
    mime_type: str | None
    is_template: bool
    context_kwarg: str | None
    icons: list[Icon] | None = None
    annotations: Annotations | None = None
    uri_params: list[str] = field(default_factory=list)


@dataclass
class PromptDef:
    fn: Callable[..., Any]
    name: str
    title: str | None
    description: str | None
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
        _check_callable(fn, f"Tool {tool_name!r}", variadic=False)
        tool_description = description or fn.__doc__ or ""

        if tool_name in self._tools and self._warn_on_duplicate_tools:
            logger.warning("Tool '%s' is already registered, overwriting", tool_name)

        ctx_kwarg = find_context_kwarg(fn)
        skip_names = (ctx_kwarg,) if ctx_kwarg else ()

        meta_obj = func_metadata(fn, skip_names=skip_names)

        output_schema, output_adapter, structured_adapter = _build_output_adapter(fn, tool_name)

        self._tools[tool_name] = ToolDef(
            fn=fn,
            name=tool_name,
            title=title,
            description=tool_description,
            fn_metadata=meta_obj,
            context_kwarg=ctx_kwarg,
            annotations=annotations,
            icons=icons,
            output_schema=output_schema,
            output_adapter=output_adapter,
            structured_adapter=structured_adapter,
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
            schema = td.fn_metadata.arg_model.clean_schema()
            tools.append(
                Tool(
                    name=td.name,
                    title=td.title,
                    description=td.description,
                    inputSchema=schema,
                    outputSchema=_output_schema_at(td, version),
                    icons=td.icons,
                    annotations=td.annotations,
                )
            )
        return tools

    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Sequence[Content]:
        td, result = await self._call_tool(name, arguments)
        return _build_content(td, result)

    async def call_tool_result(self, name: str, arguments: dict[str, Any], version: str) -> CallToolResult:
        """Call a tool and return what a client at protocol ``version`` gets.

        A tool that advertises an ``outputSchema`` at ``version`` returns its value as ``structuredContent`` and, as
        2026-07-28 (Tools, Structured Content) recommends, its serialized JSON as the one text block. Clients reject a
        result without it for such tools, so a return value that does not match the schema is a tool error.
        """
        _check_version(version)
        td, result = await self._call_tool(name, arguments)
        if td.structured_adapter is None or _output_schema_at(td, version) is None:
            return {"content": _content_at(_build_content(td, result), version)}

        object_only = VERSION_RULES[version].structured_output is StructuredOutput.OBJECT
        structured, text = _build_structured_content(td.structured_adapter, result, object_only=object_only)
        return {"content": [TextContent(text=text)], "structuredContent": structured}

    async def _call_tool(self, name: str, arguments: dict[str, Any]) -> tuple[ToolDef, Any]:
        td = self._tools.get(name)
        if td is None:
            raise ToolError(f"Unknown tool: {name}")

        extra_args: dict[str, Any] | None = None
        if td.context_kwarg:
            try:
                ctx = get_current_context()
            except ValueError:
                ctx = Context()
            extra_args = {td.context_kwarg: ctx}

        try:
            result = await td.fn_metadata.call_fn_with_arg_validation(
                fn=td.fn,
                arguments_to_validate=arguments,
                arguments_to_pass_directly=extra_args,
            )
        except ToolError:
            raise
        except Exception as e:
            raise ToolError(str(e)) from e

        return td, result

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
        _check_callable(fn, f"Resource {uri!r}", variadic=True)
        resource_name = name or get_fn_name(fn)
        is_template = _is_uri_template(uri)
        uri_params = _extract_uri_params(uri) if is_template else []
        ctx_kwarg = find_context_kwarg(fn)
        _check_uri_parameters(fn, f"Resource {uri!r}", uri_params, ctx_kwarg)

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
            context_kwarg=ctx_kwarg,
            icons=icons,
            annotations=annotations,
            uri_params=uri_params,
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

    async def read_resource(self, uri: AnyUrl | str) -> Iterable[TextResourceContents]:
        uri_str = str(uri)

        # Try exact match first (static resources)
        if uri_str in self._resources:
            rd = self._resources[uri_str]
            return await self._call_resource(rd, uri_str, {})

        # Try template matching
        for rd in self._resources.values():
            if rd.is_template:
                params = _match_uri(rd.uri, uri_str)
                if params is not None:
                    return await self._call_resource(rd, uri_str, params)

        raise ResourceNotFoundError(uri_str)

    async def _call_resource(self, rd: ResourceDef, uri: str, params: dict[str, str]) -> Iterable[TextResourceContents]:
        kwargs: dict[str, Any] = dict(params)
        if rd.context_kwarg:
            try:
                kwargs[rd.context_kwarg] = get_current_context()
            except ValueError:
                kwargs[rd.context_kwarg] = Context()

        result = await call_awaiting(rd.fn, kwargs)

        content = str(result)
        return [
            TextResourceContents(
                uri=AnyUrl(uri),
                text=content,
                mimeType=rd.mime_type or "text/plain",
            )
        ]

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
        _check_callable(fn, f"Prompt {prompt_name!r}", variadic=True)
        if prompt_name in self._prompts and self._warn_on_duplicate_prompts:
            logger.warning("Prompt '%s' is already registered, overwriting", prompt_name)

        ctx_kwarg = find_context_kwarg(fn)

        self._prompts[prompt_name] = PromptDef(
            fn=fn,
            name=prompt_name,
            title=title,
            description=description or fn.__doc__ or "",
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

        kwargs = dict(arguments or {})
        pd.check_arguments(kwargs)
        if pd.context_kwarg:
            try:
                kwargs[pd.context_kwarg] = get_current_context()
            except ValueError:
                kwargs[pd.context_kwarg] = Context()

        result = await call_awaiting(pd.fn, kwargs)

        # Convert result to PromptMessage
        if isinstance(result, GetPromptResult):
            return result
        if isinstance(result, list):
            return GetPromptResult(messages=result)

        # Simple string result -> user message
        text = str(result)
        return GetPromptResult(
            messages=[
                PromptMessage(
                    role="user",
                    content=TextContent(text=text),
                )
            ]
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _check_callable(fn: Callable[..., Any], label: str, *, variadic: bool) -> None:
    """Raise ``InvalidSignature`` for a callable that would register and then fail or answer wrongly.

    A positional-only parameter has a name the call cannot take: a tool's input schema or a resource template's
    URI names it, and a call that sets it fails. Unless ``variadic``, as for a tool, whose input schema cannot
    describe them, ``*args`` and ``**kwargs`` are refused too. A resource or a prompt takes them: ``*args`` stays
    empty, a URI template's parameters fill a resource's ``**kwargs``, and a prompt with ``**kwargs`` takes any
    argument (#173). ``label`` names what is registered in the error (#226).
    """
    try:
        parameters = inspect.signature(fn).parameters.values()
    except (ValueError, TypeError) as e:
        raise InvalidSignature(f"{label} has no signature: {e}") from e
    for parameter in parameters:
        if reason := _unpassable(parameter, variadic=variadic):
            raise InvalidSignature(f"{label} {reason}")


def _check_uri_parameters(fn: Callable[..., Any], label: str, uri_params: list[str], context_kwarg: str | None) -> None:
    """Raise ``InvalidSignature`` for a resource whose URI and function signature do not match.

    The URI names each parameter once, and not the injected ``Context`` parameter, whose value would replace the
    URI's. Each parameter without a default must be in the URI, and each URI parameter must be a parameter of the
    function, unless it takes ``**kwargs``. The parameters are those of ``inspect.signature``, which a
    ``functools.wraps`` wrapper takes from the function it wraps unless it sets ``__signature__`` (#226).
    """
    if repeated := next((p for i, p in enumerate(uri_params) if p in uri_params[:i]), None):
        raise InvalidSignature(f"{label} names URI parameter {repeated} more than once")
    if context_kwarg in uri_params:
        raise InvalidSignature(f"{label} URI parameter {context_kwarg} is the injected Context parameter")
    parameters = inspect.signature(fn).parameters.values()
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


def _build_output_adapter(
    fn: Callable[..., Any], name: str
) -> tuple[dict[str, Any] | None, TypeAdapter[Any] | None, TypeAdapter[Any] | None]:
    """Inspect the return annotation of ``fn``, the tool ``name``, and build outputSchema + TypeAdapters.

    Raises ``InvalidSignature`` for an annotation with a forward reference to a name that is not defined
    where it resolves: the tool's module, or the module of a class or alias the annotation holds (issue #217).

    Returns (output_schema, output_adapter, structured_adapter) where:
    - output_schema is the JSON Schema of the serialized return value, whatever its root;
      ``_output_schema_at`` decides which protocol versions see it. ``str``, ``bytes``, ``None``
      and ``Any`` get none, since ``structuredContent`` would only repeat the text. A content
      block, alone or in a list, sequence or union, gets none either: a block or a ``list`` of
      blocks goes to ``content`` unchanged
    - output_adapter is only set for structured types (BaseModel, dataclass) that need
      special serialization via TypeAdapter.dump_json()
    - structured_adapter is set together with output_schema and produces ``structuredContent``
    """
    try:
        sig = inspect.signature(fn, eval_str=True)
    except (ValueError, TypeError):
        logger.debug(
            "Could not inspect signature of '%s' for outputSchema generation",
            getattr(fn, "__qualname__", fn),
            exc_info=True,
        )
        return None, None, None

    if sig.return_annotation is inspect.Parameter.empty:
        return None, None, None

    # The function the signature comes from: its module is where the annotation's forward references resolve
    owner = _signature_owner(fn)
    namespace: dict[str, Any] = getattr(owner, "__globals__", {})
    type_params = {param.__name__: param for param in getattr(owner, "__type_params__", ())}
    annotation = _resolved_return_annotation(sig.return_annotation, namespace, type_params)
    return_type = get_args(annotation)[0] if get_origin(annotation) is Annotated else annotation
    # structuredContent would only repeat the text the tool returns
    if _read_through(return_type, set()) in _TEXT_LIKE_TYPES:
        return None, None, None

    built = _adapter_and_schema(annotation, namespace, fn, name)
    if built is None:
        return None, None, None
    adapter, schema = built

    # Content blocks are the tool's content, not a value to describe with a schema
    if _returns_content_blocks(return_type, adapter.core_schema):
        return None, None, None
    # A text-like type the annotation does not show, such as a generic alias of str
    if not isinstance(return_type, type) and _is_text_like_core_schema(adapter.core_schema):
        return None, None, None

    # Only use adapter for serialization of structured types (BaseModel, dataclass).
    # Simple types (str, int, dict, list) are already handled by _convert_to_content.
    is_model = isinstance(annotation, type) and issubclass(annotation, BaseModel)
    is_dc = dataclasses.is_dataclass(annotation) and isinstance(annotation, type)
    serialization_adapter = adapter if (is_model or is_dc) else None

    return schema, serialization_adapter, adapter


def _adapter_and_schema(
    annotation: Any, namespace: dict[str, Any], fn: Callable[..., Any], name: str
) -> tuple[TypeAdapter[Any], dict[str, Any]] | None:
    """The adapter of ``annotation`` and the JSON Schema of what it serializes, or None where pydantic builds neither.

    Raises ``InvalidSignature`` for a name pydantic reads in the annotation and cannot resolve. Any other
    failure is logged as a warning, and the tool ``name`` then registers without an ``outputSchema``.
    """
    try:
        adapter = _type_adapter(annotation, namespace)
        return adapter, adapter.json_schema(mode="serialization")
    except PydanticUndefinedAnnotation as e:
        # Decision of 2026-12-21 (issue #217): refused, where it once got the schema of a name registry.py imports
        raise InvalidSignature(f"Unable to resolve the return annotation of {name!r}: {e.message}") from e
    except Exception:
        logger.warning(
            "Could not generate outputSchema for '%s' with return annotation %r",
            getattr(fn, "__qualname__", fn),
            annotation,
            exc_info=True,
        )
        return None


def _check_version(version: str) -> None:
    if version not in SUPPORTED_PROTOCOL_VERSIONS:
        raise ValueError(
            f"Unknown protocol version: {version}. Known versions: {', '.join(SUPPORTED_PROTOCOL_VERSIONS)}"
        )


def _output_schema_at(td: ToolDef, version: str | None) -> dict[str, Any] | None:
    """The ``outputSchema`` a tool advertises at ``version``, or None for a legacy version without one.

    2025-03-26 has no ``outputSchema``. Legacy versions up to 2025-11-25 require ``type: "object"`` at the root,
    and clients reject the whole ``tools/list`` otherwise; 2026-07-28 allows any JSON Schema.
    """
    rule = VERSION_RULES[version].structured_output if version is not None else StructuredOutput.OBJECT
    if td.output_schema is None or rule is StructuredOutput.NONE:
        return None
    if rule is StructuredOutput.ANY or td.output_schema.get("type") == "object":
        return td.output_schema
    return None


class _RefersToItself(Exception):
    """A forward reference whose value holds that reference again."""


def _resolved_return_annotation(
    annotation: Any, namespace: dict[str, Any], type_params: dict[str, Any], resolving: frozenset[str] = frozenset()
) -> Any:
    """``annotation``, the return annotation of the tool's signature, with forward references resolved, metadata kept.

    They resolve in ``namespace``, the globals of the function the signature comes from (``_signature_owner``),
    and in its ``type_params``. ``get_type_hints`` fails for the whole annotation on one string it cannot
    evaluate, whatever it raises, also on a string pydantic never reads (``Tagged["1/0"]``). The type
    arguments are then resolved one by one (``_with_resolved_arguments``), so that pydantic gets as a string
    only what this namespace does not resolve: it would read ``Box["Payload"]`` in the module that defines
    ``Box``.

    ``resolving`` holds the strings being resolved. One whose value holds it again
    (``Tree = list[Box["Tree"]]``) stays a string, which pydantic follows as a recursive type.

    Up to Python 3.13 equal ``Annotated[...]`` expressions in different modules share one ``ForwardRef``,
    which keeps the value it was first evaluated to. A ``localns`` that is not the module's globals makes
    ``get_type_hints`` evaluate it again, in that module.
    """
    name = annotation if isinstance(annotation, str) else getattr(annotation, "__forward_arg__", None)
    if name is None:
        return _evaluated(annotation, namespace, type_params, resolving)
    if name in resolving:
        raise _RefersToItself
    try:
        return _evaluated(annotation, namespace, type_params, resolving | {name})
    except _RefersToItself:
        return annotation


def _evaluated(
    annotation: Any, namespace: dict[str, Any], type_params: dict[str, Any], resolving: frozenset[str]
) -> Any:
    """``annotation`` as ``get_type_hints`` evaluates it, or else as written, with its type arguments resolved."""
    return_only = types.SimpleNamespace(__annotations__={"return": annotation})
    read = False
    with contextlib.suppress(Exception):
        annotation = get_type_hints(return_only, namespace, type_params, include_extras=True)["return"]
        read = True
    return _with_resolved_arguments(annotation, namespace, type_params, resolving, read)


def _with_resolved_arguments(
    annotation: Any, namespace: dict[str, Any], type_params: dict[str, Any], resolving: frozenset[str], read: bool
) -> Any:
    """``annotation`` with its type arguments resolved one by one (see ``_resolved_return_annotation``).

    ``read`` says that ``get_type_hints`` evaluated ``annotation``. Its arguments are then as resolved as
    they get: a ``ForwardRef`` left in them is a name that refers to itself, and evaluating it again
    would never end. Only the arguments of a generic pydantic model are still as written, since
    ``get_type_hints`` does not look into that class.

    An argument that is neither a string nor a subscription stays as it is: it may be data, such as the
    ``None`` of a generic that takes values. The generic is subscripted again only if an argument changed,
    from a frame without local variables (``_call_in_namespace``): a generic pydantic model rebuilds itself
    with the local variables of the frame that subscripts it.
    """
    subscription = _subscription(annotation)
    if subscription is None:
        return annotation
    generic, arguments, metadata = subscription
    as_written = not read or get_origin(annotation) is None
    resolved = tuple(
        _resolved_return_annotation(argument, namespace, type_params, resolving)
        if as_written and (isinstance(argument, str | ForwardRef) or _subscription(argument))
        else _with_resolved_arguments(argument, namespace, type_params, resolving, read=True)
        for argument in arguments
    )
    if any(new is not old for new, old in zip(resolved, arguments, strict=True)):
        key = (*resolved, *metadata)
        with contextlib.suppress(Exception):  # a generic that does not take these arguments stays as written
            subscript = functools.partial(operator.getitem, generic)
            annotation = _call_in_namespace(namespace, subscript, key if len(key) > 1 else key[0])
    return annotation


def _subscription(annotation: Any) -> tuple[Any, tuple[Any, ...], tuple[Any, ...]] | None:
    """What ``annotation`` is a subscription of: the generic, its type arguments, and what follows them.

    None for an annotation that has no type arguments: a class, a string, and ``Literal``, whose arguments
    are values. The metadata of ``Annotated`` follows its one type argument. A generic pydantic model with
    arguments is a class of its own, which keeps a string argument as it was written.
    """
    origin, arguments = get_origin(annotation), get_args(annotation)
    model = getattr(annotation, "__pydantic_generic_metadata__", None) if isinstance(annotation, type) else None
    if model and model["origin"]:
        return model["origin"], model["args"], ()
    if origin is None or origin is Literal:
        return None
    if origin is Annotated:
        return Annotated, arguments[:1], arguments[1:]
    # X | Y cannot be subscripted before Python 3.14, Union can
    return Union if origin is types.UnionType else origin, arguments, ()


def _type_adapter(annotation: Any, namespace: dict[str, Any]) -> TypeAdapter[Any]:
    """A complete ``TypeAdapter`` of ``annotation``, with its forward references resolved in ``namespace`` alone.

    Raises ``PydanticUndefinedAnnotation`` for a name pydantic reads and cannot resolve. A string it never
    reads, such as the parameter of a generic whose schema hook ignores it, raises nothing.

    A new adapter is incomplete in cases that ``pydantic_complete`` does not tell apart: a name it could
    not resolve, a type with ``ConfigDict(defer_build=True)``, and a core schema that refers to a definition
    nothing provides. ``rebuild`` raises for the first, builds the second and returns False for the third,
    which is a ``TypeError`` here. So an incomplete adapter never leaves this function: it would build itself
    on first use, in the namespace of the frame that uses it, which is this module's.
    """
    adapter: TypeAdapter[Any] = _call_in_namespace(namespace, TypeAdapter, annotation)
    if not adapter.pydantic_complete and not _call_in_namespace(namespace, TypeAdapter.rebuild, adapter):
        raise TypeError(f"pydantic could not build a schema for {annotation!r}")
    return adapter


def _call_in_namespace(namespace: dict[str, Any], function: Callable[[Any], Any], argument: Any) -> Any:
    """``function(argument)``, called from a frame whose globals are ``namespace`` and which has no local variables.

    A ``TypeAdapter`` resolves forward references in the globals and locals of the frame that creates or
    rebuilds it. Created here in the usual way, it would find the names this module imports (``Icon``,
    ``TextContent``) and the caller's local variables, whatever they are called.
    """
    caller = types.FunctionType(_frame_without_locals.__code__, namespace)()
    next(caller)
    caller.send(function)
    return caller.send(argument)


def _frame_without_locals() -> Generator[Any, Any, None]:
    """Yield the result of calling the function it is sent with the argument it is sent next.

    A generator, so that both stay on its stack: parameters, variables and closure cells would all be
    locals of the frame that makes the call.
    """
    yield (yield)((yield))


def _signature_owner(fn: Callable[..., Any]) -> Any:
    """The callable whose signature ``inspect.signature(fn)`` gives, so its module is where the annotations resolve.

    It follows what ``inspect.signature`` follows, in any order: ``__wrapped__``, the ``func`` of a
    ``functools.partial`` or of the ``functools.partialmethod`` behind a function, and the ``__call__`` of a
    callable instance's class, a classmethod's function included. Like ``inspect.signature`` it stops at an
    explicit ``__signature__``, and an object with a ``__signature__`` of ``None`` ends only its
    ``__wrapped__`` chain. It also stops at an object it has already passed, since ``__wrapped__`` may lead
    back to a partial it came from.
    """
    owner: Any = fn
    seen: set[int] = set()  # ids of objects fn holds, so none is freed and reused during the walk
    while id(owner) not in seen and not isinstance(getattr(owner, "__signature__", None), inspect.Signature):
        seen.add(id(owner))
        if hasattr(owner, "__wrapped__") and not hasattr(owner, "__signature__"):
            owner = owner.__wrapped__
        elif isinstance(owner, functools.partial):
            owner = owner.func
        elif isinstance(method := _partialmethod(owner), functools.partialmethod):
            owner = method.func
        elif isinstance(call := type(owner).__call__, types.FunctionType | types.MethodType | functools.partial):
            # A method is a classmethod __call__ bound to the class, a partial the partialmethod of one:
            # both lead to the function, and a method has the function's globals
            owner = call
        else:
            break
    return owner


def _partialmethod(function: Any) -> Any:
    """The ``functools.partialmethod`` that put ``function`` in place of a method, or None.

    ``functools`` names the attribute ``__partialmethod__`` from Python 3.13 and ``_partialmethod`` before.
    """
    return getattr(function, "__partialmethod__", getattr(function, "_partialmethod", None))


def _returns_content_blocks(return_type: Any, core_schema: Mapping[str, Any]) -> bool:
    """Whether a tool's return type is a content block, or a list, sequence or union that holds one, however spelled.

    The resolved return type decides where it can be read, and a class always decides: that holds
    when a validator or a pydantic release before 2.4 wraps the model in its core schema. Anything
    else, such as a generic type alias or a forward reference inside an alias, is settled by
    pydantic's core schema.
    """
    if _holds_content_block(return_type, set()):
        return True
    if isinstance(return_type, type):
        return False
    return _core_holds_content_block(core_schema, {}, set())


def _read_through(tp: Any, seen_aliases: set[int]) -> Any:
    """A type with ``Annotated`` and type aliases (``type X = ...``) read through.

    Stops at an alias ``_alias_value`` does not read.
    """
    while True:
        if (value := _alias_value(tp, seen_aliases)) is not tp:
            tp = value
        elif get_origin(tp) is Annotated:
            tp = get_args(tp)[0]
        else:
            return tp


def _alias_value(tp: Any, seen_aliases: set[int]) -> Any:
    """The value of a type alias (``type X = ...``, from Python 3.12), adding it to ``seen_aliases``.

    ``tp`` itself if it is not a type alias, if it is one already in ``seen_aliases``, which a recursive alias
    such as ``type X = list[X] | int`` reaches again, or if it names a missing type (``type X = Missing``).
    """
    if sys.version_info < (3, 12) or not isinstance(tp, typing.TypeAliasType) or id(tp) in seen_aliases:
        return tp
    seen_aliases.add(id(tp))
    with contextlib.suppress(NameError):
        return tp.__value__
    return tp


def _holds_content_block(tp: Any, seen_aliases: set[int]) -> bool:
    """Whether a type is a content block, or a list, sequence or union that holds one.

    Reads through ``Annotated`` and type aliases, each alias once.
    """
    tp = _read_through(tp, seen_aliases)
    origin = get_origin(tp)
    if origin is Union or origin is types.UnionType:
        return any(_holds_content_block(arg, seen_aliases) for arg in get_args(tp))
    if origin in (list, Sequence, Iterable):
        args = get_args(tp)
        return bool(args) and _holds_content_block(args[0], seen_aliases)
    return isinstance(tp, type) and issubclass(tp, _CONTENT_TYPES)


def _core_holds_content_block(
    schema: Mapping[str, Any], definitions: dict[str, Mapping[str, Any]], seen_refs: set[str]
) -> bool:
    """Whether a pydantic core schema is a content block model, or a list, optional or union that holds one."""
    schema, definitions = _core_followed(schema, definitions, seen_refs)
    match schema["type"]:
        case "model":
            return issubclass(schema["cls"], _CONTENT_TYPES)
        case "list" | "generator":
            items = schema.get("items_schema")
            return items is not None and _core_holds_content_block(items, definitions, seen_refs)
        case "nullable":
            return _core_holds_content_block(schema["schema"], definitions, seen_refs)
        case "union":
            choices = [choice[0] if isinstance(choice, tuple) else choice for choice in schema["choices"]]
            return any(_core_holds_content_block(choice, definitions, seen_refs) for choice in choices)
    return False


def _is_text_like_core_schema(schema: Mapping[str, Any]) -> bool:
    """Whether a pydantic core schema stands for ``str``, ``bytes``, ``None`` or ``Any``."""
    return _core_followed(schema, {}, set())[0]["type"] in ("str", "bytes", "none", "any")


def _core_followed(
    schema: Mapping[str, Any], definitions: dict[str, Mapping[str, Any]], seen_refs: set[str]
) -> tuple[Mapping[str, Any], dict[str, Mapping[str, Any]]]:
    """A core schema with ``definitions`` wrappers and references followed, each reference once.

    Returns the schema reached and the definitions in scope there; a reference already followed stays one.
    """
    while True:
        if schema["type"] == "definitions":
            definitions = {**definitions, **{d["ref"]: d for d in schema["definitions"]}}
            schema = schema["schema"]
        elif schema["type"] == "definition-ref" and schema["schema_ref"] in definitions:
            if schema["schema_ref"] in seen_refs:
                return schema, definitions
            seen_refs.add(schema["schema_ref"])
            schema = definitions[schema["schema_ref"]]
        else:
            return schema, definitions


def prompt_at(result: GetPromptResult, version: str) -> GetPromptResult:
    """``result`` as a client at ``version`` gets it, as a copy (``_block_at``)."""
    messages = [m.model_copy(update={"content": _block_at(m.content, version)}) for m in result.messages]
    return result.model_copy(update={"messages": messages})


def _content_at(content: list[Content], version: str) -> list[Content]:
    """``content`` as a client at ``version`` gets it, in a new list (``_block_at``)."""
    return [_block_at(block, version) for block in content]


def _block_at(block: Content, version: str) -> Content:
    """``block`` as a client at ``version`` gets it: a ``ResourceLink`` becomes a text block ``<name>: <uri>`` at a
    version without resource_link blocks (``VersionRules.resource_links``), and every other block stays.
    """
    if isinstance(block, ResourceLink) and not VERSION_RULES[version].resource_links:
        return TextContent(text=f"{block.name}: {block.uri}")
    return block


def _build_content(td: ToolDef, result: Any) -> list[Content]:
    if td.output_adapter is not None and not isinstance(result, (str, dict, list, *_CONTENT_TYPES)):
        try:
            json_bytes = td.output_adapter.dump_json(result)
        except Exception as e:
            raise ToolError(f"Failed to serialize tool output: {e}") from e
        return [TextContent(text=json_bytes.decode())]

    return _convert_to_content(result)


def _build_structured_content(adapter: TypeAdapter[Any], result: Any, *, object_only: bool) -> tuple[Any, str]:
    """The return value as ``structuredContent`` and its JSON text.

    ``structuredContent`` is any JSON value, or only an object when ``object_only``. It is checked against the
    return type when the value is converted, and an instance of a model or dataclass is sent as it is: a model
    changed after construction, or a stdlib dataclass built with a value that breaks a field constraint, goes out
    with that value (#160). ``ConfigDict(validate_assignment=True)`` makes an assignment to a model's own fields
    raise inside the tool, which becomes a tool error; it does not cover ``model_construct()``,
    ``model_copy(update=...)``, a change inside a container field or a nested model without the setting.

    A NaN or infinity becomes a tool error here only if pydantic leaves it a float: under a serializer without a
    return type pydantic writes it as ``None`` (#158).
    """
    try:
        validated = adapter.validate_python(result)
        # Pydantic only warns when a model was mutated into a value its schema forbids
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            structured = adapter.dump_python(validated, mode="json", by_alias=True)
        # JSON has no NaN or Infinity: the transport would send null against the schema, json.dumps invalid JSON (#158)
        text = _json_module.dumps(structured, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    except Exception as e:
        raise ToolError(f"Tool output does not match its output schema: {e}") from e

    if object_only and not isinstance(structured, dict):
        raise ToolError("Tool output does not match its output schema: not an object")

    return structured, text


_CONTENT_TYPES = (TextContent, ImageContent, AudioContent, EmbeddedResource, ResourceLink)
# Return types whose structuredContent would only repeat the text: no outputSchema at any version
_TEXT_LIKE_TYPES = (str, bytes, None, type(None), Any)


def _convert_to_content(result: Any) -> list[Content]:
    """Convert a tool function result to a list of Content blocks."""
    if isinstance(result, list):
        if result and all(isinstance(item, _CONTENT_TYPES) for item in result):
            return result
        return [_single_to_content(item) for item in result]

    return [_single_to_content(result)]


def _single_to_content(item: Any) -> Content:
    """Convert a single value to a Content block."""
    if isinstance(item, _CONTENT_TYPES):
        return item
    if isinstance(item, str):
        return TextContent(text=item)
    if isinstance(item, dict):
        return TextContent(text=_json_module.dumps(item))
    if isinstance(item, BaseModel):
        return TextContent(text=item.model_dump_json())
    if dataclasses.is_dataclass(item) and not isinstance(item, type):
        return TextContent(text=TypeAdapter(type(item)).dump_json(item).decode())

    return TextContent(text=str(item))
