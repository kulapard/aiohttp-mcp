"""Tool, Resource, and Prompt registries for MCP server.

Manages registration, listing, and execution of MCP primitives.
Replaces FastMCP's internal tool/resource/prompt management.
"""

import contextlib
import dataclasses
import inspect
import json as _json_module
import logging
import re
import sys
import types
import typing
import warnings
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Annotated, Any, Union, get_args, get_origin, get_type_hints

from pydantic import AnyUrl, BaseModel, TypeAdapter

from .context import Context, find_context_kwarg, get_current_context
from .func_metadata import FuncMetadata, func_metadata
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
    is_async: bool
    context_kwarg: str | None
    annotations: ToolAnnotations | None = None
    icons: list[Icon] | None = None
    output_schema: dict[str, Any] | None = None
    output_adapter: TypeAdapter[Any] | None = None
    structured_adapter: TypeAdapter[Any] | None = None
    # Whether call_tool_result validates the JSON it sends with structured_adapter (#160)
    checks_sent_json: bool = False


@dataclass
class ResourceDef:
    fn: Callable[..., Any]
    uri: str
    name: str
    title: str | None
    description: str | None
    mime_type: str | None
    is_template: bool
    is_async: bool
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
    is_async: bool
    context_kwarg: str | None
    icons: list[Icon] | None = None

    def parameters(self) -> list[inspect.Parameter]:
        """The parameters a client passes by name: not positional-only ones, ``*args``, ``**kwargs`` or the context."""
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
        tool_description = description or fn.__doc__ or ""

        if tool_name in self._tools and self._warn_on_duplicate_tools:
            logger.warning("Tool '%s' is already registered, overwriting", tool_name)

        ctx_kwarg = find_context_kwarg(fn)
        skip_names = (ctx_kwarg,) if ctx_kwarg else ()

        meta_obj = func_metadata(fn, skip_names=skip_names)
        is_async = inspect.iscoroutinefunction(fn)

        output_schema, output_adapter, structured_adapter = _build_output_adapter(fn)

        self._tools[tool_name] = ToolDef(
            fn=fn,
            name=tool_name,
            title=title,
            description=tool_description,
            fn_metadata=meta_obj,
            is_async=is_async,
            context_kwarg=ctx_kwarg,
            annotations=annotations,
            icons=icons,
            output_schema=output_schema,
            output_adapter=output_adapter,
            structured_adapter=structured_adapter,
            checks_sent_json=structured_adapter is not None and _validates_what_it_serializes(structured_adapter),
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
        structured, text = _build_structured_content(
            td.structured_adapter, result, object_only=object_only, check_sent_json=td.checks_sent_json
        )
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
                fn_is_async=td.is_async,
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
        resource_name = name or get_fn_name(fn)
        is_template = _is_uri_template(uri)
        uri_params = _extract_uri_params(uri) if is_template else []

        if uri in self._resources and self._warn_on_duplicate_resources:
            logger.warning("Resource '%s' is already registered, overwriting", uri)

        ctx_kwarg = find_context_kwarg(fn)
        is_async = inspect.iscoroutinefunction(fn)

        self._resources[uri] = ResourceDef(
            fn=fn,
            uri=uri,
            name=resource_name,
            title=title,
            description=description or fn.__doc__ or "",
            mime_type=mime_type,
            is_template=is_template,
            is_async=is_async,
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

        if rd.is_async:
            result = await rd.fn(**kwargs)
        else:
            result = rd.fn(**kwargs)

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
        if prompt_name in self._prompts and self._warn_on_duplicate_prompts:
            logger.warning("Prompt '%s' is already registered, overwriting", prompt_name)

        ctx_kwarg = find_context_kwarg(fn)
        is_async = inspect.iscoroutinefunction(fn)

        self._prompts[prompt_name] = PromptDef(
            fn=fn,
            name=prompt_name,
            title=title,
            description=description or fn.__doc__ or "",
            is_async=is_async,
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

        if pd.is_async:
            result = await pd.fn(**kwargs)
        else:
            result = pd.fn(**kwargs)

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


def _build_output_adapter(
    fn: Callable[..., Any],
) -> tuple[dict[str, Any] | None, TypeAdapter[Any] | None, TypeAdapter[Any] | None]:
    """Inspect a function's return annotation and build outputSchema + TypeAdapters.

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

    # Before TypeAdapter, which would resolve a forward reference in this module instead of the tool's
    annotation = _resolved_return_annotation(fn, sig.return_annotation)
    return_type = get_args(annotation)[0] if get_origin(annotation) is Annotated else annotation
    # structuredContent would only repeat the text the tool returns
    if _read_through(return_type, set()) in _TEXT_LIKE_TYPES:
        return None, None, None

    try:
        adapter = TypeAdapter(annotation)
        schema = adapter.json_schema(mode="serialization")
    except Exception:
        logger.warning(
            "Could not generate outputSchema for '%s' with return annotation %r",
            getattr(fn, "__qualname__", fn),
            annotation,
            exc_info=True,
        )
        return None, None, None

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


def _resolved_return_annotation(fn: Callable[..., Any], annotation: Any) -> Any:
    """``annotation``, the return annotation of the tool's signature, with forward references resolved, metadata kept.

    They resolve in the module of the function the signature comes from: ``fn``, or the function its
    ``__wrapped__`` chain reaches, stopping as ``inspect.signature`` does at an explicit ``__signature__``.
    ``annotation`` itself where ``get_type_hints`` cannot resolve it. Up to Python 3.13 equal
    ``Annotated[...]`` expressions in different modules share one ``ForwardRef``, which keeps the
    value it was first evaluated to. A ``localns`` that is not the module's globals makes
    ``get_type_hints`` evaluate it again, in that module.
    """
    owner = inspect.unwrap(fn, stop=lambda f: hasattr(f, "__signature__"))
    return_only = types.SimpleNamespace(__annotations__={"return": annotation})
    with contextlib.suppress(Exception):  # a name get_type_hints cannot resolve
        annotation = get_type_hints(return_only, getattr(owner, "__globals__", {}), {}, include_extras=True)["return"]
    return annotation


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

    Stops at an alias already in ``seen_aliases``, which a recursive alias such as ``type X = list[X] | int``
    reaches again, and at one that names a missing type (``type X = Missing``).
    """
    while True:
        if sys.version_info >= (3, 12) and isinstance(tp, typing.TypeAliasType):
            if id(tp) in seen_aliases:
                return tp
            seen_aliases.add(id(tp))
            try:
                tp = tp.__value__
            except NameError:
                return tp
        elif get_origin(tp) is Annotated:
            tp = get_args(tp)[0]
        else:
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


def _build_structured_content(
    adapter: TypeAdapter[Any], result: Any, *, object_only: bool, check_sent_json: bool
) -> tuple[Any, str]:
    """The return value as ``structuredContent`` and its JSON text.

    ``structuredContent`` is any JSON value, or only an object when ``object_only``.
    """
    try:
        validated = adapter.validate_python(result)
        # Pydantic only warns when a model was mutated into a value its schema forbids
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            structured = adapter.dump_python(validated, mode="json", by_alias=True)
        # JSON has no NaN or Infinity: pydantic would send null against the schema, json.dumps invalid JSON (#158)
        text = _json_module.dumps(structured, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
        # An existing model instance passes validate_python without its fields being checked again (#160).
        # Validation may also change what it reads, such as stripping a string, or defer it, as an Iterable does:
        # the JSON sent conforms if it validates and dumps back to itself, which also reads what was deferred
        if check_sent_json:
            dumped_back = adapter.dump_python(adapter.validate_json(text, by_alias=True), mode="json", by_alias=True)
    except Exception as e:
        raise ToolError(f"Tool output does not match its output schema: {e}") from e

    if check_sent_json and dumped_back != structured:
        raise ToolError("Tool output does not match its output schema: validation changes it")
    if object_only and not isinstance(structured, dict):
        raise ToolError("Tool output does not match its output schema: not an object")

    return structured, text


def _validates_what_it_serializes(adapter: TypeAdapter[Any]) -> bool:
    """Whether a return type's JSON can be checked against its ``outputSchema`` by validating it and dumping it back.

    The ``outputSchema`` is the serialization schema, and validation reads the validation schema. The check needs
    the two equal, and pydantic's own code on both sides: constrained fields, and models, dataclasses, lists and
    dicts built from such fields. Every other type keeps only the check of the Python value, which does not look
    into a model instance again, so such a model changed after construction goes out unchecked (#160):

    - schemas that differ, where validation could reject a value that conforms: any ``computed_field``, a
      ``Decimal`` field, an alias for one direction only, a field with ``exclude=True``, a serializer that declares
      a return type of another schema;
    - a validator or serializer function (``field_validator``, ``model_validator``, ``field_serializer``,
      ``model_serializer``, ``BeforeValidator``, ``PlainSerializer`` and the like): user code that could reject or
      change a value that conforms, such as a date in a custom format, which conforms to ``"format": "date-time"``
      since JSON Schema 2020-12 does not assert formats by default;
    - a ``set`` or ``frozenset``, whose elements a round trip could reorder;
    - a model whose config writes bytes in JSON that validation reads back as other bytes (``ser_json_bytes``
      other than ``val_json_bytes``).

    The check is pydantic's validation, so it finds what pydantic validates: a constraint in the JSON Schema that
    pydantic does not enforce on the way in goes unchecked.
    """
    try:
        if adapter.json_schema(mode="validation") != adapter.json_schema(mode="serialization"):
            return False
        return not any(
            node.get("type") in _UNCHECKED_CORE_SCHEMAS or _reads_json_back_differently(node)
            for node in _nested_mappings(adapter.core_schema)
        )
    except Exception:
        # A type with a serialization schema but none for validation, such as a callable with a PlainSerializer
        return False


# Core schemas that run user code ("function-plain" and "function-wrap" also name serializer functions) or reorder
_UNCHECKED_CORE_SCHEMAS = frozenset(
    {"function-before", "function-after", "function-wrap", "function-plain", "set", "frozenset"}
)


def _reads_json_back_differently(config: Mapping[str, Any]) -> bool:
    """Whether a core schema config writes bytes in a JSON form that validation does not read back."""
    return bool(config.get("ser_json_bytes", "utf8") != config.get("val_json_bytes", "utf8"))


def _nested_mappings(schema: Any) -> Iterator[Mapping[str, Any]]:
    """Every mapping nested in a pydantic core schema: its schemas, serialization schemas and configs."""
    if isinstance(schema, list):
        for item in schema:
            yield from _nested_mappings(item)
    elif isinstance(schema, Mapping):
        yield schema
        for value in schema.values():
            yield from _nested_mappings(value)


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
