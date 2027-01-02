"""Every annotation of a tool, resource or prompt resolves in its tool module, or registration refuses it (#217).

The tests follow the rows of the table in issue #217, in its order; a comment names the row. A tool module here is a
real module in ``sys.modules``, since pydantic looks up the fields of a class in the module the class names.
"""

import functools
import inspect
import logging
import re
import sys
import types
from collections.abc import Callable
from typing import Any

import pytest
from pydantic import GetCoreSchemaHandler
from pydantic_core import CoreSchema

from aiohttp_mcp.protocol.func_metadata import InvalidSignature
from aiohttp_mcp.protocol.models import CallToolResult, TextContent
from aiohttp_mcp.protocol.registry import Registry

# The names most sources below use, as a tool module imports them
PRELUDE = (
    "from dataclasses import dataclass\n"
    "from typing import Annotated, Generic, Literal, TypeVar\n"
    "from pydantic import BaseModel, ConfigDict\n"
    "from typing_extensions import TypeAliasType, TypedDict\n"
    "T = TypeVar('T')\n"
    "\n"
)
PAYLOAD = "class Payload(TypedDict):\n    text: str\n\n"
ICON = "class Icon(TypedDict):\n    text: str\n\n"


class Tagged:
    """A generic whose parameter is data its schema hook ignores, not a type."""

    def __class_getitem__(cls, item: Any) -> types.GenericAlias:
        return types.GenericAlias(cls, item)

    @classmethod
    def __get_pydantic_core_schema__(cls, source: Any, handler: GetCoreSchemaHandler) -> CoreSchema:
        return handler(int)


def module(monkeypatch: pytest.MonkeyPatch, source: str, name: str = "tool_of_217") -> dict[str, Any]:
    """The namespace of a new module ``name`` in ``sys.modules``, with ``Tagged`` and then ``source`` run in it."""
    created = types.ModuleType(name)
    created.Tagged = Tagged  # ty: ignore[missing-attribute]
    monkeypatch.setitem(sys.modules, name, created)
    exec(source, vars(created))
    return vars(created)


def text_schema(title: str) -> dict[str, Any]:
    return {
        "properties": {"text": {"title": "Text", "type": "string"}},
        "required": ["text"],
        "title": title,
        "type": "object",
    }


def list_schema(title: str) -> dict[str, Any]:
    return {"$defs": {title: text_schema(title)}, "items": {"$ref": f"#/$defs/{title}"}, "type": "array"}


def returns(annotation: str) -> str:
    return f"def own() -> {annotation}:\n    return []\n"


def refused_at(place: str, annotation: str, error: str) -> str:
    """The message of a refusal for a string ``get_type_hints`` cannot resolve in the tool module."""
    return re.escape(f"Tool 'own' {place} {annotation} does not resolve in its tool module: {error}")


FIXES = re.escape(
    'pass the class itself, as in Box[Payload] for a generic pydantic model and NewType("UserId", UUID), and '
    "define a recursive alias as type JSON = ... (Python 3.12+) or "
    'JSON = TypeAliasType("JSON", "dict[str, JSON] | list[JSON] | str")'
)


def kept(name: str) -> str:
    """The message of a refusal for a string left in a type position (rule 3)."""
    return re.escape(f"Tool 'own' return annotation keeps {name!r} as a string: ") + FIXES


def undefined_in_a_type(name: str, place: str = "return annotation names") -> str:
    """The message of a refusal for a name pydantic finds undefined in a type the annotation names (rule 4)."""
    return re.escape(f"Tool 'own' {place} a type whose annotation does not resolve: name {name!r} is not defined")


def warnings_of(caplog: pytest.LogCaptureFixture) -> list[str]:
    return [r.getMessage() for r in caplog.records if r.levelno >= logging.WARNING]


async def assert_refused(monkeypatch: pytest.MonkeyPatch, source: str, message: str) -> None:
    registry = Registry()
    with pytest.raises(InvalidSignature, match=f"^{message}$"):
        registry.register_tool(module(monkeypatch, source)["own"], name="own")
    assert await registry.list_tools() == []


async def output_schema(monkeypatch: pytest.MonkeyPatch, source: str) -> Any:
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")
    [tool] = await registry.list_tools()
    return tool.outputSchema


# -- Row: -> Annotated["Icon", "note"], the tool module defines Icon (also through functools.partial, a callable
# instance or functools.wraps): tests/test_output_schema.py, test_forward_reference_resolves_in_the_module_a_partial_
# or_callable_instance_comes_from and test_return_type_of_a_wrapper_comes_from_the_wrapped_function_module


@pytest.mark.parametrize("first", ["one", "two"])
async def test_same_annotation_in_two_tool_modules_resolves_in_each(
    first: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Up to Python 3.13 equal Annotated[...] expressions share one ForwardRef across modules
    tool = "def own() -> Annotated['Icon', 'note']:\n    return {}\n"
    modules = {
        "one": module(monkeypatch, PRELUDE + ICON + tool, "one_of_217"),
        "two": module(monkeypatch, PRELUDE + "class Icon(TypedDict):\n    size: int\n\n" + tool, "two_of_217"),
    }
    registry = Registry()
    for name in sorted(modules, key=lambda name: name != first):
        registry.register_tool(modules[name]["own"], name=name)

    schemas = {tool.name: tool.outputSchema for tool in await registry.list_tools()}
    assert schemas["one"] == text_schema("Icon")
    assert schemas["two"] is not None
    assert list(schemas["two"]["properties"]) == ["size"]


# -- Rows: a name the tool module does not define -------------------------------------------------------------------

UNDEFINED_RETURNS = [
    # Row: -> Annotated["Icon", "note"] without Icon. A name aiohttp_mcp's modules import resolves nowhere else
    pytest.param(
        "Annotated['Icon', 'note']",
        # Python 3.14 shows the ForwardRef with is_class=True
        r"Tool 'own' return annotation typing\.Annotated\[ForwardRef\('Icon'.*\), 'note'\] does not resolve in its "
        r"tool module: name 'Icon' is not defined",
        id="Icon",
    ),
    pytest.param(
        "list['TextContent']",
        refused_at("return annotation", "list['TextContent']", "name 'TextContent' is not defined"),
        id="TextContent",
    ),
    # Row: -> list["Nowhere"]
    pytest.param(
        "list['Nowhere']",
        refused_at("return annotation", "list['Nowhere']", "name 'Nowhere' is not defined"),
        id="Nowhere",
    ),
    # Row: -> list["a.b"], list["1/0"], list["blue!"]: the string goes into the message
    pytest.param(
        "list['enum.b']",
        refused_at("return annotation", "list['enum.b']", "module 'enum' has no attribute 'b'"),
        id="attribute",
    ),
    pytest.param(
        "list['1/0']", refused_at("return annotation", "list['1/0']", "division by zero"), id="division-by-zero"
    ),
    pytest.param(
        "list['blue!']",
        refused_at("return annotation", "list['blue!']", "Forward reference must be an expression -- got 'blue!'"),
        id="syntax",
    ),
    # Row: -> Tagged["blue"], Tagged["blue!"], Tagged["1/0"]: data goes in Annotated metadata or Literal
    pytest.param(
        "Tagged['blue']",
        r"Tool 'own' return annotation [\w.]+\['blue'\] does not resolve in its tool module: "
        r"name 'blue' is not defined",
        id="Tagged-name",
    ),
    pytest.param(
        "Tagged['blue!']",
        r"Tool 'own' return annotation [\w.]+\['blue!'\] does not resolve in its tool module: .*'blue!'",
        id="Tagged-syntax",
    ),
    pytest.param(
        "Tagged['1/0']",
        r"Tool 'own' return annotation [\w.]+\['1/0'\] does not resolve in its tool module: division by zero",
        id="Tagged-division-by-zero",
    ),
]


@pytest.mark.parametrize(("annotation", "message"), UNDEFINED_RETURNS)
async def test_return_annotation_with_a_name_the_tool_module_does_not_define_is_refused(
    annotation: str, message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await assert_refused(monkeypatch, PRELUDE + "import enum\n\n" + returns(annotation), message)


# Row: a class defined inside a function or below the tool; a name imported only under TYPE_CHECKING
UNDEFINED_SOURCES = [
    pytest.param(
        "def make():\n"
        "    class Local(TypedDict):\n"
        "        text: str\n"
        "\n"
        "    def own() -> list['Local']:\n"
        "        return []\n"
        "\n"
        "    return own\n"
        "\n"
        "own = make()\n",
        "Local",
        id="class-inside-a-function",
    ),
    pytest.param(
        "class Own:\n"
        "    class Payload(TypedDict):\n"
        "        text: str\n"
        "\n"
        "    def __call__(self) -> list['Payload']:\n"
        "        return []\n"
        "\n"
        "own = Own()\n",
        "Payload",
        id="class-in-a-class-body",
    ),
    pytest.param(
        "from typing import TYPE_CHECKING\n"
        "\n"
        "if TYPE_CHECKING:\n"
        "    from decimal import Decimal\n"
        "\n" + returns("list['Decimal']"),
        "Decimal",
        id="imported-for-type-checking-only",
    ),
    pytest.param(
        "class Lazy(BaseModel):\n"
        "    model_config = ConfigDict(defer_build=True)\n"
        "    text: str\n"
        "\n" + returns("tuple[Lazy, 'Icon']"),
        "Icon",
        id="next-to-a-deferred-model",
    ),
]


@pytest.mark.parametrize(("source", "name"), UNDEFINED_SOURCES)
async def test_name_only_a_function_a_class_or_a_type_checker_sees_is_refused(
    source: str, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    message = re.escape("Tool 'own' return annotation ") + ".*" + re.escape(f"name {name!r} is not defined")
    await assert_refused(monkeypatch, PRELUDE + source, message)


async def test_class_defined_below_the_tool_resolves_once_it_is_defined(monkeypatch: pytest.MonkeyPatch) -> None:
    # A decorator registers the tool before the module reaches the class
    namespace = module(monkeypatch, PRELUDE + returns("list['Later']"))
    registry = Registry()

    with pytest.raises(InvalidSignature, match="name 'Later' is not defined"):
        registry.register_tool(namespace["own"], name="own")
    exec("class Later(TypedDict):\n    text: str\n", namespace)
    registry.register_tool(namespace["own"], name="own")

    [tool] = await registry.list_tools()
    assert tool.outputSchema == list_schema("Later")


async def test_partial_with_its_own_signature_has_no_tool_module(monkeypatch: pytest.MonkeyPatch) -> None:
    # inspect.signature stops at the partial's explicit __signature__, which has no globals to look names up in
    tool: functools.partial[Any] = functools.partial(module(monkeypatch, PRELUDE + ICON + returns("Icon"))["own"])
    tool.__signature__ = inspect.Signature(return_annotation=list["Icon"])  # noqa: F821  # ty: ignore[missing-attribute, unresolved-reference]
    registry = Registry()

    with pytest.raises(InvalidSignature, match="name 'Icon' is not defined"):
        registry.register_tool(tool, name="own")


async def test_wrapper_with_its_own_signature_keeps_the_types_of_the_wrapped_function(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """The recipe of docs/callable-forms.md, Wrappers that change the arguments, with its decorator in another module.

    Without ``eval_str=True`` the signature holds the string ``"Payload"``, which names the class next to the decorator.
    """
    recipe = (
        "import functools\n"
        "import inspect\n"
        "\n"
        "def with_user(fn):\n"
        "    @functools.wraps(fn)\n"
        "    def wrapper(**kwargs):\n"
        "        return fn(user='alice', **kwargs)\n"
        "\n"
        "    signature = inspect.signature(fn, eval_str=True)\n"
        "    parameters = [p for name, p in signature.parameters.items() if name != 'user']\n"
        "    wrapper.__signature__ = signature.replace(parameters=parameters)\n"
        "    return wrapper\n"
    )
    module(monkeypatch, PRELUDE + OWN_PAYLOAD + recipe, "decorators_of_217")
    source = (
        "from __future__ import annotations\n"
        + PRELUDE
        + PAYLOAD
        + "from decorators_of_217 import with_user\n\n"
        + "@with_user\ndef own(user: str, x: Payload) -> str:\n    return user + x['text']\n"
    )
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    assert list(tool.inputSchema["properties"]) == ["x"]
    assert tool.inputSchema["$defs"] == {"Payload": text_schema("Payload")}
    assert await registry.call_tool("own", {"x": {"text": "!"}}) == CallToolResult(content=[TextContent(text="alice!")])


# -- Row: -> "Missing"; an undefined name under from __future__ import annotations; -> Missing unquoted on 3.14 --

WHOLE_STRINGS = [
    pytest.param("def own(x: int) -> 'Missing':\n    return []\n", id="quoted"),
    pytest.param("def own(x: 'Missing') -> int:\n    return 1\n", id="quoted-parameter"),
    pytest.param(
        "from __future__ import annotations\n\ndef own(x: int) -> Missing:\n    return []\n", id="future-annotations"
    ),
    pytest.param(
        "def own(x: int) -> Missing:\n    return []\n",
        marks=pytest.mark.skipif(sys.version_info < (3, 14), reason="an unquoted undefined name fails at def"),
        id="unquoted",
    ),
]
# What registers each kind, and how its refusals name it
KINDS: dict[str, tuple[Callable[[Registry, Callable[..., Any]], None], str]] = {
    "tool": (lambda registry, fn: registry.register_tool(fn, name="own"), "Tool 'own'"),
    "resource": (lambda registry, fn: registry.register_resource(fn, uri="r://own/{x}"), "Resource 'r://own/{x}'"),
    "prompt": (lambda registry, fn: registry.register_prompt(fn, name="own"), "Prompt 'own'"),
}


async def assert_kind_refused(kind: str, fn: Callable[..., Any], reason: str) -> None:
    register, label = KINDS[kind]
    registry = Registry()
    with pytest.raises(InvalidSignature, match="^" + re.escape(f"{label} ") + reason):
        register(registry, fn)
    assert (await registry.list_tools(), await registry.list_resource_templates(), await registry.list_prompts()) == (
        [],
        [],
        [],
    )


@pytest.mark.parametrize("kind", list(KINDS))
@pytest.mark.parametrize("source", WHOLE_STRINGS)
async def test_whole_annotation_naming_nothing_is_refused(
    source: str, kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    reason = re.escape("has an annotation that does not resolve: name 'Missing' is not defined")
    await assert_kind_refused(kind, module(monkeypatch, source)["own"], reason)


QUOTED_INSIDE = [
    pytest.param("def own(x: int) -> \"list['Missing']\":\n    return []\n", "return", id="inside-a-string"),
    pytest.param(
        "from __future__ import annotations\n\ndef own(x: int) -> list['Missing']:\n    return []\n",
        "return",
        id="inside-future-annotations",
    ),
    # Row: resource or prompt parameter x: list["Whatever"], Whatever defined nowhere
    pytest.param("def own(x: list['Missing']) -> int:\n    return 1\n", "parameter x", id="parameter"),
]


@pytest.mark.parametrize(("source", "place"), QUOTED_INSIDE)
async def test_name_quoted_inside_an_annotation_naming_nothing_is_refused(
    source: str, place: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    reason = re.escape(f"{place} annotation list['Missing'] does not resolve in its tool module: name 'Missing'")
    await assert_kind_refused("tool", module(monkeypatch, source)["own"], reason)


async def test_whole_annotation_that_raises_type_error_is_refused_as_without_signature(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Known limit: inspect raises TypeError both for a callable it cannot read and for such an annotation
    source = "def own() -> \"int | 'Payload'\":\n    return 1\n"
    await assert_refused(monkeypatch, source, re.escape("Tool 'own' has no signature: unsupported operand") + ".*")


# -- Rows: generics ---------------------------------------------------------------------------------------------------

BOX_MODEL = "class Box(BaseModel, Generic[T]):\n    item: T\n\n"
# A generic of another module, to which the tool's annotation gives a string as its type argument
BOXES = {
    "alias": "Box = TypeAliasType('Box', list[T], type_params=(T,))\n",
    "dataclass": "@dataclass\nclass Box(Generic[T]):\n    item: T\n",
    "model": BOX_MODEL,
}
OWN_PAYLOAD = "class Payload(TypedDict):\n    own: int\n\n"


# Row: -> Box["Payload"], Box a generic pydantic model
@pytest.mark.parametrize(
    ("annotation", "name"),
    [
        pytest.param("Box['Payload']", "Payload", id="Box"),
        pytest.param("list[Box[list['Payload']]]", "Payload", id="inside-an-argument"),
    ],
)
async def test_string_argument_of_a_generic_pydantic_model_is_refused_with_the_fix(
    annotation: str, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await assert_refused(monkeypatch, PRELUDE + PAYLOAD + BOX_MODEL + returns(annotation), kept(name))


@pytest.mark.parametrize("annotation", ["Box['Payload']", "Box['Payload'] | None", "Annotated[Box['Payload'], 'note']"])
@pytest.mark.parametrize("kind", ["alias", "dataclass"])
async def test_string_argument_of_a_generic_alias_or_dataclass_resolves_in_the_tool_module(
    kind: str, annotation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Row: -> Box["Payload"], Box a generic alias or generic dataclass of another module, Payload in both modules
    module(monkeypatch, PRELUDE + PAYLOAD + BOXES[kind], "models_of_217")
    source = PRELUDE + "from models_of_217 import Box\n\n" + OWN_PAYLOAD + returns(annotation)

    schema = await output_schema(monkeypatch, source)
    assert schema["$defs"]["Payload"]["properties"] == {"own": {"title": "Own", "type": "integer"}}


@pytest.mark.parametrize(
    ("kind", "message"),
    [
        ("alias", ".*name 'Payload' is not defined"),
        ("dataclass", ".*name 'Payload' is not defined"),
        ("model", kept("Payload")),
    ],
)
async def test_string_argument_only_the_module_of_the_generic_defines_is_refused(
    kind: str, message: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Row: the same, Payload only in Box's module (PR #240 pinned it as registering)
    module(monkeypatch, PRELUDE + PAYLOAD + BOXES[kind], "models_of_217")
    await assert_refused(
        monkeypatch, PRELUDE + "from models_of_217 import Box\n\n" + returns("Box['Payload']"), message
    )


@pytest.mark.parametrize("kind", ["alias", "dataclass"])
async def test_string_argument_another_module_wrote_resolves_in_the_tool_module(
    kind: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A generic keeps the string, not the module that wrote it
    module(monkeypatch, PRELUDE + PAYLOAD + BOXES[kind] + "PayloadBox = Box['Payload']\n", "models_of_217")
    source = PRELUDE + "from models_of_217 import PayloadBox\n\n" + OWN_PAYLOAD + returns("PayloadBox")

    schema = await output_schema(monkeypatch, source)
    assert list(schema["$defs"]["Payload"]["properties"]) == ["own"]


# Row: the fixes, -> Box[Payload] and -> JSON with type JSON = ... or TypeAliasType
JSON_ALIASES = [
    pytest.param(
        "JSON = TypeAliasType('JSON', 'dict[str, JSON] | list[JSON] | str | int | None')\n", id="TypeAliasType"
    ),
    pytest.param(
        "type JSON = dict[str, JSON] | list[JSON] | str | int | None\n",
        marks=pytest.mark.skipif(sys.version_info < (3, 12), reason="type statement needs Python 3.12"),
        id="type-statement",
    ),
]


async def test_class_given_to_a_generic_pydantic_model_gets_its_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    source = PRELUDE + PAYLOAD + BOX_MODEL + "def own() -> Box[Payload]:\n    return Box(item={'text': 'hi'})\n"
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    result = await registry.call_tool("own", {})
    assert tool.outputSchema is not None
    assert tool.outputSchema["$defs"]["Payload"] == text_schema("Payload")
    assert result.structuredContent == {"item": {"text": "hi"}}


@pytest.mark.parametrize("alias", JSON_ALIASES)
async def test_recursive_alias_defined_as_an_alias_type_gets_a_recursive_schema(
    alias: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = PRELUDE + alias + "\ndef own() -> JSON:\n    return {'a': [1, 'x', None]}\n"
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    result = await registry.call_tool("own", {})
    assert tool.outputSchema is not None
    assert tool.outputSchema["$ref"] == "#/$defs/JSON"
    assert result.structuredContent == {"a": [1, "x", None]}


@pytest.mark.parametrize(
    ("alias", "annotation", "name"),
    [
        # Row: JSON = dict[str, "JSON"] | list["JSON"] | str, Tree = list["Tree"]
        pytest.param("JSON = dict[str, 'JSON'] | list['JSON'] | str\n", "JSON", "JSON", id="JSON"),
        pytest.param("Tree = list['Tree']\n", "Tree", "Tree", id="Tree"),
        # Row: Tree = list[Box["Tree"]], returned as Box["Tree"]
        pytest.param(BOX_MODEL + "Tree = list[Box['Tree']]\n", "Box['Tree']", "Tree", id="Box-of-Tree"),
    ],
)
async def test_recursive_alias_of_strings_is_refused_with_the_fixes(
    alias: str, annotation: str, name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await assert_refused(monkeypatch, PRELUDE + alias + "\n" + returns(annotation), kept(name))


# -- Rows: a type the annotation names, whose own annotations name an undefined type (rule 4) ----------------------

HOLDERS = {
    "typed-dict": "class Holder(TypedDict):\n    icon: 'Icon'\n",
    "dataclass": "@dataclass\nclass Holder:\n    icon: 'Icon'\n",
    "model": "class Holder(BaseModel):\n    icon: 'Icon'\n",
    "deferred-model": "class Holder(BaseModel):\n    model_config = ConfigDict(defer_build=True)\n    icon: 'Icon'\n",
}


@pytest.mark.parametrize("annotation", ["Holder", "list[Holder]"])
@pytest.mark.parametrize("holder", list(HOLDERS.values()), ids=list(HOLDERS))
async def test_type_whose_field_names_an_undefined_type_is_refused_on_the_output_side(
    holder: str, annotation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await assert_refused(monkeypatch, PRELUDE + holder + "\n" + returns(annotation), undefined_in_a_type("Icon"))


@pytest.mark.parametrize("annotation", ["Holder", "list[Holder]"])
@pytest.mark.parametrize("holder", list(HOLDERS.values()), ids=list(HOLDERS))
async def test_type_whose_field_names_an_undefined_type_is_refused_on_the_input_side(
    holder: str, annotation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = PRELUDE + holder + f"\ndef own(x: {annotation}) -> int:\n    return 1\n"
    await assert_refused(monkeypatch, source, undefined_in_a_type("Icon", "parameter annotations name"))


@pytest.mark.skipif(sys.version_info < (3, 12), reason="type statement needs Python 3.12")
async def test_alias_of_an_undefined_type_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    source = PRELUDE + "type Alias = MissingName\n\n" + returns("Alias")
    await assert_refused(monkeypatch, source, undefined_in_a_type("MissingName"))


async def test_field_resolves_in_the_module_of_its_class(monkeypatch: pytest.MonkeyPatch) -> None:
    # Each module has its own Icon: the field of Holder names the one next to Holder, the tool its own
    module(monkeypatch, PRELUDE + ICON + HOLDERS["typed-dict"], "models_of_217")
    source = (
        PRELUDE + "from models_of_217 import Holder\n\nIcon = dict[str, int]\n\n" + returns("tuple[Holder, 'Icon']")
    )

    schema = await output_schema(monkeypatch, source)
    assert schema["$defs"]["Icon"] == text_schema("Icon")
    assert schema["prefixItems"][1] == {"additionalProperties": {"type": "integer"}, "type": "object"}


async def test_field_does_not_resolve_in_the_tool_module(monkeypatch: pytest.MonkeyPatch) -> None:
    # Icon is defined next to the tool, not next to Holder, whose field names it
    module(monkeypatch, PRELUDE + HOLDERS["typed-dict"], "models_of_217")
    source = PRELUDE + ICON + "from models_of_217 import Holder\n\n" + returns("Holder")
    await assert_refused(monkeypatch, source, undefined_in_a_type("Icon"))


# -- Rows: annotations rule 3 does not support ------------------------------------------------------------------------


def unsupported(place: str, annotation: str) -> str:
    """The message of a refusal for an annotation rule 3 does not support, ``annotation`` a pattern."""
    return re.escape(f"Tool 'own' {place} holds the unsupported annotation ") + annotation + SUPPORTED


SUPPORTED = re.escape(
    ": annotate with a class, None, Any, a generic of a class such as list[X], a union, Annotated, Literal, a type "
    "alias or a NewType"
)


PEP_695 = pytest.mark.skipif(sys.version_info < (3, 12), reason="type parameter syntax needs Python 3.12")
TYPE_VARIABLES = [
    # Row: T = TypeVar("T", bound="Icon") with def echo(x: T) -> T (Codex review of #242): refused, its bound unread
    pytest.param(
        "T = TypeVar('T', bound='Icon')\n\ndef own(x: T) -> T:\n    return x\n",
        "parameter x annotation",
        id="quoted-bound",
    ),
    pytest.param(
        ICON + "T = TypeVar('T', bound='Icon')\n\ndef own() -> T:\n    return {}\n",
        "return annotation",
        id="quoted-bound-of-a-module-class",
    ),
    pytest.param(
        "T = TypeVar('T', 'Icon', int)\n\ndef own() -> T:\n    return 1\n", "return annotation", id="constraints"
    ),
    pytest.param(
        "import typing_extensions\n\nT = typing_extensions.TypeVar('T', default='Icon')\n\n"
        "def own() -> list[T]:\n    return []\n",
        "return annotation",
        id="default",
    ),
    # Row: def tool[T]() -> list["T"]
    pytest.param("def own[T]() -> list['T']:\n    return []\n", "return annotation", marks=PEP_695, id="quoted"),
    # Row: def own[T: Missing](x: T) -> T, whose bound raises NameError when it is read
    pytest.param(
        "def own[T: Missing](x: T) -> T:\n    return x\n",
        "parameter x annotation",
        marks=PEP_695,
        id="bound-of-nothing",
    ),
    pytest.param(
        PAYLOAD + "def own[T: Payload](x: T) -> int:\n    return 1\n",
        "parameter x annotation",
        marks=PEP_695,
        id="bound-of-a-class",
    ),
    pytest.param(
        "def own[T: list[T]](x: T) -> int:\n    return 1\n",
        "parameter x annotation",
        marks=PEP_695,
        id="bound-of-itself",
    ),
]


@pytest.mark.parametrize(("source", "place"), TYPE_VARIABLES)
async def test_type_variable_is_refused_without_reading_its_bound(
    source: str, place: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    await assert_refused(monkeypatch, PRELUDE + source, unsupported(place, "~?T"))  # a PEP 695 parameter prints as T


@PEP_695
async def test_quoted_type_parameter_no_module_name_stands_for_resolves(monkeypatch: pytest.MonkeyPatch) -> None:
    source = "def own[Item]() -> list['Item']:\n    return []\n"
    await assert_refused(monkeypatch, source, unsupported("return annotation", "Item"))


async def test_method_of_a_generic_class_returning_its_type_variable_is_refused(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Row: a method of Producer[Icon] that returns T (Codex review of #242)
    source = (
        PRELUDE
        + ICON
        + "T = TypeVar('T', bound='Icon')\n"
        + "\n"
        + "class Producer(Generic[T]):\n"
        + "    def __init__(self, value: T) -> None:\n"
        + "        self.value = value\n"
        + "\n"
        + "    def own(self) -> T:\n"
        + "        return self.value\n"
        + "\n"
        + "own = Producer[Icon]({'text': 'hi'}).own\n"
    )
    await assert_refused(monkeypatch, source, unsupported("return annotation", "~T"))


@pytest.mark.parametrize("kind", ["resource", "prompt"])
async def test_type_variable_is_refused_for_resources_and_prompts(kind: str, monkeypatch: pytest.MonkeyPatch) -> None:
    source = PRELUDE + "T = TypeVar('T', bound='Icon')\n\ndef own(x: T) -> str:\n    return 'hi'\n"
    reason = re.escape("parameter x annotation holds the unsupported annotation ~T") + SUPPORTED
    await assert_kind_refused(kind, module(monkeypatch, source)["own"], reason)


UNSUPPORTED_FORMS = [
    # Row: Callable[[int], str], Self, LiteralString or Never as a parameter or return annotation
    pytest.param("typing.Callable[[int], str]", r"typing\.Callable\[\[int\], str\]", id="typing-Callable"),
    pytest.param("abc.Callable[[int], str]", r"collections\.abc\.Callable\[\[int\], str\]", id="abc-Callable"),
    pytest.param("abc.Callable", re.escape("<class 'collections.abc.Callable'>"), id="bare-abc-Callable"),
    pytest.param("list[typing.Callable]", r"typing\.Callable", id="Callable-inside"),
    pytest.param("typing.Annotated[typing.Callable, 'note']", r"typing\.Callable", id="Callable-in-Annotated"),
    pytest.param("tuple[typing.Callable, ...]", r"typing\.Callable", id="Callable-in-a-tuple"),
    pytest.param("typing.Self", r"typing\.Self", id="Self"),
    pytest.param("typing.LiteralString", r"typing\.LiteralString", id="LiteralString"),
    pytest.param("typing.Never", r"typing\.Never", id="Never"),
    pytest.param("int | typing.Never", r"typing\.Never", id="Never-in-a-union"),
]
UNSUPPORTED_IMPORTS = "import collections.abc as abc\nimport typing\n\n"


@pytest.mark.parametrize(("annotation", "shown"), UNSUPPORTED_FORMS)
async def test_unsupported_form_is_refused_as_a_parameter(
    annotation: str, shown: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = UNSUPPORTED_IMPORTS + f"def own(x: {annotation}) -> int:\n    return 1\n"
    await assert_refused(monkeypatch, source, unsupported("parameter x annotation", shown))


async def test_unsupported_form_is_refused_as_a_return_annotation(monkeypatch: pytest.MonkeyPatch) -> None:
    """The forms are those of a parameter: one check reads both."""
    source = UNSUPPORTED_IMPORTS + returns("list[typing.Callable]")
    await assert_refused(monkeypatch, source, unsupported("return annotation", r"typing\.Callable"))


async def test_tuple_of_any_length_and_new_type_get_a_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    # Row: tuple[int, ...]; UserId = NewType("UserId", int)
    source = (
        "from typing import NewType\n"
        "\n"
        "UserId = NewType('UserId', int)\n"
        "\n"
        "def own(ids: tuple[int, ...], user: UserId) -> tuple[UserId, ...]:\n"
        "    return (user, *ids)\n"
    )
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    result = await registry.call_tool("own", {"ids": [2, 3], "user": 1})
    assert tool.inputSchema["properties"]["ids"] == {"items": {"type": "integer"}, "title": "Ids", "type": "array"}
    assert tool.inputSchema["properties"]["user"] == {"title": "User", "type": "integer"}
    assert tool.outputSchema == {"items": {"type": "integer"}, "type": "array"}
    assert result.structuredContent == [1, 2, 3]


NEW_TYPES_OF_STRINGS = [
    # Row: Local = NewType("Local", "BaseModel") with a BaseModel class of the tool module (Codex re-review of #242)
    pytest.param(
        "from pydantic import BaseModel as PydanticModel\n\nN = NewType('N', 'BaseModel')\n\n"
        "class BaseModel(PydanticModel):\n    value: int\n\n",
        "BaseModel",
        id="module-class-below",
    ),
    # Row: NewType("UserId", "UUID")
    pytest.param("from uuid import UUID\n\nN = NewType('N', 'UUID')\n\n", "UUID", id="imported-class"),
    pytest.param("from typing import ForwardRef\n\nN = NewType('N', ForwardRef('Icon'))\n\n", "Icon", id="ForwardRef"),
]
SIDES = {
    "parameter x annotation": "def own(x: N) -> int:\n    return 1\n",
    "return annotation": "def own() -> N:\n    return N(None)\n",
}


@pytest.mark.parametrize("side", list(SIDES))
@pytest.mark.parametrize(("new_type", "name"), NEW_TYPES_OF_STRINGS)
async def test_new_type_whose_supertype_is_a_string_is_refused_with_the_fix(
    new_type: str, name: str, side: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = "from typing import NewType\n\n" + new_type + SIDES[side]
    await assert_refused(monkeypatch, source, re.escape(f"Tool 'own' {side} keeps {name!r} as a string: ") + FIXES)


@pytest.mark.parametrize("side", list(SIDES))
async def test_new_type_whose_supertype_is_a_type_variable_is_refused(
    side: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    source = PRELUDE + "from typing import NewType\n\nN = NewType('N', T)\n\n" + SIDES[side]
    await assert_refused(monkeypatch, source, unsupported(side, "~T"))


async def test_new_type_of_a_generic_gets_its_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    # Rule 3: the supertype of a NewType is a type position, and list[int] is supported there
    source = "from typing import NewType\n\nIds = NewType('Ids', list[int])\n\ndef own(x: Ids) -> Ids:\n    return x\n"
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    result = await registry.call_tool("own", {"x": [1, 2]})
    assert tool.inputSchema["properties"]["x"] == {"items": {"type": "integer"}, "title": "X", "type": "array"}
    assert tool.outputSchema == {"items": {"type": "integer"}, "type": "array"}
    assert result.structuredContent == [1, 2]


async def test_none_inside_a_generic_gets_a_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    # Rule 3: None, which list[None] and a generic pydantic model's parameters keep as None, not NoneType
    source = (
        PRELUDE
        + "class Box(BaseModel, Generic[T]):\n    x: T\n\ndef own(x: Box[None]) -> list[None]:\n    return [None]\n"
    )
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    assert tool.inputSchema["$defs"]["Box_NoneType_"]["properties"]["x"] == {"title": "X", "type": "null"}
    assert tool.outputSchema == {"items": {"type": "null"}, "type": "array"}


PAIRS = [
    pytest.param("Pair = TypeAliasType('Pair', tuple[T, T], type_params=(T,))\n\n", id="TypeAliasType"),
    pytest.param(
        "type Pair[X] = tuple[X, X]\n\n",
        marks=pytest.mark.skipif(sys.version_info < (3, 12), reason="type statement needs Python 3.12"),
        id="type-statement",
    ),
]


@pytest.mark.parametrize("alias", PAIRS)
async def test_parametrized_alias_gets_the_schema_of_its_value(alias: str, monkeypatch: pytest.MonkeyPatch) -> None:
    # Rule 3: a type alias and its parametrization
    source = PRELUDE + alias + "def own(x: Pair[int]) -> Pair[str]:\n    return ('a', str(x[0]))\n"
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    result = await registry.call_tool("own", {"x": [1, 2]})
    pair = {"maxItems": 2, "minItems": 2, "type": "array"}
    assert tool.inputSchema["$defs"] == {"Pair_int_": {**pair, "prefixItems": [{"type": "integer"}] * 2}}
    assert tool.outputSchema == {**pair, "prefixItems": [{"type": "string"}] * 2}
    assert result.structuredContent == ["a", "1"]


# -- Rows: parameters -----------------------------------------------------------------------------------------------


async def test_string_inside_a_parameter_annotation_resolves_in_the_tool_module(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # Row: parameter x: list["Payload"], Payload in the tool module
    source = PRELUDE + PAYLOAD + "def own(x: list['Payload']) -> int:\n    return len(x)\n"
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    assert tool.inputSchema["properties"]["x"] == {"items": {"$ref": "#/$defs/Payload"}, "title": "X", "type": "array"}
    assert tool.inputSchema["$defs"]["Payload"] == text_schema("Payload")
    assert await registry.call_tool("own", {"x": [{"text": "hi"}]}) == CallToolResult(
        content=[TextContent(text="1")], structuredContent=1
    )


@pytest.mark.parametrize("name", ["BaseModel", "Icon", "TextContent"])
async def test_parameter_naming_a_class_only_aiohttp_mcp_imports_is_refused(
    name: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Row: parameter x: list["BaseModel"], tool module without BaseModel
    source = f"def own(x: list[{name!r}]) -> int:\n    return 1\n"
    message = refused_at("parameter x annotation", f"list[{name!r}]", f"name {name!r} is not defined")
    await assert_refused(monkeypatch, source, message)


# -- Rows: what is not a type, and what builds ----------------------------------------------------------------------


async def test_literal_values_and_annotated_metadata_are_not_evaluated(monkeypatch: pytest.MonkeyPatch) -> None:
    # Row: Literal["a", "b"], Annotated[int, "note"]
    source = (
        PRELUDE
        + ICON
        + "seen = []\n\n"
        + "def own(x: Annotated[int, 'Missing'], y: Literal['Missing', 'b'] = 'b') -> "
        + "tuple[Literal['Missing'], Annotated['Icon', 'seen.append(1)']]:\n"
        + "    return 'Missing', {'text': 'hi'}\n"
    )
    namespace = module(monkeypatch, source)
    registry = Registry()
    registry.register_tool(namespace["own"], name="own")

    [tool] = await registry.list_tools()
    assert tool.outputSchema is not None
    assert tool.outputSchema["prefixItems"][0] == {"const": "Missing", "type": "string"}
    assert tool.inputSchema["properties"]["y"]["enum"] == ["Missing", "b"]
    assert namespace["seen"] == []


DEFERRED_BUILDS = {
    "model": "class Lazy(BaseModel):\n    model_config = ConfigDict(defer_build=True)\n    text: str\n",
    "dataclass": "@dataclass\nclass Lazy:\n    __pydantic_config__ = ConfigDict(defer_build=True)\n    text: str\n",
    "typed-dict": "class Lazy(TypedDict):\n    __pydantic_config__ = ConfigDict(defer_build=True)\n    text: str\n",
}


@pytest.mark.parametrize("annotation", ["Lazy", "Annotated[Lazy, 'note']"])
@pytest.mark.parametrize("kind", list(DEFERRED_BUILDS))
async def test_type_with_defer_build_keeps_its_schema(
    kind: str, annotation: str, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    # Row: a BaseModel, dataclass or TypedDict with ConfigDict(defer_build=True), also inside Annotated
    value = "{'text': 'hi'}" if kind == "typed-dict" else "Lazy(text='hi')"
    source = PRELUDE + DEFERRED_BUILDS[kind] + f"\ndef own(x: {annotation}) -> {annotation}:\n    return {value}\n"
    registry = Registry()
    registry.register_tool(module(monkeypatch, source)["own"], name="own")

    [tool] = await registry.list_tools()
    assert tool.outputSchema == text_schema("Lazy")
    assert tool.inputSchema["$defs"]["Lazy"] == text_schema("Lazy")
    assert await registry.call_tool("own", {"x": {"text": "hi"}}) == CallToolResult(
        content=[TextContent(text='{"text":"hi"}')], structuredContent={"text": "hi"}
    )
    assert warnings_of(caplog) == []


# Row: an unsupported class; typing.TypedDict before Python 3.12 (#216); type Alias = Alias (#149): tests/
# test_output_schema.py, TestErrorPaths.test_unsupported_annotation_returns_no_schema,
# test_forward_reference_to_a_typing_typed_dict_before_python_3_12_has_no_output_schema and
# test_cyclic_alias_registers_without_output_schema


# -- Known limits (#239) --------------------------------------------------------------------------------------------


async def test_known_limit_partialmethod_call_looks_strings_up_in_functools(monkeypatch: pytest.MonkeyPatch) -> None:
    # What partialmethod puts in place of the method is a function of functools: a fix turns this test red
    source = (
        PRELUDE
        + PAYLOAD
        + "import functools\n"
        + "\n"
        + "class Own:\n"
        + "    def result(self, n: int) -> list['Payload']:\n"
        + "        return []\n"
        + "\n"
        + "    __call__ = functools.partialmethod(result, 1)\n"
        + "\n"
        + "own = Own()\n"
    )
    await assert_refused(monkeypatch, source, ".*name 'Payload' is not defined")
