"""Resources and prompts convert their arguments and results by the annotations, as tools do (issue #252, ADR 0005)."""

import base64
import datetime
from collections.abc import Sequence
from typing import Annotated, Any, NewType

import pytest
from pydantic import AfterValidator, AliasChoices, BaseModel, Field, Json
from pydantic.json_schema import SkipJsonSchema
from typing_extensions import TypedDict

from aiohttp_mcp import ResourceNotFoundError
from aiohttp_mcp.protocol.context import Context
from aiohttp_mcp.protocol.func_metadata import InvalidSignature
from aiohttp_mcp.protocol.models import (
    INTERNAL_ERROR,
    INVALID_PARAMS,
    VERSION_RULES,
    ErrorData,
    GetPromptResult,
    ImageContent,
    JSONRPCError,
    JSONRPCRequest,
    PromptMessage,
    TextContent,
    TextResourceContents,
)
from aiohttp_mcp.protocol.registry import Registry
from aiohttp_mcp.protocol.server import MCPServer

VERSIONS = list(VERSION_RULES)
LATEST = "2026-07-28"
EARLIER = [version for version in VERSIONS if version != LATEST]


class Public(BaseModel):
    name: str


class Internal(Public):
    secret: str = "s"


Upper = NewType("Upper", Annotated[str, AfterValidator(str.upper)])
INTERNAL = Internal(name="a")
HI = TextContent(text="hi")
IMAGE = ImageContent(data="aGk=", mimeType="image/png")


async def _send(registry: Registry, method: str, params: dict[str, Any], version: str) -> Any:
    """The result of a request, or its error."""
    response = await MCPServer(registry=registry).handle_request(
        JSONRPCRequest(id=1, method=method, params=params), version
    )
    return response.error if isinstance(response, JSONRPCError) else response.result


def _returning(annotation: Any, value: Any) -> Any:
    def fn() -> Any:
        return value

    fn.__annotations__["return"] = annotation
    return fn


# -- Arguments -------------------------------------------------------------


ARGUMENTS = [
    pytest.param(int, "5", 5, id="int"),
    pytest.param(bool, "true", True, id="bool"),
    pytest.param(datetime.date, "2027-01-01", datetime.date(2027, 1, 1), id="date"),
    pytest.param(str, "5", "5", id="str"),
    pytest.param(Any, "5", "5", id="any"),
]


@pytest.mark.parametrize("variadic", [False, True], ids=["named", "kwargs"])
@pytest.mark.parametrize(("annotation", "sent", "received"), ARGUMENTS)
async def test_argument_is_converted_to_its_annotation(
    annotation: Any, sent: str, received: Any, variadic: bool
) -> None:
    calls: list[Any] = []

    def named(x: Any) -> None:
        calls.append(x)

    def collected(**x: Any) -> None:
        calls.append(x["x"])

    fn = collected if variadic else named
    fn.__annotations__["x"] = annotation
    registry = Registry()
    registry.register_resource(fn, uri="r://{x}")
    registry.register_prompt(fn, name="p")

    await _send(registry, "resources/read", {"uri": f"r://{sent}"}, LATEST)
    await _send(registry, "prompts/get", {"name": "p", "arguments": {"x": sent}}, LATEST)

    assert calls == [received, received]
    assert [type(call) for call in calls] == [type(received)] * 2


async def test_json_string_argument_of_a_prompt_is_parsed() -> None:
    """A prompt's arguments are strings, so a list or a model comes as its JSON, also in ``**kwargs``."""
    registry = Registry()

    def prompt(user: Public, **tags: list[int]) -> str:
        return f"{user.name} {tags}"

    registry.register_prompt(prompt, name="p")

    result = await registry.get_prompt("p", {"user": '{"name":"a"}', "x": "[1,2]"})

    assert result.messages[0].content == TextContent(text="a {'x': [1, 2]}")


@pytest.mark.parametrize("version", VERSIONS)
async def test_prompt_argument_that_does_not_convert_is_invalid_params(version: str) -> None:
    """Prompts, Implementation Considerations: "Servers SHOULD validate prompt arguments before processing"."""
    registry = Registry()

    def prompt(n: int) -> str:
        raise AssertionError("not called")

    registry.register_prompt(prompt, name="p")

    error = await _send(registry, "prompts/get", {"name": "p", "arguments": {"n": "abc"}}, version)

    assert error.code == INVALID_PARAMS
    assert error.message == (
        "Invalid argument for prompt 'p': n: Input should be a valid integer, unable to parse string as an integer"
    )


@pytest.mark.parametrize("version", VERSIONS)
async def test_uri_parameter_that_does_not_convert_names_no_resource(version: str) -> None:
    registry = Registry()

    def user(n: int) -> str:
        raise AssertionError("not called")

    registry.register_resource(user, uri="users://{n}")

    error = await _send(registry, "resources/read", {"uri": "users://abc"}, version)

    assert error.code == VERSION_RULES[version].unknown_resource_code
    assert error.message == "Unknown resource: users://abc"


@pytest.mark.parametrize("version", VERSIONS)
@pytest.mark.parametrize("uri", ["report://7", "report://007"])
async def test_resource_function_reports_that_the_resource_does_not_exist(uri: str, version: str) -> None:
    """2026-07-28, Resources, Error Handling: "If the requested resource does not exist, servers **MUST** return a
    JSON-RPC error with code `-32602` (Invalid Params)". The error has the URI as sent, not as ``n`` converts it.
    """
    registry = Registry()

    async def report(n: int) -> str:
        raise ResourceNotFoundError()

    def later(name: str) -> str:
        raise AssertionError("not called: the first template has answered")

    registry.register_resource(report, uri="report://{n}")
    registry.register_resource(later, uri="report://{name}")

    error = await _send(registry, "resources/read", {"uri": uri}, version)

    assert error == ErrorData(
        code=VERSION_RULES[version].unknown_resource_code, message=f"Unknown resource: {uri}", data={"uri": uri}
    )


async def test_static_resource_reports_that_it_does_not_exist_on_every_read() -> None:
    """Also when the function raises the same exception object each time, at two URIs."""
    registry = Registry()
    missing = ResourceNotFoundError()

    def resource() -> str:
        raise missing

    for uri in ("report://a", "report://b"):
        registry.register_resource(resource, uri=uri)

    for uri in ("report://a", "report://b"):
        error = await _send(registry, "resources/read", {"uri": uri}, "2026-07-28")
        assert error == ErrorData(code=INVALID_PARAMS, message=f"Unknown resource: {uri}", data={"uri": uri})


async def test_uri_goes_to_the_next_template_when_a_parameter_does_not_convert() -> None:
    registry = Registry()

    def by_id(n: int) -> str:
        return "id"

    def by_name(name: str) -> str:
        return "name"

    registry.register_resource(by_id, uri="users://{n}")
    registry.register_resource(by_name, uri="users://{name}")

    [by_number] = await registry.read_resource("users://1")
    [by_text] = await registry.read_resource("users://abc")

    assert [getattr(c, "text", None) for c in (by_number, by_text)] == ["id", "name"]


class Opaque:
    pass


@pytest.mark.parametrize("variadic", [False, True], ids=["named", "kwargs"])
def test_parameter_of_a_type_pydantic_does_not_know_is_refused(variadic: bool) -> None:
    def named(x: Opaque) -> None: ...

    def collected(**x: Opaque) -> None: ...

    fn = collected if variadic else named
    registry = Registry()

    with pytest.raises(InvalidSignature, match=r"^Resource 'r://\{x\}' has "):
        registry.register_resource(fn, uri="r://{x}")
    with pytest.raises(InvalidSignature, match=r"^Prompt 'p' has "):
        registry.register_prompt(fn, name="p")


@pytest.mark.parametrize(
    "options",
    [
        {"alias": "other"},
        {"validation_alias": "other"},
        {"alias": "other", "validation_alias": "x"},
        {"validation_alias": AliasChoices("x", "other")},
        # The name of another parameter, whose value it would take without checking it
        {"alias": "y", "gt": 10},
    ],
)
def test_parameter_with_an_alias_is_refused(options: dict[str, Any]) -> None:
    """The URI and the prompt's arguments name the parameter, and the alias would hide it (review of PR #254)."""

    def fn(x: int, y: Annotated[int, Field(alias="x")] = 0) -> int:
        return x

    fn.__annotations__["x"] = Annotated[int, Field(**options)]
    registry = Registry()

    with pytest.raises(InvalidSignature, match=r"^Resource 'r://\{x\}' parameter x has an alias"):
        registry.register_resource(fn, uri="r://{x}")
    with pytest.raises(InvalidSignature, match=r"^Prompt 'p' parameter x has an alias"):
        registry.register_prompt(fn, name="p")


def test_parameter_starting_with_an_underscore_is_refused_with_the_function_name() -> None:
    def fn(_x: int) -> int:
        return _x

    registry = Registry()

    with pytest.raises(InvalidSignature, match=r"^Parameter _x of fn cannot start with '_'$"):
        registry.register_tool(fn, name="t")
    with pytest.raises(InvalidSignature, match=r"^Parameter _x of fn cannot start with '_'$"):
        registry.register_resource(fn, uri="r://{_x}")
    with pytest.raises(InvalidSignature, match=r"^Parameter _x of fn cannot start with '_'$"):
        registry.register_prompt(fn, name="p")


async def test_parameter_named_as_a_method_of_the_model_or_without_a_schema_is_accepted() -> None:
    def fn(json: int, x: SkipJsonSchema[int]) -> str:
        return repr((json, x))

    registry = Registry()
    registry.register_resource(fn, uri="r://{json}/{x}")
    registry.register_prompt(fn, name="p")

    [contents] = await registry.read_resource("r://1/2")
    result = await registry.get_prompt("p", {"json": "1", "x": "2"})

    assert isinstance(contents, TextResourceContents)
    assert contents.text == "(1, 2)"
    assert result.messages[0].content == TextContent(text="(1, 2)")


async def test_context_is_not_an_argument_that_kwargs_collect() -> None:
    registry = Registry()

    def prompt(ctx: Context, **extra: int) -> str:
        assert isinstance(ctx, Context)
        return str(extra)

    registry.register_prompt(prompt, name="p")

    result = await registry.get_prompt("p", {"ctx": "ignored", "n": "5"})

    assert result.messages[0].content == TextContent(text="{'n': 5}")


async def test_x_mcp_header_is_refused_in_tools_only() -> None:
    """Clients copy only a tool's argument into a header (#191)."""
    registry = Registry()

    def fn(x: Annotated[str, Field(json_schema_extra={"x-mcp-header": "Region"})]) -> str:
        return x

    registry.register_resource(fn, uri="r://{x}")
    registry.register_prompt(fn, name="p")

    with pytest.raises(InvalidSignature, match="x-mcp-header"):
        registry.register_tool(fn, name="t")


# -- Results ---------------------------------------------------------------


RESULTS = [
    pytest.param(Public, INTERNAL, '{"name":"a"}', "application/json", id="model"),
    pytest.param(list[Public], [INTERNAL], '[{"name":"a"}]', "application/json", id="list-of-models"),
    pytest.param(Public | None, None, "null", "application/json", id="none"),
    pytest.param(Any, {"a": 1}, '{"a":1}', "application/json", id="any"),
    pytest.param(datetime.date, datetime.date(2027, 1, 1), '"2027-01-01"', "application/json", id="date"),
    pytest.param(str, "hi", "hi", "text/plain", id="str"),
    pytest.param(str | None, "hi", "hi", "text/plain", id="optional-str"),
    pytest.param(str | None, b"hi", "hi", "text/plain", id="bytes-for-a-str"),
    pytest.param(Upper, "hi", "HI", "text/plain", id="str-with-a-validator"),
    pytest.param(Json[Public], '{"name":"a","secret":"s"}', '{"name":"a"}', "application/json", id="json-string"),
    # The declared type decides, not the type of the value the function returned
    pytest.param(Json[datetime.date], '"2027-01-01"', '"2027-01-01"', "application/json", id="json-date"),
    pytest.param(datetime.date, "2027-01-01", '"2027-01-01"', "application/json", id="str-for-a-date"),
]


@pytest.mark.parametrize(
    ("annotation", "value", "text", "mime_type", "version"),
    [
        *[pytest.param(*result.values, LATEST, id=result.id) for result in RESULTS],
        # The registry never sees the version, so one result goes through the others
        *[pytest.param(*RESULTS[0].values, version, id=f"model-{version}") for version in EARLIER],
    ],
)
async def test_result_goes_out_by_its_annotation(
    annotation: Any, value: Any, text: str, mime_type: str, version: str
) -> None:
    """A string is the text itself, also from ``str | None``; any other data is its JSON without undeclared fields."""
    registry = Registry()
    fn = _returning(annotation, value)
    registry.register_resource(fn, uri="r://x")
    registry.register_prompt(fn, name="p")

    resource = await _send(registry, "resources/read", {"uri": "r://x"}, version)
    prompt = await _send(registry, "prompts/get", {"name": "p"}, version)

    assert resource["contents"] == [{"uri": "r://x", "mimeType": mime_type, "text": text}]
    assert prompt["messages"] == [{"role": "user", "content": {"type": "text", "text": text}}]


@pytest.mark.parametrize(
    ("annotation", "version"),
    [
        *[(annotation, LATEST) for annotation in (bytes, Any, bytes | None, Public | bytes)],
        *[(bytes, v) for v in EARLIER],
    ],
)
async def test_bytes_of_a_resource_are_a_blob(annotation: Any, version: str) -> None:
    """Resources, Binary Content."""
    registry = Registry()
    registry.register_resource(_returning(annotation, b"\xff\x00"), uri="r://x")

    result = await _send(registry, "resources/read", {"uri": "r://x"}, version)

    blob = base64.b64encode(b"\xff\x00").decode()
    assert result["contents"] == [{"uri": "r://x", "mimeType": "application/octet-stream", "blob": blob}]


@pytest.mark.parametrize("value", [b"hi", "hi", {"a": 1}])
async def test_mime_type_of_the_registration_wins(value: Any) -> None:
    registry = Registry()
    registry.register_resource(_returning(Any, value), uri="r://x", mime_type="image/png")

    [contents] = await registry.read_resource("r://x")

    assert contents.mimeType == "image/png"


@pytest.mark.parametrize("value", [3, "text", b"bytes"])
async def test_result_that_does_not_match_its_annotation_is_an_internal_error(value: Any) -> None:
    """Resources and Prompts, Error Handling: "Internal errors: -32603". The message does not quote the value."""
    registry = Registry()
    fn = _returning(Public, value)
    registry.register_resource(fn, uri="r://x")
    registry.register_prompt(fn, name="p")

    resource = await _send(registry, "resources/read", {"uri": "r://x"}, LATEST)
    prompt = await _send(registry, "prompts/get", {"name": "p"}, LATEST)

    assert resource == prompt == ErrorData(code=INTERNAL_ERROR, message="Internal error")


MESSAGE = PromptMessage(role="assistant", content=HI)


@pytest.mark.parametrize(
    ("annotation", "value", "messages"),
    [
        pytest.param(GetPromptResult, GetPromptResult(messages=[MESSAGE]), [MESSAGE], id="prompt-result"),
        pytest.param(list[PromptMessage], [MESSAGE], [MESSAGE], id="messages"),
        pytest.param(Any, [MESSAGE.model_dump(by_alias=True)], [MESSAGE], id="messages-as-dicts"),
        pytest.param(Any, [], [], id="no-messages"),
        pytest.param(list[PromptMessage], [], [], id="no-declared-messages"),
        pytest.param(str | list[PromptMessage], [MESSAGE], [MESSAGE], id="string-or-messages"),
        pytest.param(Sequence[PromptMessage], (MESSAGE,), [MESSAGE], id="sequence-of-messages"),
        pytest.param(PromptMessage, MESSAGE, [MESSAGE], id="one-message"),
        pytest.param(list[PromptMessage], [MESSAGE.model_dump(by_alias=True)], [MESSAGE], id="dicts-for-messages"),
        pytest.param(list[str], [], [PromptMessage(role="user", content=TextContent(text="[]"))], id="no-strings"),
        pytest.param(ImageContent, IMAGE, [PromptMessage(role="user", content=IMAGE)], id="block"),
        pytest.param(
            list[TextContent | ImageContent],
            [HI, IMAGE],
            [PromptMessage(role="user", content=HI), PromptMessage(role="user", content=IMAGE)],
            id="blocks",
        ),
        pytest.param(
            list[str], ["a", "b"], [PromptMessage(role="user", content=TextContent(text='["a","b"]'))], id="strings"
        ),
    ],
)
async def test_messages_of_a_prompt(annotation: Any, value: Any, messages: list[PromptMessage]) -> None:
    """Messages stay as they are, and a content block is one user message."""
    registry = Registry()
    registry.register_prompt(_returning(annotation, value), name="p")

    result = await registry.get_prompt("p")

    assert result.messages == messages


class PublicMessage(TypedDict):
    role: str
    content: str


@pytest.mark.parametrize("version", VERSIONS)
async def test_data_with_the_keys_of_a_message_is_data(version: str) -> None:
    """Only the declared type makes a list messages: undeclared fields stay out of data (review of PR #254)."""
    registry = Registry()
    value = [{"role": "manager", "content": "hi", "secret": "s"}]
    registry.register_prompt(_returning(list[PublicMessage], value), name="p")

    result = await _send(registry, "prompts/get", {"name": "p"}, version)

    text = '[{"role":"manager","content":"hi"}]'
    assert result["messages"] == [{"role": "user", "content": {"type": "text", "text": text}}]


class InternalPrompt(GetPromptResult):
    secret: str = "s"


class Wrapper(BaseModel):
    message: PromptMessage


@pytest.mark.parametrize(
    ("annotation", "value", "text"),
    [
        pytest.param(BaseModel, InternalPrompt(messages=[MESSAGE]), "{}", id="prompt-result-for-a-model"),
        pytest.param(list[BaseModel], [MESSAGE], "[{}]", id="message-for-a-model"),
        pytest.param(list[Wrapper], [], "[]", id="no-models-that-hold-a-message"),
        pytest.param(list[GetPromptResult], [], "[]", id="no-prompt-results"),
    ],
)
async def test_messages_a_prompt_does_not_declare_are_data(annotation: Any, value: Any, text: str) -> None:
    """The return type tells messages from data, not the value (review of PR #254)."""
    registry = Registry()
    registry.register_prompt(_returning(annotation, value), name="p")

    result = await registry.get_prompt("p")

    assert result.messages == [PromptMessage(role="user", content=TextContent(text=text))]


async def test_messages_that_do_not_match_the_annotation_are_an_error() -> None:
    registry = Registry()
    registry.register_prompt(_returning(int, GetPromptResult(messages=[MESSAGE])), name="p")

    error = await _send(registry, "prompts/get", {"name": "p"}, "2026-07-28")

    assert error.code == INTERNAL_ERROR


async def test_validator_of_a_result_runs_once() -> None:
    calls: list[str] = []

    def count(value: str) -> str:
        calls.append(value)
        return value

    registry = Registry()
    fn = _returning(Annotated[str, AfterValidator(count)] | None, b"hi")
    registry.register_resource(fn, uri="r://x")
    registry.register_prompt(fn, name="p")

    await registry.read_resource("r://x")
    await registry.get_prompt("p")

    assert calls == ["hi", "hi"]


async def test_str_that_converts_to_bytes_is_a_blob() -> None:
    registry = Registry()
    registry.register_resource(_returning(bytes | None, "hi"), uri="r://x")

    [contents] = await registry.read_resource("r://x")

    assert contents.model_dump(mode="json", by_alias=True)["blob"] == "aGk="
