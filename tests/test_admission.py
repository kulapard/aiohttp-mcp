"""Request admission (issue #154): which requests the server serves, and at which version.

One row per admission rule. Each row builds a real POST ``web.Request`` and checks
the decision ``admit`` returns for it. The HTTP tests at the end check how the
transport answers a refusal. The terms follow GLOSSARY.md.
"""

import asyncio
import base64
import json
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any
from unittest import mock

import pytest
from aiohttp import web
from aiohttp.streams import StreamReader
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from aiohttp_mcp import AiohttpMCP, build_mcp_app
from aiohttp_mcp.admission import Admitted, AdmittedBatch, Refused, admit
from aiohttp_mcp.protocol.models import (
    HEADER_MISMATCH,
    INVALID_PARAMS,
    INVALID_REQUEST,
    LEGACY_PROTOCOL_VERSIONS,
    PARSE_ERROR,
    SUPPORTED_PROTOCOL_VERSIONS,
    UNSUPPORTED_PROTOCOL_VERSION,
    ErrorData,
    JSONRPCError,
    JSONRPCMessage,
    JSONRPCRequest,
)
from aiohttp_mcp.protocol.typedefs import RequestId

from .utils import PATH, request_meta, rpc_headers

MODERN = "2026-07-28"
PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
HEADER_MISMATCH_MESSAGE = "Bad Request: MCP-Protocol-Version header does not match the params._meta protocol version"
TOOLS_LIST = {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
# A client's answer to a server request: a response, or an error that could not read that request's id
CLIENT_RESPONSE = {"jsonrpc": "2.0", "id": 3, "result": {}}
CLIENT_ERROR_WITHOUT_ID = {"jsonrpc": "2.0", "error": {"code": PARSE_ERROR, "message": "Parse error"}}
LOG_LEVEL_KEY = "io.modelcontextprotocol/logLevel"
# 2026-07-28, Logging, Log Levels
LOG_LEVELS = ["debug", "info", "notice", "warning", "error", "critical", "alert", "emergency"]
INVALID_LOG_LEVEL_MESSAGE = f"Invalid params: params._meta {LOG_LEVEL_KEY} must be one of {', '.join(LOG_LEVELS)}"
INVALID_REQUEST_ID_MESSAGE = "Invalid Request: id must be a string or an integer"
NOT_ACCEPTABLE_POST = "Not Acceptable: Client must accept both application/json and text/event-stream"
NOT_JSON_CONTENT = "Unsupported Media Type: Content-Type must be application/json"
WEATHER = "get_weather"
NOTES = "file:///notes.txt"
RESOURCES_READ: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": 7,
    "method": "resources/read",
    "params": {"uri": NOTES, **request_meta(MODERN)},
}
PROMPTS_GET: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": 7,
    "method": "prompts/get",
    "params": {"name": WEATHER, **request_meta(MODERN)},
}
TOOLS_CALL: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": 7,
    "method": "tools/call",
    "params": {"name": WEATHER, **request_meta(MODERN)},
}
METHOD_MISSING = "Header mismatch: Mcp-Method header is missing"
METHOD_REPEATED = "Header mismatch: Mcp-Method header is repeated"
METHOD_INVALID = "Header mismatch: Mcp-Method header contains invalid characters"
METHOD_DIFFERS = "Header mismatch: Mcp-Method header does not match the request method"
NAME_MISSING = "Header mismatch: Mcp-Name header is missing"
NAME_REPEATED = "Header mismatch: Mcp-Name header is repeated"
NAME_INVALID = "Header mismatch: Mcp-Name header contains invalid characters"
NAME_NOT_BASE64 = "Header mismatch: Mcp-Name header is not Base64-encoded UTF-8"
BATCH_NOT_SERVED = "Invalid Request: a batch is served only at 2025-03-26"
BATCH_EMPTY = "Invalid Request: the batch is empty"
BATCH_TOO_LARGE = "Invalid Request: a batch has more than 100 elements"
BATCH_MIXED = "Invalid Request: a batch cannot mix responses with requests or notifications"
NOT_A_MESSAGE = "Invalid Request: not a JSON-RPC request or notification"
INITIALIZE_IN_BATCH = "Invalid Request: initialize must not be part of a batch"
INITIALIZE: dict[str, Any] = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "c", "version": "1"}},
}


def name_differs(param: str) -> str:
    return f"Header mismatch: Mcp-Name header does not match params.{param}"


def mirrored(method: str | None = "tools/call", name: str | None = WEATHER) -> list[tuple[str, str]]:
    """2026-07-28 headers with ``Mcp-Method`` and ``Mcp-Name``, each left out when None."""
    headers = list(rpc_headers(MODERN).items())
    if method is not None:
        headers.append(("Mcp-Method", method))
    if name is not None:
        headers.append(("Mcp-Name", name))
    return headers


def encoded(value: str) -> str:
    """``value`` in the Base64 sentinel format of 2026-07-28, Streamable HTTP, Value Encoding."""
    return f"=?base64?{base64.b64encode(value.encode()).decode()}?="


def header_mismatch(message: str) -> Refused:
    return refused(HTTPStatus.BAD_REQUEST, HEADER_MISMATCH, message, request_id=7)


@dataclass(frozen=True, kw_only=True)
class Case:
    """A POST request to admit; ``body`` is sent as JSON unless it is bytes.

    ``headers`` is a list of pairs when a header repeats.
    """

    headers: Mapping[str, str] | list[tuple[str, str]] = field(default_factory=lambda: rpc_headers("2025-11-25"))
    body: Any = None
    supported_versions: list[str] = field(default_factory=lambda: SUPPORTED_PROTOCOL_VERSIONS)
    # Above MAXIMUM_MESSAGE_SIZE, so that admission's own size check is reached; a case of aiohttp's default
    # (1 MiB) sets it
    client_max_size: int = 2**24


def build_request(case: Case) -> web.Request:
    body = case.body if isinstance(case.body, bytes) else b"" if case.body is None else json.dumps(case.body).encode()
    payload = StreamReader(mock.Mock(), 2**16, loop=asyncio.get_running_loop())
    payload.feed_data(body)
    payload.feed_eof()
    return make_mocked_request(
        "POST", PATH, headers=case.headers, payload=payload, client_max_size=case.client_max_size
    )


def with_params(message: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    return {**message, "params": params}


def log_level_meta(protocol_version: str, level: Any) -> dict[str, Any]:
    """The params of a 2026-07-28 request that asks for log messages at ``level``."""
    meta = request_meta(protocol_version)["_meta"]
    return {"_meta": {**meta, LOG_LEVEL_KEY: level}}


def admitted(served_version: str, body: dict[str, Any]) -> Admitted:
    return Admitted(served_version=served_version, message=JSONRPCMessage.model_validate(body))


def admitted_batch(served_version: str, *elements: dict[str, Any] | JSONRPCError) -> AdmittedBatch:
    """A batch whose requests are ``elements``, each a request to handle or the error that answers it."""
    return AdmittedBatch(
        served_version=served_version,
        elements=[JSONRPCRequest.model_validate(e) if isinstance(e, dict) else e for e in elements],
    )


def element_error(code: int, message: str, request_id: RequestId | None = None) -> JSONRPCError:
    error = ErrorData(code=code, message=message)
    return JSONRPCError(error=error) if request_id is None else JSONRPCError(id=request_id, error=error)


def refused(
    status: HTTPStatus, code: int, message: Any, data: Any = None, request_id: RequestId | None = None
) -> Refused:
    # model_construct: a StartsWith message would not pass validation
    error = ErrorData.model_construct(code=code, message=message, data=data)
    return Refused(status=status, error=error, request_id=request_id)


def unsupported_version(request_id: RequestId | None = None) -> Refused:
    """The refusal of version 2099-01-01 by an application that serves all supported versions."""
    return refused(
        HTTPStatus.BAD_REQUEST,
        UNSUPPORTED_PROTOCOL_VERSION,
        "Bad Request: Unsupported protocol version: 2099-01-01. "
        "Supported versions: 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26",
        data={"supported": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"], "requested": "2099-01-01"},
        request_id=request_id,
    )


class StartsWith:
    """Equal to any string that starts with ``prefix``: pydantic's error text differs between its versions."""

    def __init__(self, prefix: str) -> None:
        self.prefix = prefix

    def __eq__(self, other: object) -> bool:
        return isinstance(other, str) and other.startswith(self.prefix)

    def __repr__(self) -> str:
        return f"StartsWith({self.prefix!r})"


@pytest.mark.parametrize(
    ("case", "decision"),
    [
        pytest.param(
            Case(body=TOOLS_LIST),
            admitted("2025-11-25", TOOLS_LIST),
            id="post-served-at-header-version",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=TOOLS_LIST),
            admitted("2025-03-26", TOOLS_LIST),
            id="post-without-header-served-at-2025-03-26",
        ),
        pytest.param(
            Case(headers={**rpc_headers("2025-11-25"), "Accept": "application/json"}, body=TOOLS_LIST),
            refused(HTTPStatus.NOT_ACCEPTABLE, INVALID_REQUEST, NOT_ACCEPTABLE_POST),
            id="post-not-accepting-sse",
        ),
        pytest.param(
            Case(headers={**rpc_headers("2025-11-25"), "Accept": "text/event-stream"}, body=TOOLS_LIST),
            refused(HTTPStatus.NOT_ACCEPTABLE, INVALID_REQUEST, NOT_ACCEPTABLE_POST),
            id="post-not-accepting-json",
        ),
        pytest.param(
            Case(headers={"Content-Type": "application/json"}, body=TOOLS_LIST),
            refused(HTTPStatus.NOT_ACCEPTABLE, INVALID_REQUEST, NOT_ACCEPTABLE_POST),
            id="post-without-accept",
        ),
        pytest.param(
            Case(
                headers={**rpc_headers("2025-11-25"), "Accept": "application/json,text/event-stream"}, body=TOOLS_LIST
            ),
            admitted("2025-11-25", TOOLS_LIST),
            id="post-accept-without-a-space-after-the-comma",
        ),
        pytest.param(
            Case(headers={"Accept": "application/json, text/event-stream"}, body=TOOLS_LIST),
            refused(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, INVALID_REQUEST, NOT_JSON_CONTENT),
            id="post-without-content-type",
        ),
        pytest.param(
            Case(headers={**rpc_headers("2025-11-25"), "Content-Type": "text/plain,application/json"}, body=TOOLS_LIST),
            admitted("2025-11-25", TOOLS_LIST),
            id="post-json-in-a-list-of-content-types",
        ),
        pytest.param(
            Case(headers={**rpc_headers("2025-11-25"), "Content-Type": "text/plain"}, body=TOOLS_LIST),
            refused(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, INVALID_REQUEST, NOT_JSON_CONTENT),
            id="post-not-json",
        ),
        pytest.param(
            Case(body=json.dumps(TOOLS_LIST).encode().ljust(4 * 1024 * 1024)),
            admitted("2025-11-25", TOOLS_LIST),
            id="post-of-4-mib",
        ),
        pytest.param(
            Case(body=b" " * (4 * 1024 * 1024 + 1)),
            refused(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, INVALID_REQUEST, "Payload Too Large: Message exceeds maximum size"
            ),
            id="post-over-4-mib",
        ),
        pytest.param(
            # aiohttp's default client_max_size, which request.read() enforces before admission's own check
            Case(body=b" " * (1024**2 + 1), client_max_size=1024**2),
            refused(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, INVALID_REQUEST, "Payload Too Large: Message exceeds maximum size"
            ),
            id="post-over-the-application-s-client-max-size",
        ),
        pytest.param(
            Case(body=b"{not json"),
            refused(HTTPStatus.BAD_REQUEST, PARSE_ERROR, StartsWith("Parse error: ")),
            id="post-not-json-text",
        ),
        pytest.param(
            Case(body=b"\xff"),
            refused(HTTPStatus.BAD_REQUEST, PARSE_ERROR, StartsWith("Parse error: ")),
            id="post-not-utf-8",
        ),
        pytest.param(
            # 2026-07-28, Transports, Messages: "JSON-RPC messages MUST be UTF-8 encoded."
            Case(
                headers={**rpc_headers("2025-11-25"), "Content-Type": "application/json; charset=utf-16"},
                body=TOOLS_LIST,
            ),
            admitted("2025-11-25", TOOLS_LIST),
            id="post-utf-8-with-another-charset-declared",
        ),
        pytest.param(
            Case(body={"jsonrpc": "2.0", "id": 7}),
            refused(HTTPStatus.BAD_REQUEST, INVALID_PARAMS, StartsWith("Validation error: ")),
            id="post-not-a-json-rpc-message",
        ),
        pytest.param(
            Case(headers=rpc_headers("2099-01-01"), body=TOOLS_LIST),
            unsupported_version(request_id=7),
            id="post-unsupported-version",
        ),
        pytest.param(
            Case(headers=rpc_headers("2026-07-28"), body=TOOLS_LIST, supported_versions=LEGACY_PROTOCOL_VERSIONS),
            refused(
                HTTPStatus.BAD_REQUEST,
                UNSUPPORTED_PROTOCOL_VERSION,
                "Bad Request: Unsupported protocol version: 2026-07-28. "
                "Supported versions: 2025-11-25, 2025-06-18, 2025-03-26",
                data={"supported": ["2025-11-25", "2025-06-18", "2025-03-26"], "requested": "2026-07-28"},
                request_id=7,
            ),
            id="post-version-the-application-does-not-serve",
        ),
        *[
            pytest.param(
                Case(
                    headers=[
                        *rpc_headers(first).items(),
                        ("MCP-Protocol-Version", MODERN),
                        ("Mcp-Method", "tools/list"),
                        ("Mcp-Name", "get_time"),
                    ],
                    body=TOOLS_CALL,
                ),
                refused(
                    HTTPStatus.BAD_REQUEST,
                    UNSUPPORTED_PROTOCOL_VERSION,
                    "Bad Request: MCP-Protocol-Version header is repeated",
                    data={"supported": SUPPORTED_PROTOCOL_VERSIONS, "requested": f"{first}, {MODERN}"},
                    request_id=7,
                ),
                id=f"post-protocol-version-repeated-{first}",
            )
            # A gateway that reads the last header sees a 2026-07-28 request, whose Mcp-Method and Mcp-Name it trusts
            for first in ["2025-11-25", MODERN]
        ],
        pytest.param(
            Case(headers=rpc_headers("2099-01-01"), body=INITIALIZED),
            unsupported_version(),
            id="post-notification-unsupported-version-has-no-id",
        ),
        pytest.param(
            Case(headers=rpc_headers("2099-01-01"), body=CLIENT_RESPONSE),
            unsupported_version(),
            id="post-response-unsupported-version-has-no-id",
        ),
        pytest.param(
            Case(body=CLIENT_ERROR_WITHOUT_ID),
            admitted("2025-11-25", CLIENT_ERROR_WITHOUT_ID),
            id="post-error-response-without-id",
        ),
        *[
            pytest.param(
                Case(body={**TOOLS_LIST, "id": invalid_id}),
                refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, INVALID_REQUEST_ID_MESSAGE),
                id=f"post-request-id-{name}",
            )
            for name, invalid_id in [
                ("null", None),
                ("float", 1.5),
                ("whole-float", 1.0),
                ("bool", True),
                ("list", [1]),
                ("object", {"a": 1}),
            ]
        ],
        pytest.param(
            Case(body={**TOOLS_LIST, "id": True, "error": {"code": INVALID_REQUEST, "message": "oops"}}),
            refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, INVALID_REQUEST_ID_MESSAGE),
            id="post-request-id-bool-with-error-member",
        ),
        pytest.param(
            Case(body={"jsonrpc": "2.0", "method": 1, "id": None}),
            refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, INVALID_REQUEST_ID_MESSAGE),
            id="post-request-id-null-with-method-not-a-string",
        ),
        pytest.param(
            Case(headers=rpc_headers("2099-01-01"), body={**TOOLS_LIST, "id": None}),
            refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, INVALID_REQUEST_ID_MESSAGE),
            id="post-request-id-checked-before-version",
        ),
        pytest.param(
            Case(body={**TOOLS_LIST, "id": "abc"}),
            admitted("2025-11-25", {**TOOLS_LIST, "id": "abc"}),
            id="post-request-id-string",
        ),
        pytest.param(
            Case(body={**CLIENT_ERROR_WITHOUT_ID, "id": None}),
            refused(HTTPStatus.BAD_REQUEST, INVALID_PARAMS, StartsWith("Validation error: ")),
            id="post-error-response-with-null-id",
        ),
        pytest.param(
            Case(headers=mirrored("tools/list", None), body=with_params(TOOLS_LIST, request_meta(MODERN))),
            admitted(MODERN, with_params(TOOLS_LIST, request_meta(MODERN))),
            id="post-modern-request-with-meta",
        ),
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=TOOLS_LIST),
            refused(
                HTTPStatus.BAD_REQUEST,
                INVALID_PARAMS,
                f"Invalid params: params._meta is missing {PROTOCOL_VERSION_KEY}, {CLIENT_CAPABILITIES_KEY}",
                request_id=7,
            ),
            id="post-modern-request-without-meta",
        ),
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=with_params(TOOLS_LIST, {"_meta": {PROTOCOL_VERSION_KEY: MODERN}})),
            refused(
                HTTPStatus.BAD_REQUEST,
                INVALID_PARAMS,
                f"Invalid params: params._meta is missing {CLIENT_CAPABILITIES_KEY}",
                request_id=7,
            ),
            id="post-modern-request-without-client-capabilities",
        ),
        pytest.param(
            Case(body=with_params(TOOLS_LIST, {"_meta": {PROTOCOL_VERSION_KEY: "2025-11-25"}})),
            refused(
                HTTPStatus.BAD_REQUEST,
                INVALID_PARAMS,
                f"Invalid params: params._meta is missing {CLIENT_CAPABILITIES_KEY}",
                request_id=7,
            ),
            id="post-meta-version-requires-client-capabilities",
        ),
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=with_params(TOOLS_LIST, request_meta("2025-11-25"))),
            refused(HTTPStatus.BAD_REQUEST, HEADER_MISMATCH, HEADER_MISMATCH_MESSAGE, request_id=7),
            id="post-meta-version-differs-from-header",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=with_params(TOOLS_LIST, request_meta(MODERN))),
            refused(HTTPStatus.BAD_REQUEST, HEADER_MISMATCH, HEADER_MISMATCH_MESSAGE, request_id=7),
            id="post-meta-version-without-header-is-not-served-at-2025-03-26",
        ),
        pytest.param(
            Case(body=with_params(TOOLS_LIST, request_meta(MODERN))),
            refused(HTTPStatus.BAD_REQUEST, HEADER_MISMATCH, HEADER_MISMATCH_MESSAGE, request_id=7),
            id="post-legacy-header-modern-meta-version",
        ),
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=with_params(TOOLS_LIST, request_meta(True))),
            refused(HTTPStatus.BAD_REQUEST, HEADER_MISMATCH, HEADER_MISMATCH_MESSAGE, request_id=7),
            id="post-meta-version-not-a-string",
        ),
        pytest.param(
            Case(headers=rpc_headers("2099-01-01"), body=with_params(TOOLS_LIST, request_meta("2099-01-01"))),
            unsupported_version(request_id=7),
            id="post-version-checked-before-meta",
        ),
        *[
            pytest.param(
                Case(headers=mirrored("tools/list", None), body=with_params(TOOLS_LIST, log_level_meta(MODERN, level))),
                admitted(MODERN, with_params(TOOLS_LIST, log_level_meta(MODERN, level))),
                id=f"post-modern-request-with-log-level-{level}",
            )
            for level in LOG_LEVELS
        ],
        # 2026-07-28, Logging, Error Handling: a level that is not a recognized log level "SHOULD" get -32602
        *[
            pytest.param(
                Case(headers=rpc_headers(MODERN), body=with_params(TOOLS_LIST, log_level_meta(MODERN, level))),
                refused(HTTPStatus.BAD_REQUEST, INVALID_PARAMS, INVALID_LOG_LEVEL_MESSAGE, request_id=7),
                id=f"post-modern-request-with-invalid-log-level-{name}",
            )
            for name, level in [
                ("unknown", "verbose"),
                ("upper-case", "INFO"),
                ("number", 5),
                ("null", None),
                ("list", ["info"]),
                ("object", {"level": "info"}),
            ]
        ],
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=with_params(TOOLS_LIST, log_level_meta("2025-11-25", "verbose"))),
            refused(HTTPStatus.BAD_REQUEST, HEADER_MISMATCH, HEADER_MISMATCH_MESSAGE, request_id=7),
            id="post-meta-version-checked-before-log-level",
        ),
        pytest.param(
            Case(body=with_params(TOOLS_LIST, {"_meta": {LOG_LEVEL_KEY: "verbose"}})),
            admitted("2025-11-25", with_params(TOOLS_LIST, {"_meta": {LOG_LEVEL_KEY: "verbose"}})),
            id="post-legacy-request-log-level-not-checked",
        ),
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=INITIALIZED),
            admitted(MODERN, INITIALIZED),
            id="post-notification-has-no-meta-check",
        ),
        # 2026-07-28, Streamable HTTP, Standard Request Headers and Server Validation
        pytest.param(
            Case(headers=mirrored(), body=TOOLS_CALL),
            admitted(MODERN, TOOLS_CALL),
            id="post-headers-match-the-body",
        ),
        pytest.param(
            Case(
                headers=mirrored("resources/read", NOTES),
                body=RESOURCES_READ,
            ),
            admitted(
                MODERN,
                RESOURCES_READ,
            ),
            id="post-resources-read-name-is-the-uri",
        ),
        pytest.param(
            Case(headers=mirrored("prompts/get", WEATHER), body=PROMPTS_GET),
            admitted(MODERN, PROMPTS_GET),
            id="post-prompts-get-name",
        ),
        pytest.param(
            Case(headers=mirrored("prompts/get", "get_time"), body=PROMPTS_GET),
            header_mismatch(name_differs("name")),
            id="post-prompts-get-mcp-name-differs",
        ),
        pytest.param(
            Case(headers=[(k.lower(), v) for k, v in mirrored()], body=TOOLS_CALL),
            admitted(MODERN, TOOLS_CALL),
            id="post-header-names-are-case-insensitive",
        ),
        pytest.param(
            Case(headers=mirrored(method=None), body=TOOLS_CALL),
            header_mismatch(METHOD_MISSING),
            id="post-mcp-method-missing",
        ),
        pytest.param(
            Case(headers=mirrored(method=None, name=None), body=with_params(TOOLS_LIST, request_meta(MODERN))),
            header_mismatch(METHOD_MISSING),
            id="post-mcp-method-missing-on-a-method-without-name",
        ),
        pytest.param(
            Case(headers=mirrored("tools/list"), body=TOOLS_CALL),
            header_mismatch(METHOD_DIFFERS),
            id="post-mcp-method-differs",
        ),
        pytest.param(
            Case(headers=mirrored("Tools/Call"), body=TOOLS_CALL),
            header_mismatch(METHOD_DIFFERS),
            id="post-mcp-method-differs-in-case",
        ),
        pytest.param(
            Case(headers=mirrored(""), body=TOOLS_CALL),
            header_mismatch(METHOD_DIFFERS),
            id="post-mcp-method-empty",
        ),
        pytest.param(
            Case(headers=mirrored(encoded("tools/call")), body=TOOLS_CALL),
            header_mismatch(METHOD_DIFFERS),
            id="post-mcp-method-is-not-decoded",
        ),
        pytest.param(
            Case(headers=[*mirrored(), ("Mcp-Method", "tools/call")], body=TOOLS_CALL),
            header_mismatch(METHOD_REPEATED),
            id="post-mcp-method-repeated",
        ),
        pytest.param(
            Case(headers=mirrored("tools/caŀl"), body={**TOOLS_CALL, "method": "tools/caŀl"}),
            header_mismatch(METHOD_INVALID),
            id="post-mcp-method-not-ascii",
        ),
        pytest.param(
            Case(headers=mirrored(name=None), body=TOOLS_CALL),
            header_mismatch(NAME_MISSING),
            id="post-mcp-name-missing",
        ),
        pytest.param(
            Case(headers=mirrored(name="get_time"), body=TOOLS_CALL),
            header_mismatch(name_differs("name")),
            id="post-mcp-name-differs",
        ),
        pytest.param(
            Case(headers=mirrored(name="Get_Weather"), body=TOOLS_CALL),
            header_mismatch(name_differs("name")),
            id="post-mcp-name-differs-in-case",
        ),
        pytest.param(
            Case(
                headers=mirrored("resources/read", "file:///other.txt"),
                body=RESOURCES_READ,
            ),
            header_mismatch(name_differs("uri")),
            id="post-mcp-name-differs-from-the-uri",
        ),
        pytest.param(
            Case(
                headers=mirrored("resources/read", WEATHER),
                body=with_params(RESOURCES_READ, {"name": WEATHER, **request_meta(MODERN)}),
            ),
            admitted(
                MODERN,
                with_params(RESOURCES_READ, {"name": WEATHER, **request_meta(MODERN)}),
            ),
            id="post-resources-read-without-uri-is-left-to-the-method",
        ),
        pytest.param(
            Case(headers=[*mirrored(), ("Mcp-Name", WEATHER)], body=TOOLS_CALL),
            header_mismatch(NAME_REPEATED),
            id="post-mcp-name-repeated",
        ),
        pytest.param(
            Case(
                headers=mirrored(name="погода"),
                body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "погода"}),
            ),
            header_mismatch(NAME_INVALID),
            id="post-mcp-name-not-ascii",
        ),
        pytest.param(
            Case(
                headers=mirrored(name="get\x7fweather"),
                body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "get\x7fweather"}),
            ),
            header_mismatch(NAME_INVALID),
            id="post-mcp-name-control-character",
        ),
        pytest.param(
            Case(
                headers=mirrored(name=encoded("погода")),
                body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "погода"}),
            ),
            admitted(MODERN, with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "погода"})),
            id="post-mcp-name-base64",
        ),
        pytest.param(
            Case(headers=mirrored(name=encoded(WEATHER)), body=TOOLS_CALL),
            admitted(MODERN, TOOLS_CALL),
            id="post-mcp-name-base64-of-plain-ascii",
        ),
        pytest.param(
            Case(
                headers=mirrored(name=encoded("=?base64?literal?=")),
                body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "=?base64?literal?="}),
            ),
            admitted(MODERN, with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "=?base64?literal?="})),
            id="post-mcp-name-base64-of-the-sentinel",
        ),
        pytest.param(
            Case(
                headers=mirrored(name="=?base64?literal?="),
                body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "=?base64?literal?="}),
            ),
            header_mismatch(NAME_NOT_BASE64),
            id="post-mcp-name-plain-sentinel",
        ),
        pytest.param(
            Case(headers=mirrored(name="=?base64??="), body=TOOLS_CALL),
            header_mismatch(name_differs("name")),
            id="post-mcp-name-base64-of-the-empty-string",
        ),
        pytest.param(
            Case(headers=mirrored(name=encoded("get_time")), body=TOOLS_CALL),
            header_mismatch(name_differs("name")),
            id="post-mcp-name-base64-differs",
        ),
        pytest.param(
            Case(headers=mirrored(name=encoded(WEATHER).replace("base64", "BASE64")), body=TOOLS_CALL),
            header_mismatch(name_differs("name")),
            id="post-mcp-name-sentinel-is-case-sensitive",
        ),
        *[
            pytest.param(
                Case(headers=mirrored(name=value), body=TOOLS_CALL),
                header_mismatch(NAME_NOT_BASE64),
                id=f"post-mcp-name-base64-{case_id}",
            )
            for case_id, value in [
                # Without strict decoding the "-" is dropped and the rest decodes to get_weather
                ("not-in-the-alphabet", "=?base64?Z2V0-X3dlYXRoZXI=?="),
                ("bad-padding", "=?base64?Z2V0X3dlYXRoZXI?="),
                ("not-utf-8", "=?base64?/w==?="),
                ("overlapping-markers", "=?base64?="),
            ]
        ],
        pytest.param(
            Case(
                headers=mirrored(name="=?base64?Z2V0X3dlYXRoZXI="),
                body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "=?base64?Z2V0X3dlYXRoZXI="}),
            ),
            admitted(MODERN, with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "=?base64?Z2V0X3dlYXRoZXI="})),
            id="post-mcp-name-without-the-suffix-marker-is-plain",
        ),
        pytest.param(
            Case(
                headers=mirrored(name="get\tweather"),
                body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "get\tweather"}),
            ),
            admitted(MODERN, with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "get\tweather"})),
            # RFC 9110 field values allow a tab, which 2026-07-28, Value Encoding names among the allowed characters
            id="post-mcp-name-inner-tab-is-plain",
        ),
        pytest.param(
            # Space and "~" are the first and the last of the printable ASCII characters, all allowed by Value Encoding
            Case(
                headers=mirrored(name="get weather~"),
                body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "get weather~"}),
            ),
            admitted(MODERN, with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": "get weather~"})),
            id="post-mcp-name-with-a-space-and-a-tilde-is-plain",
        ),
        pytest.param(
            Case(headers=mirrored(name=WEATHER), body={**TOOLS_CALL, "params": request_meta(MODERN)}),
            admitted(MODERN, {**TOOLS_CALL, "params": request_meta(MODERN)}),
            id="post-without-name-is-left-to-the-method",
        ),
        pytest.param(
            Case(headers=mirrored(), body=with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": 5})),
            admitted(MODERN, with_params(TOOLS_CALL, {**TOOLS_CALL["params"], "name": 5})),
            id="post-name-not-a-string-is-left-to-the-method",
        ),
        pytest.param(
            Case(headers=mirrored("tools/list", "anything"), body=with_params(TOOLS_LIST, request_meta(MODERN))),
            admitted(MODERN, with_params(TOOLS_LIST, request_meta(MODERN))),
            id="post-mcp-name-ignored-where-not-required",
        ),
        pytest.param(
            Case(
                headers=mirrored("tools/list", "get_time"), body={"jsonrpc": "2.0", "method": "notifications/cancelled"}
            ),
            admitted(MODERN, {"jsonrpc": "2.0", "method": "notifications/cancelled"}),
            id="post-notification-headers-are-not-checked",
        ),
        pytest.param(
            Case(headers=rpc_headers("2025-11-25"), body={**TOOLS_CALL, "params": {"name": WEATHER}}),
            admitted("2025-11-25", {**TOOLS_CALL, "params": {"name": WEATHER}}),
            id="post-legacy-request-needs-no-mcp-method",
        ),
        pytest.param(
            Case(headers=mirrored(name=None), body=with_params(TOOLS_CALL, {"name": WEATHER})),
            refused(
                HTTPStatus.BAD_REQUEST,
                INVALID_PARAMS,
                f"Invalid params: params._meta is missing {PROTOCOL_VERSION_KEY}, {CLIENT_CAPABILITIES_KEY}",
                request_id=7,
            ),
            id="post-meta-checked-before-headers",
        ),
        # 2025-03-26, Streamable HTTP, Sending Messages to the Server, item 3: the body may be "An array batching one
        # or more requests and/or notifications" or "An array batching one or more responses". Later revisions
        # require "a single JSON-RPC request, notification, or response"
        *[
            pytest.param(
                Case(headers=rpc_headers(version), body=[TOOLS_LIST, INITIALIZED, {**TOOLS_LIST, "id": "b"}]),
                admitted_batch("2025-03-26", TOOLS_LIST, {**TOOLS_LIST, "id": "b"}),
                id=f"post-batch-served-at-2025-03-26-{version}",
            )
            for version in [None, "2025-03-26"]
        ],
        *[
            pytest.param(
                Case(headers=rpc_headers(version), body=[TOOLS_LIST]),
                refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, BATCH_NOT_SERVED),
                id=f"post-batch-not-served-at-{version}",
            )
            for version in ["2025-06-18", "2025-11-25", MODERN]
        ],
        pytest.param(
            Case(headers=rpc_headers("2099-01-01"), body=[TOOLS_LIST]),
            unsupported_version(),
            id="post-batch-unsupported-version-has-no-id",
        ),
        pytest.param(
            Case(headers=[*rpc_headers("2025-03-26").items(), ("MCP-Protocol-Version", MODERN)], body=[TOOLS_LIST]),
            refused(
                HTTPStatus.BAD_REQUEST,
                UNSUPPORTED_PROTOCOL_VERSION,
                "Bad Request: MCP-Protocol-Version header is repeated",
                data={"supported": SUPPORTED_PROTOCOL_VERSIONS, "requested": f"2025-03-26, {MODERN}"},
            ),
            id="post-batch-protocol-version-repeated-has-no-id",
        ),
        # JSON-RPC 2.0, Batch: an empty array gets "a single Response object" with an Invalid Request error
        pytest.param(
            Case(headers=rpc_headers(None), body=[]),
            refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, BATCH_EMPTY),
            id="post-batch-empty",
        ),
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=[]),
            refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, BATCH_NOT_SERVED),
            id="post-batch-version-checked-before-empty",
        ),
        *[
            pytest.param(
                Case(headers=rpc_headers(None), body=[other, CLIENT_RESPONSE]),
                refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, BATCH_MIXED),
                id=f"post-batch-mixes-a-response-with-a-{name}",
            )
            for name, other in [("request", TOOLS_LIST), ("notification", INITIALIZED)]
        ],
        pytest.param(
            Case(
                headers=rpc_headers(None), body=[INITIALIZED, {"jsonrpc": "2.0", "method": "notifications/cancelled"}]
            ),
            admitted_batch("2025-03-26"),
            id="post-batch-of-notifications-has-no-request",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=[CLIENT_RESPONSE, CLIENT_ERROR_WITHOUT_ID]),
            admitted_batch("2025-03-26"),
            id="post-batch-of-responses-has-no-request",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=[{**TOOLS_LIST, "id": True}, TOOLS_LIST, {**TOOLS_LIST, "id": None}]),
            admitted_batch(
                "2025-03-26",
                element_error(INVALID_REQUEST, INVALID_REQUEST_ID_MESSAGE),
                TOOLS_LIST,
                element_error(INVALID_REQUEST, INVALID_REQUEST_ID_MESSAGE),
            ),
            id="post-batch-element-with-invalid-id-gets-its-own-error",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=[1, {"jsonrpc": "2.0", "id": 7}, TOOLS_LIST]),
            admitted_batch(
                "2025-03-26",
                element_error(INVALID_REQUEST, NOT_A_MESSAGE),
                element_error(INVALID_REQUEST, NOT_A_MESSAGE),
                TOOLS_LIST,
            ),
            id="post-batch-element-not-a-message-gets-its-own-error",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=[1, CLIENT_RESPONSE]),
            admitted_batch("2025-03-26", element_error(INVALID_REQUEST, NOT_A_MESSAGE)),
            id="post-batch-invalid-element-is-answered-beside-a-response",
        ),
        # JSON-RPC 2.0, Request object: jsonrpc "MUST be exactly "2.0"", and params, if present, "MUST be" a structured
        # value. 2025-03-26, Basic, Responses: "a response MUST NOT set both" result and error. Checked on the element
        # as sent, before the message models fill in a default
        *[
            pytest.param(
                Case(headers=rpc_headers(None), body=[element, {**TOOLS_LIST, "id": "b"}]),
                admitted_batch("2025-03-26", element_error(INVALID_REQUEST, NOT_A_MESSAGE), {**TOOLS_LIST, "id": "b"}),
                id=f"post-batch-element-{name}-gets-its-own-error",
            )
            for name, element in [
                ("without-jsonrpc", {key: value for key, value in TOOLS_LIST.items() if key != "jsonrpc"}),
                ("with-jsonrpc-1-0", {**TOOLS_LIST, "jsonrpc": "1.0"}),
                ("with-jsonrpc-a-number", {**TOOLS_LIST, "jsonrpc": 2.0}),
                ("with-params-null", {**TOOLS_LIST, "params": None}),
                ("notification-without-jsonrpc", {"method": "notifications/initialized"}),
                ("with-result-and-error", {**CLIENT_RESPONSE, "error": {"code": PARSE_ERROR, "message": "oops"}}),
                ("response-without-jsonrpc", {"id": 3, "result": {}}),
                # A request or a response, not both: it would count as a response and refuse the batch as mixed,
                # or run as a request carrying a result
                ("with-method-and-error", {**TOOLS_LIST, "error": {"code": PARSE_ERROR, "message": "oops"}}),
                ("with-method-and-result", {**TOOLS_LIST, "result": {}}),
            ]
        ],
        pytest.param(
            Case(headers=rpc_headers(None), body=[{"id": 3, "result": {}}, CLIENT_RESPONSE]),
            admitted_batch("2025-03-26", element_error(INVALID_REQUEST, NOT_A_MESSAGE)),
            id="post-batch-response-without-jsonrpc-is-not-a-response",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=[{**TOOLS_LIST, "id": n} for n in range(100)]),
            admitted_batch("2025-03-26", *[{**TOOLS_LIST, "id": n} for n in range(100)]),
            id="post-batch-of-100-elements",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=[INITIALIZED] * 101),
            refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, BATCH_TOO_LARGE),
            id="post-batch-over-100-elements",
        ),
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=[INITIALIZED] * 101),
            refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, BATCH_NOT_SERVED),
            id="post-batch-served-checked-before-size",
        ),
        # 2025-03-26, Lifecycle, Initialization: "The initialize request MUST NOT be part of a JSON-RPC batch"
        pytest.param(
            Case(headers=rpc_headers(None), body=[INITIALIZE, TOOLS_LIST]),
            admitted_batch("2025-03-26", element_error(INVALID_REQUEST, INITIALIZE_IN_BATCH, request_id=1), TOOLS_LIST),
            id="post-batch-initialize-gets-its-own-error",
        ),
        pytest.param(
            Case(headers=rpc_headers(None), body=[with_params(TOOLS_LIST, request_meta(MODERN)), INITIALIZED]),
            admitted_batch("2025-03-26", element_error(HEADER_MISMATCH, HEADER_MISMATCH_MESSAGE, request_id=7)),
            id="post-batch-element-refused-by-meta-gets-its-own-error",
        ),
    ],
)
async def test_admit(case: Case, decision: Admitted | AdmittedBatch | Refused) -> None:
    assert await admit(build_request(case), case.supported_versions) == decision


async def test_request_id_is_checked_whatever_python_s_integer_digit_limit() -> None:
    # json.loads raises ValueError on an integer literal longer than this limit, which pydantic's parser reads
    previous_limit = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(640)
    try:
        body = b'{"jsonrpc":"2.0","method":"tools/list","id":null,"params":{"n":1' + b"0" * 1000 + b"}}"
        decision = await admit(build_request(Case(body=body)), SUPPORTED_PROTOCOL_VERSIONS)
    finally:
        sys.set_int_max_str_digits(previous_limit)

    assert decision == refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, INVALID_REQUEST_ID_MESSAGE)


async def test_refusal_before_parse_is_a_json_rpc_error() -> None:
    async with TestClient(TestServer(build_mcp_app(AiohttpMCP(), path=PATH))) as http:
        response = await http.post(
            PATH, json=TOOLS_LIST, headers={**rpc_headers("2025-11-25"), "Accept": "application/json"}
        )
        body = await response.json()

    assert (response.status, response.content_type, body) == (
        HTTPStatus.NOT_ACCEPTABLE,
        "application/json",
        {"jsonrpc": "2.0", "error": {"code": INVALID_REQUEST, "message": NOT_ACCEPTABLE_POST}},
    )


async def test_refusal_after_parse_carries_the_request_id() -> None:
    async with TestClient(TestServer(build_mcp_app(AiohttpMCP(), path=PATH))) as http:
        response = await http.post(
            PATH, json=with_params(TOOLS_LIST, request_meta("2025-11-25")), headers=rpc_headers(None)
        )
        body = await response.json()

    assert (response.status, body) == (
        HTTPStatus.BAD_REQUEST,
        {"jsonrpc": "2.0", "id": 7, "error": {"code": HEADER_MISMATCH, "message": HEADER_MISMATCH_MESSAGE}},
    )


async def test_header_bytes_that_are_not_ascii_are_refused() -> None:
    """aiohttp's parser passes a header byte over 0x7F on to admission, which refuses it: 2026-07-28, Streamable
    HTTP, Server Validation lists "A header value contains invalid characters"."""
    body = json.dumps(TOOLS_CALL).encode()
    head = "".join(f"{name}: {value}\r\n" for name, value in mirrored(name=None))
    async with TestServer(build_mcp_app(AiohttpMCP(), path=PATH)) as server:
        reader, writer = await asyncio.open_connection(server.host, server.port)
        writer.write(
            f"POST {PATH} HTTP/1.1\r\nHost: {server.host}\r\nConnection: close\r\n{head}".encode()
            + b"Mcp-Name: get_weather\xff\r\n"
            + f"Content-Length: {len(body)}\r\n\r\n".encode()
            + body
        )
        response = await reader.read()
        writer.close()
        await writer.wait_closed()

    status_line, _, rest = response.partition(b"\r\n")
    assert (status_line, json.loads(rest.partition(b"\r\n\r\n")[2])) == (
        b"HTTP/1.1 400 Bad Request",
        {"jsonrpc": "2.0", "id": 7, "error": {"code": HEADER_MISMATCH, "message": NAME_INVALID}},
    )


async def test_batch_over_the_cap_is_refused_before_any_element_is_read() -> None:
    """The cap bounds the work one POST costs: a larger array is refused before a message model is built."""
    body = [{**TOOLS_LIST, "id": n} for n in range(101)]
    with mock.patch.object(JSONRPCMessage, "model_validate", wraps=JSONRPCMessage.model_validate) as model_validate:
        decision = await admit(build_request(Case(headers=rpc_headers(None), body=body)), SUPPORTED_PROTOCOL_VERSIONS)

    assert (decision, model_validate.call_count) == (
        refused(HTTPStatus.BAD_REQUEST, INVALID_REQUEST, BATCH_TOO_LARGE),
        0,
    )
