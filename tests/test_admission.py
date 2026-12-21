"""Request admission (issue #154): which requests the server serves, and at which version.

One row per admission rule. Each row builds a real POST ``web.Request`` and checks
the decision ``admit`` returns for it. The HTTP tests at the end check how the
transport answers a refusal. The terms follow GLOSSARY.md.
"""

import asyncio
import json
import sys
from dataclasses import dataclass, field
from http import HTTPStatus
from typing import Any
from unittest import mock

import pytest
from aiohttp import web
from aiohttp.streams import StreamReader
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request

from aiohttp_mcp import AiohttpMCP, build_mcp_app
from aiohttp_mcp.admission import Admitted, Refused, admit
from aiohttp_mcp.protocol.models import (
    HANDSHAKE_PROTOCOL_VERSIONS,
    HEADER_MISMATCH,
    INVALID_PARAMS,
    INVALID_REQUEST,
    PARSE_ERROR,
    SUPPORTED_PROTOCOL_VERSIONS,
    UNSUPPORTED_PROTOCOL_VERSION,
    ErrorData,
    JSONRPCMessage,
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


@dataclass(frozen=True, kw_only=True)
class Case:
    """A POST request to admit; ``body`` is sent as JSON unless it is bytes."""

    headers: dict[str, str] = field(default_factory=lambda: rpc_headers("2025-11-25"))
    body: Any = None
    supported_versions: list[str] = field(default_factory=lambda: SUPPORTED_PROTOCOL_VERSIONS)


def build_request(case: Case) -> web.Request:
    body = case.body if isinstance(case.body, bytes) else b"" if case.body is None else json.dumps(case.body).encode()
    payload = StreamReader(mock.Mock(), 2**16, loop=asyncio.get_running_loop())
    payload.feed_data(body)
    payload.feed_eof()
    # aiohttp refuses bodies over client_max_size itself: raise it so admission sees the oversized ones
    return make_mocked_request("POST", PATH, headers=case.headers, payload=payload, client_max_size=2**24)


def with_params(message: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    return {**message, "params": params}


def log_level_meta(protocol_version: str, level: Any) -> dict[str, Any]:
    """The params of a 2026-07-28 request that asks for log messages at ``level``."""
    meta = request_meta(protocol_version)["_meta"]
    return {"_meta": {**meta, LOG_LEVEL_KEY: level}}


def admitted(served_version: str, body: dict[str, Any]) -> Admitted:
    return Admitted(served_version=served_version, message=JSONRPCMessage.model_validate(body))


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
            Case(headers={**rpc_headers("2025-11-25"), "Content-Type": "text/plain"}, body=TOOLS_LIST),
            refused(
                HTTPStatus.UNSUPPORTED_MEDIA_TYPE,
                INVALID_REQUEST,
                "Unsupported Media Type: Content-Type must be application/json",
            ),
            id="post-not-json",
        ),
        pytest.param(
            Case(body=b" " * (4 * 1024 * 1024 + 1)),
            refused(
                HTTPStatus.REQUEST_ENTITY_TOO_LARGE, INVALID_REQUEST, "Payload Too Large: Message exceeds maximum size"
            ),
            id="post-over-4-mib",
        ),
        pytest.param(
            Case(body=b"{not json"),
            refused(HTTPStatus.BAD_REQUEST, PARSE_ERROR, StartsWith("Parse error: ")),
            id="post-not-json-text",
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
            Case(headers=rpc_headers("2026-07-28"), body=TOOLS_LIST, supported_versions=HANDSHAKE_PROTOCOL_VERSIONS),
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
            Case(headers=rpc_headers(MODERN), body=with_params(TOOLS_LIST, request_meta(MODERN))),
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
                Case(headers=rpc_headers(MODERN), body=with_params(TOOLS_LIST, log_level_meta(MODERN, level))),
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
    ],
)
async def test_admit(case: Case, decision: Admitted | Refused) -> None:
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
