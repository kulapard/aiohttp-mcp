"""Request admission (issue #154): which requests the server serves, and at which version.

One row per admission rule. Each row builds a real ``web.Request`` and checks the
decision ``admit`` returns for it. The HTTP tests at the end check how the transport
answers a refusal, and that admission runs before the session check. The terms
follow GLOSSARY.md.
"""

import asyncio
import json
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
    MCP_PROTOCOL_VERSION_HEADER,
    PARSE_ERROR,
    SUPPORTED_PROTOCOL_VERSIONS,
    UNSUPPORTED_PROTOCOL_VERSION,
    ErrorData,
    JSONRPCMessage,
)
from aiohttp_mcp.protocol.typedefs import RequestId
from aiohttp_mcp.streamable_http import StreamableHTTPServerTransport

from .utils import PATH, initialize_session, request_meta, rpc_headers

MODERN = "2026-07-28"
PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
HEADER_MISMATCH_MESSAGE = "Bad Request: MCP-Protocol-Version header does not match the params._meta protocol version"
TOOLS_LIST = {"jsonrpc": "2.0", "id": 7, "method": "tools/list"}
INITIALIZED = {"jsonrpc": "2.0", "method": "notifications/initialized"}
# A client's answer to a server request: a response, or an error that could not read that request's id
CLIENT_RESPONSE = {"jsonrpc": "2.0", "id": 3, "result": {}}
CLIENT_ERROR_WITHOUT_ID = {"jsonrpc": "2.0", "error": {"code": PARSE_ERROR, "message": "Parse error"}}
INITIALIZE = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}},
}
NOT_ACCEPTABLE_POST = "Not Acceptable: Client must accept both application/json and text/event-stream"


@dataclass(frozen=True, kw_only=True)
class Case:
    """An HTTP request to admit; ``body`` is sent as JSON unless it is bytes."""

    method: str = "POST"
    headers: dict[str, str] = field(default_factory=lambda: rpc_headers("2025-11-25"))
    body: Any = None
    supported_versions: list[str] = field(default_factory=lambda: SUPPORTED_PROTOCOL_VERSIONS)


def build_request(case: Case) -> web.Request:
    body = case.body if isinstance(case.body, bytes) else b"" if case.body is None else json.dumps(case.body).encode()
    payload = StreamReader(mock.Mock(), 2**16, loop=asyncio.get_running_loop())
    payload.feed_data(body)
    payload.feed_eof()
    # aiohttp refuses bodies over client_max_size itself: raise it so admission sees the oversized ones
    return make_mocked_request(case.method, PATH, headers=case.headers, payload=payload, client_max_size=2**24)


def get_headers(protocol_version: str | None) -> dict[str, str]:
    headers = {"Accept": "text/event-stream"}
    if protocol_version is not None:
        headers[MCP_PROTOCOL_VERSION_HEADER] = protocol_version
    return headers


def with_params(message: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    return {**message, "params": params}


def admitted(served_version: str, body: dict[str, Any] | None = None) -> Admitted:
    message = None if body is None else JSONRPCMessage.model_validate(body)
    return Admitted(served_version=served_version, message=message)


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
        pytest.param(
            Case(headers=rpc_headers(MODERN), body=INITIALIZED),
            admitted(MODERN, INITIALIZED),
            id="post-notification-has-no-meta-check",
        ),
        pytest.param(
            Case(method="GET", headers=get_headers("2025-11-25")),
            admitted("2025-11-25"),
            id="get-served-at-header-version",
        ),
        pytest.param(
            Case(method="GET", headers=get_headers(None)),
            admitted("2025-03-26"),
            id="get-without-header-served-at-2025-03-26",
        ),
        pytest.param(
            Case(method="GET", headers={**get_headers("2025-11-25"), "Accept": "application/json"}),
            refused(HTTPStatus.NOT_ACCEPTABLE, INVALID_REQUEST, "Not Acceptable: Client must accept text/event-stream"),
            id="get-not-accepting-sse",
        ),
        pytest.param(
            Case(method="GET", headers=get_headers("2099-01-01")),
            unsupported_version(),
            id="get-unsupported-version",
        ),
        pytest.param(
            Case(method="DELETE", headers={MCP_PROTOCOL_VERSION_HEADER: "2025-11-25"}),
            admitted("2025-11-25"),
            id="delete-served-at-header-version-whatever-it-accepts",
        ),
        pytest.param(
            Case(method="DELETE", headers={MCP_PROTOCOL_VERSION_HEADER: "2099-01-01"}),
            unsupported_version(),
            id="delete-unsupported-version",
        ),
    ],
)
async def test_admit(case: Case, decision: Admitted | Refused) -> None:
    assert await admit(build_request(case), case.supported_versions) == decision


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


async def test_admission_refuses_before_the_session_check() -> None:
    """A stateful request without a session ID and with a refused _meta gets the admission refusal."""
    async with TestClient(TestServer(build_mcp_app(AiohttpMCP(), path=PATH, stateless=False))) as http:
        response = await http.post(
            PATH, json=with_params(TOOLS_LIST, request_meta("2025-11-25")), headers=rpc_headers(None)
        )
        body = await response.json()

    assert (response.status, body) == (
        HTTPStatus.BAD_REQUEST,
        {"jsonrpc": "2.0", "id": 7, "error": {"code": HEADER_MISMATCH, "message": HEADER_MISMATCH_MESSAGE}},
    )


async def test_refusal_in_a_live_session_carries_its_session_id() -> None:
    async with TestClient(TestServer(build_mcp_app(AiohttpMCP(), path=PATH, stateless=False))) as http:
        session_id = await initialize_session(http, "2025-11-25")
        response = await http.post(
            PATH,
            json=with_params(TOOLS_LIST, {"_meta": {PROTOCOL_VERSION_KEY: "2025-11-25"}}),
            headers=rpc_headers("2025-11-25", session_id),
        )
        body = await response.json()

    assert (response.status, body["error"]["code"], response.headers.get("mcp-session-id")) == (
        HTTPStatus.BAD_REQUEST,
        INVALID_PARAMS,
        session_id,
    )


@pytest.mark.parametrize(
    ("protocol_version", "status", "code"),
    [
        pytest.param("2025-11-25", HTTPStatus.NOT_FOUND, INVALID_REQUEST, id="admitted-then-session-check"),
        pytest.param("2099-01-01", HTTPStatus.BAD_REQUEST, UNSUPPORTED_PROTOCOL_VERSION, id="refused-by-admission"),
    ],
)
async def test_initialize_with_another_sessions_id(protocol_version: str, status: HTTPStatus, code: int) -> None:
    """On a transport driven directly: through the session manager, a known ID reaches only its own transport."""
    transport = StreamableHTTPServerTransport(
        mcp_session_id="session-a", supported_versions=SUPPORTED_PROTOCOL_VERSIONS
    )
    request = build_request(Case(headers=rpc_headers(protocol_version, "session-b"), body=INITIALIZE))

    async with transport.connect():
        response = await transport.handle_request(request)

    assert isinstance(response, web.Response)
    assert response.text is not None
    assert (response.status, json.loads(response.text)["error"]["code"]) == (status, code)
