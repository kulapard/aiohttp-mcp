"""MCP 2026-07-28 requests without the initialize handshake, over HTTP (issues #93, #94).

A 2026-07-28 request carries its protocol version and client capabilities in
``params["_meta"]``, and the version must equal the MCP-Protocol-Version
header. A rejection is HTTP 400 in both response modes, and each result
carries ``resultType`` (issue #95) and the server's ``serverInfo`` in its
``_meta``. ``server/discover`` replaces ``initialize`` for these clients.
"""

import asyncio
import json
from http import HTTPStatus
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from aiohttp_mcp import AiohttpMCP, build_mcp_app, get_current_context
from aiohttp_mcp.protocol.models import GetPromptResult, PromptMessage, TextContent

from .utils import PATH, initialize_session, request_meta, rpc_headers, rpc_params

MODERN = "2026-07-28"
PROTOCOL_VERSION_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_KEY = "io.modelcontextprotocol/clientCapabilities"
SERVER_INFO_META: dict[str, Any] = {"io.modelcontextprotocol/serverInfo": {"name": "test-server", "version": "1.0.0"}}
HEADER_MISMATCH_ERROR = {
    "code": -32020,
    "message": "Bad Request: MCP-Protocol-Version header does not match the params._meta protocol version",
}

STATEFUL_REFUSAL = {
    "code": -32022,
    "message": (
        "Bad Request: Unsupported protocol version: 2026-07-28. Supported versions: 2025-11-25, 2025-06-18, 2025-03-26"
    ),
    "data": {"supported": ["2025-11-25", "2025-06-18", "2025-03-26"], "requested": "2026-07-28"},
}


def build_app(*, stateless: bool, json_response: bool, instructions: str | None = None) -> web.Application:
    mcp = AiohttpMCP(name="test-server", instructions=instructions)

    @mcp.tool()
    async def echo(message: str) -> str:
        """Echo a message"""
        return message

    @mcp.tool()
    async def served_version() -> str:
        """Report the protocol version this request is served at"""
        return str(get_current_context().protocol_version)

    @mcp.resource("static://greeting")
    async def greeting() -> str:
        """A resource a client can read"""
        return "hello"

    @mcp.resource("nested://resource")
    async def nested() -> str:
        """A resource that reads another, unknown resource"""
        return str(await get_current_context().read_resource("missing://inner"))

    @mcp.prompt()
    async def tagged() -> GetPromptResult:
        """A prompt whose result carries its own _meta"""
        return GetPromptResult(
            messages=[PromptMessage(role="user", content=TextContent(type="text", text="hi"))],
            _meta={"tag": "x"},
        )

    return build_mcp_app(mcp, path=PATH, stateless=stateless, json_response=json_response)


def text_result(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": False}


def modern(result: dict[str, Any]) -> dict[str, Any]:
    """The result as 2026-07-28 serves it: with resultType and serverInfo in _meta."""
    return {**result, "resultType": "complete", "_meta": {**result.get("_meta", {}), **SERVER_INFO_META}}


CACHE_HINTS = {"ttlMs": 0, "cacheScope": "private"}


async def post(
    http: TestClient[Any, Any],
    method: str,
    params: dict[str, Any],
    protocol_version: str | None,
    session_id: str | None = None,
) -> tuple[int, dict[str, Any]]:
    response = await http.post(
        PATH,
        json={"jsonrpc": "2.0", "id": 7, "method": method, "params": params},
        headers=rpc_headers(protocol_version, session_id),
    )
    if response.content_type == "text/event-stream":
        data = [
            line.removeprefix("data:").strip()
            for line in (await response.text()).splitlines()
            if line.startswith("data:")
        ]
        body: dict[str, Any] = json.loads(data[-1])
    else:
        body = await response.json()
    return response.status, body


@pytest.mark.parametrize("json_response", [True, False])
@pytest.mark.parametrize(
    ("method", "params", "expected"),
    [
        pytest.param("ping", {}, modern({}), id="ping"),
        pytest.param(
            "tools/call",
            {"name": "echo", "arguments": {"message": "hi"}},
            modern(text_result("hi")),
            id="tools-call",
        ),
        pytest.param(
            "tools/call",
            {"name": "served_version", "arguments": {}},
            modern(text_result(MODERN)),
            id="served-version",
        ),
        pytest.param(
            "prompts/get",
            {"name": "tagged"},
            modern(
                {
                    "_meta": {"tag": "x"},
                    "messages": [{"role": "user", "content": {"type": "text", "text": "hi"}}],
                }
            ),
            id="result-meta-kept",
        ),
    ],
)
async def test_request_without_initialize_is_served(
    json_response: bool, method: str, params: dict[str, Any], expected: dict[str, Any]
) -> None:
    async with TestClient(TestServer(build_app(stateless=True, json_response=json_response))) as http:
        response = await post(http, method, {**params, **request_meta(MODERN)}, MODERN)

    assert response == (HTTPStatus.OK, {"jsonrpc": "2.0", "id": 7, "result": expected})


@pytest.mark.parametrize("json_response", [True, False])
@pytest.mark.parametrize(
    ("protocol_version", "params", "error"),
    [
        pytest.param(
            MODERN,
            {},
            {
                "code": -32602,
                "message": f"Invalid params: params._meta is missing {PROTOCOL_VERSION_KEY}, {CLIENT_CAPABILITIES_KEY}",
            },
            id="no-meta",
        ),
        pytest.param(
            MODERN,
            {"_meta": {PROTOCOL_VERSION_KEY: MODERN}},
            {"code": -32602, "message": f"Invalid params: params._meta is missing {CLIENT_CAPABILITIES_KEY}"},
            id="no-client-capabilities",
        ),
        pytest.param(
            "2025-11-25",
            {"_meta": {PROTOCOL_VERSION_KEY: "2025-11-25"}},
            {"code": -32602, "message": f"Invalid params: params._meta is missing {CLIENT_CAPABILITIES_KEY}"},
            id="meta-2025-no-client-capabilities",
        ),
        pytest.param("2025-11-25", request_meta(MODERN), HEADER_MISMATCH_ERROR, id="header-2025"),
        pytest.param(None, request_meta(MODERN), HEADER_MISMATCH_ERROR, id="no-header"),
        pytest.param(MODERN, request_meta("2025-11-25"), HEADER_MISMATCH_ERROR, id="meta-2025"),
        pytest.param(MODERN, request_meta(True), HEADER_MISMATCH_ERROR, id="non-string-version"),
        pytest.param(
            "2099-01-01",
            request_meta("2099-01-01"),
            {
                "code": -32022,
                "message": (
                    "Bad Request: Unsupported protocol version: 2099-01-01. "
                    "Supported versions: 2026-07-28, 2025-11-25, 2025-06-18, 2025-03-26"
                ),
                "data": {
                    "supported": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
                    "requested": "2099-01-01",
                },
            },
            id="unsupported-version",
        ),
    ],
)
async def test_invalid_request_is_rejected_with_400(
    json_response: bool, protocol_version: str | None, params: dict[str, Any], error: dict[str, Any]
) -> None:
    async with TestClient(TestServer(build_app(stateless=True, json_response=json_response))) as http:
        response = await post(http, "tools/list", params, protocol_version)

    assert response == (HTTPStatus.BAD_REQUEST, {"jsonrpc": "2.0", "id": 7, "error": error})


@pytest.mark.parametrize("json_response", [True, False])
async def test_stateful_mode_refuses_a_modern_request(json_response: bool) -> None:
    async with TestClient(TestServer(build_app(stateless=False, json_response=json_response))) as http:
        response = await http.post(
            PATH,
            json={"jsonrpc": "2.0", "id": 7, "method": "server/discover", "params": request_meta(MODERN)},
            headers=rpc_headers(MODERN),
        )
        body = await response.json()

    assert (response.status, body) == (HTTPStatus.BAD_REQUEST, {"jsonrpc": "2.0", "id": 7, "error": STATEFUL_REFUSAL})
    assert "mcp-session-id" not in response.headers


@pytest.mark.parametrize("http_method", ["POST", "GET", "DELETE"])
async def test_per_request_version_does_not_change_the_session(http_method: str) -> None:
    call = {"name": "served_version", "arguments": {}}

    async with TestClient(TestServer(build_app(stateless=False, json_response=True))) as http:
        session_id = await initialize_session(http, "2025-11-25")
        refusal = await http.request(
            http_method,
            PATH,
            json={"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": {**call, **request_meta(MODERN)}},
            headers=rpc_headers(MODERN, session_id),
        )
        refusal_body = await asyncio.wait_for(refusal.json(), 5)
        after_refusal = await post(http, "tools/call", call, "2025-11-25", session_id)
        legacy_meta = await post(http, "tools/call", {**call, **request_meta("2025-03-26")}, "2025-03-26", session_id)

    assert (refusal.status, refusal_body["error"]) == (HTTPStatus.BAD_REQUEST, STATEFUL_REFUSAL)
    assert "mcp-session-id" not in refusal.headers
    assert [after_refusal, legacy_meta] == [
        (HTTPStatus.OK, {"jsonrpc": "2.0", "id": 7, "result": text_result("2025-11-25")}),
        (HTTPStatus.OK, {"jsonrpc": "2.0", "id": 7, "result": text_result("2025-11-25")}),
    ]


@pytest.mark.parametrize("json_response", [True, False])
@pytest.mark.parametrize(
    ("protocol_version", "code"),
    [
        pytest.param(MODERN, -32602, id="2026-07-28"),
        pytest.param("2025-11-25", -32002, id="2025-11-25"),
        pytest.param("2025-06-18", -32002, id="2025-06-18"),
        pytest.param("2025-03-26", -32002, id="2025-03-26"),
    ],
)
async def test_unknown_resource_error_code_follows_the_version(
    json_response: bool, protocol_version: str, code: int
) -> None:
    async with TestClient(TestServer(build_app(stateless=True, json_response=json_response))) as http:
        response = await post(
            http, "resources/read", rpc_params(protocol_version, {"uri": "missing://x"}), protocol_version
        )

    assert response == (
        HTTPStatus.OK,
        {
            "jsonrpc": "2.0",
            "id": 7,
            "error": {"code": code, "message": "Unknown resource: missing://x", "data": {"uri": "missing://x"}},
        },
    )


@pytest.mark.parametrize("json_response", [True, False])
@pytest.mark.parametrize("protocol_version", [MODERN, "2025-11-25"])
async def test_resource_reading_another_unknown_uri_is_internal_error(
    json_response: bool, protocol_version: str
) -> None:
    async with TestClient(TestServer(build_app(stateless=True, json_response=json_response))) as http:
        response = await post(
            http, "resources/read", rpc_params(protocol_version, {"uri": "nested://resource"}), protocol_version
        )

    assert response == (
        HTTPStatus.OK,
        {"jsonrpc": "2.0", "id": 7, "error": {"code": -32603, "message": "Unknown resource: missing://inner"}},
    )


@pytest.mark.parametrize("json_response", [True, False])
@pytest.mark.parametrize(
    ("method", "params", "payload_key"),
    [
        pytest.param("tools/list", {}, "tools", id="tools-list"),
        pytest.param("prompts/list", {}, "prompts", id="prompts-list"),
        pytest.param("resources/list", {}, "resources", id="resources-list"),
        pytest.param("resources/templates/list", {}, "resourceTemplates", id="resource-templates-list"),
        pytest.param("resources/read", {"uri": "static://greeting"}, "contents", id="resources-read"),
    ],
)
@pytest.mark.parametrize(
    ("protocol_version", "expected"),
    [
        pytest.param(MODERN, modern(CACHE_HINTS), id="2026-07-28"),
        pytest.param("2025-11-25", {}, id="2025-11-25"),
    ],
)
async def test_cacheable_result_carries_cache_hints_at_2026(
    json_response: bool,
    method: str,
    params: dict[str, Any],
    payload_key: str,
    protocol_version: str,
    expected: dict[str, Any],
) -> None:
    async with TestClient(TestServer(build_app(stateless=True, json_response=json_response))) as http:
        status, body = await post(http, method, rpc_params(protocol_version, params), protocol_version)

    result = body["result"]
    result.pop(payload_key)
    assert (status, result) == (HTTPStatus.OK, expected)


@pytest.mark.parametrize("json_response", [True, False])
@pytest.mark.parametrize(
    ("instructions", "expected_instructions"),
    [
        pytest.param("Use the echo tool", {"instructions": "Use the echo tool"}, id="instructions"),
        pytest.param(None, {}, id="no-instructions"),
    ],
)
async def test_discover_returns_versions_capabilities_and_identity(
    json_response: bool, instructions: str | None, expected_instructions: dict[str, Any]
) -> None:
    app = build_app(stateless=True, json_response=json_response, instructions=instructions)
    async with TestClient(TestServer(app)) as http:
        response = await post(http, "server/discover", request_meta(MODERN), MODERN)

    expected = {
        "supportedVersions": ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"],
        "capabilities": {"prompts": {}, "resources": {}, "tools": {}},
        **expected_instructions,
        **CACHE_HINTS,
    }
    assert response == (HTTPStatus.OK, {"jsonrpc": "2.0", "id": 7, "result": modern(expected)})


@pytest.mark.parametrize("protocol_version", [None, "2025-03-26", "2025-06-18", "2025-11-25"])
async def test_discover_is_not_found_before_2026(protocol_version: str | None) -> None:
    async with TestClient(TestServer(build_app(stateless=True, json_response=True))) as http:
        response = await post(http, "server/discover", {}, protocol_version)

    assert response == (
        HTTPStatus.OK,
        {"jsonrpc": "2.0", "id": 7, "error": {"code": -32601, "message": "Method not found: server/discover"}},
    )
