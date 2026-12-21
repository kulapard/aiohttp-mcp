"""The Origin check against ``allowed_origins`` (issue #184).

Streamable HTTP, Security (2025-11-25 and 2026-07-28): "Servers MUST validate the ``Origin`` header on all
incoming connections to prevent DNS rebinding attacks. If the ``Origin`` header is present and invalid, servers
MUST respond with HTTP 403 Forbidden. The HTTP response body MAY comprise a JSON-RPC error response that has
no ``id``."
"""

import json
from collections.abc import Callable, Sequence
from http import HTTPStatus
from typing import Any

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer

from aiohttp_mcp import AiohttpMCP, AppBuilder, build_mcp_app, setup_mcp_subapp

from .utils import PATH, rpc_headers


def standalone(allowed_origins: Sequence[str] | None = None) -> web.Application:
    return build_mcp_app(AiohttpMCP(), path=PATH, allowed_origins=allowed_origins)


async def get_status(app: web.Application, headers: dict[str, str]) -> int:
    """The status a GET gets: 405 once past the Origin check, 403 when refused by it."""
    async with TestClient(TestServer(app)) as http:
        response = await http.get(PATH, headers=headers)
        return response.status


PASSED = HTTPStatus.METHOD_NOT_ALLOWED  # a GET past the Origin check
REFUSED = HTTPStatus.FORBIDDEN


@pytest.mark.parametrize(
    ("allowed_origins", "headers", "expected"),
    [
        # None (the default): http or https on localhost, 127.0.0.1 and [::1], any port
        pytest.param(None, {}, PASSED, id="default-no-origin"),
        pytest.param(None, {"Origin": "http://localhost"}, PASSED, id="default-localhost"),
        pytest.param(None, {"Origin": "http://localhost:3000"}, PASSED, id="default-localhost-port"),
        pytest.param(None, {"Origin": "https://localhost:8443"}, PASSED, id="default-localhost-https"),
        pytest.param(None, {"Origin": "http://127.0.0.1:8080"}, PASSED, id="default-ipv4-loopback"),
        pytest.param(None, {"Origin": "http://[::1]:5173"}, PASSED, id="default-ipv6-loopback"),
        pytest.param(None, {"Origin": "https://[::1]"}, PASSED, id="default-ipv6-loopback-no-port"),
        pytest.param(None, {"Origin": "http://evil.example"}, REFUSED, id="default-foreign"),
        pytest.param(None, {"Origin": "null"}, REFUSED, id="default-null"),
        pytest.param(None, {"Origin": ""}, REFUSED, id="default-empty"),
        pytest.param(None, {"Origin": "ftp://localhost"}, REFUSED, id="default-other-scheme"),
        pytest.param(None, {"Origin": "http://localhost.evil.example"}, REFUSED, id="default-localhost-prefix"),
        pytest.param(None, {"Origin": "http://localhost@evil.example"}, REFUSED, id="default-userinfo-host"),
        pytest.param(None, {"Origin": "http://user@localhost"}, REFUSED, id="default-userinfo"),
        pytest.param(None, {"Origin": "http://user:pw@localhost"}, REFUSED, id="default-password"),
        pytest.param(None, {"Origin": "http://localhost/path"}, REFUSED, id="default-path"),
        pytest.param(None, {"Origin": "http://localhost?q"}, REFUSED, id="default-query"),
        pytest.param(None, {"Origin": "http://evil.example#localhost"}, REFUSED, id="default-fragment"),
        pytest.param(None, {"Origin": "http://localhost#x"}, REFUSED, id="default-local-fragment"),
        pytest.param(None, {"Origin": "http://localhost:abc"}, REFUSED, id="default-bad-port"),
        pytest.param(None, {"Origin": "http://localhost:99999"}, REFUSED, id="default-port-out-of-range"),
        pytest.param(None, {"Origin": "http://[::1"}, REFUSED, id="default-unparseable"),
        pytest.param(None, {"Origin": "http://@localhost"}, REFUSED, id="default-empty-userinfo"),
        pytest.param(None, {"Origin": "http://localhost/"}, REFUSED, id="default-trailing-slash"),
        pytest.param(None, {"Origin": "http://localhost?"}, REFUSED, id="default-empty-query"),
        pytest.param(None, {"Origin": "http://localhost#"}, REFUSED, id="default-empty-fragment"),
        pytest.param(None, {"Origin": "http://[::2]"}, REFUSED, id="default-other-ipv6"),
        # An origin equal to Host is not accepted: under DNS rebinding both are the attacker's domain
        pytest.param(
            None, {"Host": "evil.example", "Origin": "http://evil.example"}, REFUSED, id="default-origin-equals-host"
        ),
        # A list: exactly those origins, the local ones not included
        pytest.param(["https://app.example"], {}, PASSED, id="list-no-origin"),
        pytest.param(["https://app.example"], {"Origin": "https://app.example"}, PASSED, id="list-listed"),
        pytest.param(["https://app.example"], {"Origin": "http://app.example"}, REFUSED, id="list-other-scheme"),
        pytest.param(["https://app.example"], {"Origin": "http://localhost:3000"}, REFUSED, id="list-localhost"),
        pytest.param(["https://app.example"], {"Origin": "null"}, REFUSED, id="list-null"),
        pytest.param([], {"Origin": "http://localhost"}, REFUSED, id="empty-list"),
        pytest.param([], {}, PASSED, id="empty-list-no-origin"),
        # A list with "*": any origin
        pytest.param(["*"], {"Origin": "https://evil.example"}, PASSED, id="any-foreign"),
        pytest.param(["*"], {"Origin": "null"}, PASSED, id="any-null"),
        pytest.param(("https://app.example", "*"), {"Origin": "https://other.example"}, PASSED, id="any-in-tuple"),
    ],
)
async def test_origin_check(allowed_origins: Sequence[str] | None, headers: dict[str, str], expected: int) -> None:
    """A GET gets 403 when its Origin is refused and 405 once past the check, which comes first."""
    assert await get_status(standalone(allowed_origins), headers) == expected


FOREIGN = "https://evil.example"
LISTED = "https://app.example"
PING: dict[str, Any] = {"jsonrpc": "2.0", "id": 1, "method": "ping"}
FORBIDDEN_BODY = {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Forbidden: Origin not allowed"}}


def subapp(allowed_origins: Sequence[str] | None = None) -> web.Application:
    app = web.Application()
    setup_mcp_subapp(app, AiohttpMCP(), prefix=PATH, allowed_origins=allowed_origins)
    return app


def custom_handler(allowed_origins: Sequence[str] | None = None) -> web.Application:
    """An application whose own handler calls AppBuilder.streamable_http_handler, as README shows for auth."""
    app_builder = AppBuilder(mcp=AiohttpMCP(), path=PATH, allowed_origins=allowed_origins)
    app = web.Application()
    app_builder.setup_routes(app, path="/unused")

    async def handler(request: web.Request) -> web.StreamResponse:
        return await app_builder.streamable_http_handler(request)

    app.router.add_post(PATH, handler)
    return app


ENTRY_POINTS = pytest.mark.parametrize("build", [standalone, subapp, custom_handler], ids=lambda f: f.__name__)


async def post(app: web.Application, headers: dict[str, str], body: str) -> tuple[int, str]:
    async with TestClient(TestServer(app)) as http:
        response = await http.post(PATH, data=body, headers=headers)
        return response.status, await response.text()


@ENTRY_POINTS
@pytest.mark.parametrize(
    ("allowed_origins", "origin"),
    [
        pytest.param(None, None, id="no-origin"),
        pytest.param(None, "http://localhost:6274", id="default-local"),
        pytest.param([LISTED], LISTED, id="listed"),
        pytest.param(["*"], FOREIGN, id="any"),
    ],
)
async def test_allowed_origin_is_served(
    build: Callable[..., web.Application], allowed_origins: Sequence[str] | None, origin: str | None
) -> None:
    headers = rpc_headers(None) if origin is None else {**rpc_headers(None), "Origin": origin}
    status, text = await post(build(allowed_origins), headers, json.dumps(PING))
    assert status == HTTPStatus.OK
    assert '"result":{}' in text.replace(" ", "")


@ENTRY_POINTS
@pytest.mark.parametrize(
    ("headers", "body"),
    [
        pytest.param(rpc_headers(None), json.dumps(PING), id="valid-request"),
        # Requests admission would refuse with 406, 415, 400: the Origin check comes before admission
        pytest.param({**rpc_headers(None), "Accept": "text/plain"}, json.dumps(PING), id="not-acceptable"),
        pytest.param({**rpc_headers(None), "Content-Type": "text/plain"}, json.dumps(PING), id="wrong-content-type"),
        pytest.param(rpc_headers(None), "{not json", id="parse-error"),
        pytest.param(rpc_headers("1999-01-01"), json.dumps(PING), id="unsupported-version"),
    ],
)
async def test_refused_origin_gets_403_with_a_json_rpc_error_without_id(
    build: Callable[..., web.Application], headers: dict[str, str], body: str
) -> None:
    status, text = await post(build(), {**headers, "Origin": FOREIGN}, body)
    assert (status, json.loads(text)) == (HTTPStatus.FORBIDDEN, FORBIDDEN_BODY)


@pytest.mark.parametrize(
    "build",
    [
        lambda origins: AppBuilder(mcp=AiohttpMCP(), allowed_origins=origins),
        lambda origins: build_mcp_app(AiohttpMCP(), allowed_origins=origins),
        lambda origins: setup_mcp_subapp(web.Application(), AiohttpMCP(), allowed_origins=origins),
    ],
    ids=["AppBuilder", "build_mcp_app", "setup_mcp_subapp"],
)
def test_a_single_origin_string_is_refused(build: Callable[[Any], object]) -> None:
    """A str is a Sequence[str] of its characters, so it would never match a whole origin."""
    with pytest.raises(TypeError, match="allowed_origins"):
        build(LISTED)
