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
from aiohttp.test_utils import TestClient, TestServer, make_mocked_request
from multidict import CIMultiDict

from aiohttp_mcp import AiohttpMCP, AppBuilder, build_mcp_app, setup_mcp_subapp
from aiohttp_mcp.origin import OriginCheck

from .utils import PATH, rpc_headers


def standalone(allowed_origins: Sequence[str] | None = None) -> web.Application:
    return build_mcp_app(AiohttpMCP(), path=PATH, allowed_origins=allowed_origins)


PING = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"})
FORBIDDEN_BODY = {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Forbidden: Origin not allowed"}}
FOREIGN = "https://evil.example"
LISTED = "https://app.example"


def subapp(allowed_origins: Sequence[str] | None = None) -> web.Application:
    app = web.Application()
    setup_mcp_subapp(app, AiohttpMCP(), prefix=PATH, allowed_origins=allowed_origins)
    return app


def custom_handler(allowed_origins: Sequence[str] | None = None) -> web.Application:
    """An application whose own handler calls AppBuilder.streamable_http_handler, as docs/http.md shows for auth."""
    app_builder = AppBuilder(mcp=AiohttpMCP(), path=PATH, allowed_origins=allowed_origins)
    app = web.Application()
    app_builder.setup_routes(app, path="/unused")

    async def handler(request: web.Request) -> web.StreamResponse:
        return await app_builder.streamable_http_handler(request)

    app.router.add_post(PATH, handler)
    return app


ENTRY_POINTS = pytest.mark.parametrize("build", [standalone, subapp, custom_handler], ids=lambda f: f.__name__)


async def post(app: web.Application, headers: dict[str, str], body: str = PING) -> tuple[int, str]:
    async with TestClient(TestServer(app)) as http:
        response = await http.post(PATH, data=body, headers=headers)
        return response.status, await response.text()


@ENTRY_POINTS
@pytest.mark.parametrize(
    ("allowed_origins", "headers", "allowed"),
    [
        # The rows of the issue table and the edge cases it lists
        pytest.param(None, {}, True, id="no-origin"),
        pytest.param(None, {"Origin": "http://localhost:6274"}, True, id="default-localhost-any-port"),
        pytest.param(None, {"Origin": "https://127.0.0.1"}, True, id="default-ipv4-loopback"),
        pytest.param(None, {"Origin": "http://[::1]:5173"}, True, id="default-ipv6-loopback"),
        pytest.param(None, {"Origin": FOREIGN}, False, id="default-foreign"),
        pytest.param(None, {"Origin": "null"}, False, id="default-null"),
        pytest.param(None, {"Host": "evil.example", "Origin": "http://evil.example"}, False, id="origin-equals-host"),
        pytest.param([LISTED], {"Origin": LISTED}, True, id="list-listed"),
        pytest.param([LISTED], {"Origin": "http://localhost:6274"}, False, id="list-not-listed"),
        pytest.param([], {"Origin": "http://localhost"}, False, id="empty-list"),
        pytest.param(["*"], {"Origin": FOREIGN}, True, id="any"),
        pytest.param(["*"], {"Origin": "null"}, True, id="any-null"),
        pytest.param(["null"], {"Origin": "null"}, False, id="listed-null"),
    ],
)
async def test_origin_check_at_every_entry_point(
    build: Callable[..., web.Application],
    allowed_origins: Sequence[str] | None,
    headers: dict[str, str],
    allowed: bool,
) -> None:
    status, text = await post(build(allowed_origins), {**rpc_headers(None), **headers})
    if allowed:
        assert (status, json.loads(text.removeprefix("event: message").strip().removeprefix("data:"))) == (
            HTTPStatus.OK,
            {"jsonrpc": "2.0", "id": 1, "result": {}},
        )
    else:
        assert (status, json.loads(text)) == (HTTPStatus.FORBIDDEN, FORBIDDEN_BODY)


@ENTRY_POINTS
@pytest.mark.parametrize("allowed_origins", [None, [LISTED], ["*"]], ids=["default", "list", "any"])
@pytest.mark.parametrize("first_allowed", [True, False], ids=["allowed-first", "allowed-last"])
async def test_several_origin_headers_get_403(
    build: Callable[..., web.Application], allowed_origins: Sequence[str] | None, first_allowed: bool
) -> None:
    """RFC 6454, 7.3 allows one Origin field: several are malformed and refused, whichever comes first."""
    allowed = "http://localhost" if allowed_origins is None else LISTED
    origins = [allowed, FOREIGN] if first_allowed else [FOREIGN, allowed]
    headers = CIMultiDict(rpc_headers(None))
    for origin in origins:
        headers.add("Origin", origin)
    async with TestClient(TestServer(build(allowed_origins))) as http:
        response = await http.post(PATH, data=PING, headers=headers)
        assert (response.status, await response.json()) == (HTTPStatus.FORBIDDEN, FORBIDDEN_BODY)


async def test_refused_origin_gets_403_before_the_405_for_other_methods() -> None:
    async with TestClient(TestServer(standalone())) as http:
        refused = await http.get(PATH, headers={"Origin": FOREIGN})
        passed = await http.get(PATH, headers={"Origin": "http://localhost"})
        assert (refused.status, passed.status) == (HTTPStatus.FORBIDDEN, HTTPStatus.METHOD_NOT_ALLOWED)


@ENTRY_POINTS
@pytest.mark.parametrize(
    ("headers", "body"),
    [
        # Requests admission would refuse with 406, 415, 400: the Origin check comes before admission
        pytest.param({**rpc_headers(None), "Accept": "text/plain"}, PING, id="not-acceptable"),
        pytest.param({**rpc_headers(None), "Content-Type": "text/plain"}, PING, id="wrong-content-type"),
        pytest.param(rpc_headers(None), "{not json", id="parse-error"),
        pytest.param(rpc_headers("1999-01-01"), PING, id="unsupported-version"),
    ],
)
async def test_refused_origin_gets_403_before_admission(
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
    with pytest.raises(TypeError, match=r"^allowed_origins must be a sequence of origins, not a str$"):
        build(LISTED)


@pytest.mark.parametrize(
    ("allowed_origins", "headers", "allowed"),
    [
        # None (the default): http or https on localhost, 127.0.0.1 and [::1], any port
        pytest.param(None, {}, True, id="default-no-origin"),
        pytest.param(None, {"Origin": "http://localhost"}, True, id="default-localhost"),
        pytest.param(None, {"Origin": "http://localhost:3000"}, True, id="default-localhost-port"),
        pytest.param(None, {"Origin": "https://localhost:8443"}, True, id="default-localhost-https"),
        pytest.param(None, {"Origin": "http://127.0.0.1:8080"}, True, id="default-ipv4-loopback"),
        pytest.param(None, {"Origin": "http://[::1]:5173"}, True, id="default-ipv6-loopback"),
        pytest.param(None, {"Origin": "https://[::1]"}, True, id="default-ipv6-loopback-no-port"),
        pytest.param(None, {"Origin": "http://evil.example"}, False, id="default-foreign"),
        pytest.param(None, {"Origin": "null"}, False, id="default-null"),
        pytest.param(None, {"Origin": ""}, False, id="default-empty"),
        pytest.param(None, {"Origin": "ftp://localhost"}, False, id="default-other-scheme"),
        pytest.param(None, {"Origin": "http://localhost.evil.example"}, False, id="default-localhost-prefix"),
        pytest.param(None, {"Origin": "http://localhost@evil.example"}, False, id="default-userinfo-host"),
        pytest.param(None, {"Origin": "http://user@localhost"}, False, id="default-userinfo"),
        pytest.param(None, {"Origin": "http://user:pw@localhost"}, False, id="default-password"),
        pytest.param(None, {"Origin": "http://localhost/path"}, False, id="default-path"),
        pytest.param(None, {"Origin": "http://localhost?q"}, False, id="default-query"),
        pytest.param(None, {"Origin": "http://evil.example#localhost"}, False, id="default-fragment"),
        pytest.param(None, {"Origin": "http://localhost#x"}, False, id="default-local-fragment"),
        pytest.param(None, {"Origin": "http://localhost:abc"}, False, id="default-bad-port"),
        pytest.param(None, {"Origin": "http://localhost:99999"}, False, id="default-port-out-of-range"),
        pytest.param(None, {"Origin": "http://[::1"}, False, id="default-unparseable"),
        pytest.param(None, {"Origin": "http://@localhost"}, False, id="default-empty-userinfo"),
        pytest.param(None, {"Origin": "http://localhost/"}, False, id="default-trailing-slash"),
        pytest.param(None, {"Origin": "http://localhost?"}, False, id="default-empty-query"),
        pytest.param(None, {"Origin": "http://localhost#"}, False, id="default-empty-fragment"),
        pytest.param(None, {"Origin": "http://[::2]"}, False, id="default-other-ipv6"),
        # An origin equal to Host is not accepted: under DNS rebinding both are the attacker's domain
        pytest.param(
            None, {"Host": "evil.example", "Origin": "http://evil.example"}, False, id="default-origin-equals-host"
        ),
        # A list: exactly those origins, the local ones not included
        pytest.param(["https://app.example"], {}, True, id="list-no-origin"),
        pytest.param(["https://app.example"], {"Origin": "https://app.example"}, True, id="list-listed"),
        pytest.param(["https://app.example"], {"Origin": "http://app.example"}, False, id="list-other-scheme"),
        pytest.param(["https://app.example"], {"Origin": "http://localhost:3000"}, False, id="list-localhost"),
        pytest.param(["https://app.example"], {"Origin": "null"}, False, id="list-null"),
        pytest.param([], {"Origin": "http://localhost"}, False, id="empty-list"),
        pytest.param([], {}, True, id="empty-list-no-origin"),
        # A list with "*": any origin
        pytest.param(["*"], {"Origin": "https://evil.example"}, True, id="any-foreign"),
        pytest.param(["*"], {"Origin": "null"}, True, id="any-null"),
        pytest.param(("https://app.example", "*"), {"Origin": "https://other.example"}, True, id="any-in-tuple"),
    ],
)
def test_origin_check(allowed_origins: Sequence[str] | None, headers: dict[str, str], allowed: bool) -> None:
    """Which Origin values pass, checked in-process on a real request; the HTTP wiring is tested above."""
    request = make_mocked_request("POST", PATH, headers=headers)
    assert OriginCheck(allowed_origins).allows(request) is allowed
