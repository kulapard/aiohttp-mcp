"""The Origin check that guards a server against DNS rebinding (issue #184).

Streamable HTTP, Security (2025-11-25 and 2026-07-28): "Servers MUST validate the ``Origin`` header on all
incoming connections to prevent DNS rebinding attacks. If the ``Origin`` header is present and invalid, servers
MUST respond with HTTP 403 Forbidden. The HTTP response body MAY comprise a JSON-RPC error response that has
no ``id``."
"""

from collections.abc import Sequence
from http import HTTPStatus
from urllib.parse import urlsplit

from aiohttp import web

from .protocol.models import INVALID_REQUEST, ErrorData, JSONRPCError

__all__ = ["OriginCheck"]

_ANY_ORIGIN = "*"
_NULL_ORIGIN = "null"
_LOCAL_SCHEMES = frozenset({"http", "https"})
_LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


def _is_local_origin(origin: str) -> bool:
    """``http`` or ``https`` on localhost, 127.0.0.1 or [::1], any port, and nothing else in the origin."""
    try:
        parts = urlsplit(origin)
        parts.port  # noqa: B018 - raises ValueError for a port that is not a number in range
    except ValueError:
        return False
    # Only scheme://host[:port], as a browser serializes an origin: no userinfo, path, query or fragment
    return (
        parts.scheme in _LOCAL_SCHEMES
        and parts.hostname in _LOCAL_HOSTS
        and "@" not in parts.netloc
        and origin == f"{parts.scheme}://{parts.netloc}"
    )


class OriginCheck:
    """Decides whether a request's ``Origin`` header lets it through.

    ``None`` allows the local origins only; a sequence allows exactly its origins, or any origin when it
    holds ``"*"``. A request without ``Origin``, as non-browser clients send it, always passes. An origin is
    never accepted because it equals ``Host``: under DNS rebinding both name the attacker's domain.
    """

    __slots__ = ("_allowed",)

    def __init__(self, allowed_origins: Sequence[str] | None) -> None:
        if isinstance(allowed_origins, str):
            # A str is a Sequence[str] of its characters; matching against it would allow nothing useful
            raise TypeError("allowed_origins must be a sequence of origins, not a str")
        self._allowed = None if allowed_origins is None else frozenset(allowed_origins)

    def allows(self, request: web.Request) -> bool:
        origins = request.headers.getall("Origin", ())
        if not origins:
            return True
        if len(origins) > 1:
            # RFC 6454, 7.3 allows one Origin field; reading only the first would let a later one through
            return False
        origin = origins[0]
        if self._allowed is None:
            return _is_local_origin(origin)
        if _ANY_ORIGIN in self._allowed:
            return True
        # "null" is the origin of sandboxed and file:// documents, which any page can produce: only "*" allows it
        return origin != _NULL_ORIGIN and origin in self._allowed

    @staticmethod
    def forbidden() -> web.Response:
        """403 with a JSON-RPC error that has no id, which the spec allows."""
        error = JSONRPCError(error=ErrorData(code=INVALID_REQUEST, message="Forbidden: Origin not allowed"))
        return web.json_response(
            text=error.model_dump_json(by_alias=True, exclude_none=True), status=HTTPStatus.FORBIDDEN
        )
