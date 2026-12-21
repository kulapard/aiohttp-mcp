"""Request admission: whether the server handles a request, and at which protocol version.

Admission runs before the server handles a request and before any response
starts, so a refusal carries its own HTTP status (ADR 0002). The terms
(admission, served version, supported versions) are defined in GLOSSARY.md.
Admission reads HTTP; nothing in ``protocol/`` does. Only a POST reaches it:
the server answers every other HTTP method with 405 (ADR 0003).
"""

from dataclasses import dataclass
from http import HTTPStatus
from typing import Any

from aiohttp import web
from pydantic import TypeAdapter, ValidationError

from .protocol.models import (
    CLIENT_CAPABILITIES_META_KEY,
    DEFAULT_NEGOTIATED_VERSION,
    HEADER_MISMATCH,
    INVALID_PARAMS,
    INVALID_REQUEST,
    LOG_LEVEL_META_KEY,
    LOG_LEVELS,
    MCP_PROTOCOL_VERSION_HEADER,
    PARSE_ERROR,
    PROTOCOL_VERSION_META_KEY,
    UNSUPPORTED_PROTOCOL_VERSION,
    VERSION_RULES,
    ErrorData,
    JSONRPCMessage,
    JSONRPCRequest,
)
from .protocol.typedefs import RequestId

# Maximum size for incoming messages
MAXIMUM_MESSAGE_SIZE = 4 * 1024 * 1024  # 4MB

# Content types
CONTENT_TYPE_JSON = "application/json"
CONTENT_TYPE_SSE = "text/event-stream"

# Reads a body once, so that the id check and the message models see the same value
_JSON: TypeAdapter[Any] = TypeAdapter(Any)


@dataclass(frozen=True, slots=True, kw_only=True)
class Admitted:
    """A request the server handles at ``served_version``; ``message`` is the parsed body of the POST."""

    served_version: str
    message: JSONRPCMessage


@dataclass(frozen=True, slots=True, kw_only=True)
class Refused:
    """A request the server refuses: the transport answers it with ``status`` and ``error``.

    ``request_id`` is the id of the refused JSON-RPC request, or None when the message is a notification
    or a response, or admission could not read it: the error then has no id.
    """

    status: HTTPStatus
    error: ErrorData
    request_id: RequestId | None = None


async def admit(request: web.Request, supported_versions: list[str]) -> Admitted | Refused:
    """Decide whether the server handles the POST ``request``, and at which served version.

    Checks, in order: Accept, Content-Type, size, parse, request id, version, ``_meta``.
    """
    if not (_accepts_json(request) and _accepts_sse(request)):
        return _refused(
            HTTPStatus.NOT_ACCEPTABLE,
            "Not Acceptable: Client must accept both application/json and text/event-stream",
        )
    if not _is_json_content(request):
        return _refused(
            HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type: Content-Type must be application/json"
        )

    body = await request.text()
    if len(body) > MAXIMUM_MESSAGE_SIZE:
        return _refused(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload Too Large: Message exceeds maximum size")

    try:
        raw = _JSON.validate_json(body)
        # Basic, Requests: "Requests MUST include a string or integer ID.
        # Unlike base JSON-RPC, the ID MUST NOT be null." Read it before the message models do: they coerce a bool
        # to 1 and match an invalid request to another model
        if _has_invalid_request_id(raw):
            return _refused(HTTPStatus.BAD_REQUEST, "Invalid Request: id must be a string or an integer")
        message = JSONRPCMessage.model_validate(raw)
    except ValidationError as e:
        if any(err["type"] == "json_invalid" for err in e.errors()):
            return _refused(HTTPStatus.BAD_REQUEST, f"Parse error: {e!s}", PARSE_ERROR)
        return _refused(HTTPStatus.BAD_REQUEST, f"Validation error: {e!s}", INVALID_PARAMS)

    # A refused notification or response answers no request of the client: its error has no id
    request_id = message.root.id if isinstance(message.root, JSONRPCRequest) else None
    served_version = _served_version(request, supported_versions, request_id)
    if isinstance(served_version, Refused):
        return served_version
    if isinstance(message.root, JSONRPCRequest):
        refused = _check_request_meta(request, message.root, served_version)
        if refused is not None:
            return refused
    return Admitted(served_version=served_version, message=message)


def _has_invalid_request_id(raw: Any) -> bool:
    """True if ``raw`` is a JSON object with a ``method`` and an ``id`` that is not a string or an integer.

    An object without a ``method`` is not a request.
    """
    if not isinstance(raw, dict) or "method" not in raw or "id" not in raw:
        return False
    request_id = raw["id"]
    return not (isinstance(request_id, str) or (isinstance(request_id, int) and not isinstance(request_id, bool)))


def _served_version(request: web.Request, supported_versions: list[str], request_id: RequestId | None) -> str | Refused:
    """The version the request names, or 2025-03-26 if it names none; refused unless the application serves it.

    2026-07-28, Streamable HTTP, Protocol Version Header: a server that supports clients
    earlier than 2025-06-18 "MAY treat a request that omits the header as protocol version 2025-03-26".
    """
    protocol_version = request.headers.get(MCP_PROTOCOL_VERSION_HEADER, DEFAULT_NEGOTIATED_VERSION)
    if protocol_version in supported_versions:
        return protocol_version
    return _refused(
        HTTPStatus.BAD_REQUEST,
        f"Bad Request: Unsupported protocol version: {protocol_version}. "
        + f"Supported versions: {', '.join(supported_versions)}",
        UNSUPPORTED_PROTOCOL_VERSION,
        request_id=request_id,
        data={"supported": supported_versions, "requested": protocol_version},
    )


def _check_request_meta(request: web.Request, rpc_request: JSONRPCRequest, served_version: str) -> Refused | None:
    """Check the params["_meta"] fields that every 2026-07-28 request must carry, and its log level if it asks for one.

    A request is a 2026-07-28 one when it is served at a modern version or
    its params["_meta"] carries a protocol version.
    """
    header_version = request.headers.get(MCP_PROTOCOL_VERSION_HEADER)
    meta = (rpc_request.params or {}).get("_meta")
    if not isinstance(meta, dict):
        meta = {}
    meta_version = meta.get(PROTOCOL_VERSION_META_KEY)
    if not VERSION_RULES[served_version].request_meta and meta_version is None:
        return None

    missing = [key for key in (PROTOCOL_VERSION_META_KEY, CLIENT_CAPABILITIES_META_KEY) if key not in meta]
    if missing:
        return _refused(
            HTTPStatus.BAD_REQUEST,
            f"Invalid params: params._meta is missing {', '.join(missing)}",
            INVALID_PARAMS,
            request_id=rpc_request.id,
        )
    if header_version != meta_version:
        return _refused(
            HTTPStatus.BAD_REQUEST,
            "Bad Request: MCP-Protocol-Version header does not match the params._meta protocol version",
            HEADER_MISMATCH,
            request_id=rpc_request.id,
        )
    # Logging, Error Handling: a level that is not a recognized log level "SHOULD" get -32602.
    # Absent asks for no log messages; null is not a level
    if VERSION_RULES[served_version].request_log_level and LOG_LEVEL_META_KEY in meta:
        level = meta[LOG_LEVEL_META_KEY]
        if not (isinstance(level, str) and level in LOG_LEVELS):
            return _refused(
                HTTPStatus.BAD_REQUEST,
                f"Invalid params: params._meta {LOG_LEVEL_META_KEY} must be one of {', '.join(LOG_LEVELS)}",
                INVALID_PARAMS,
                request_id=rpc_request.id,
            )
    return None


def _accepts_json(request: web.Request) -> bool:
    return any(media_type.startswith(CONTENT_TYPE_JSON) for media_type in _accepted_types(request))


def _accepts_sse(request: web.Request) -> bool:
    return any(media_type.startswith(CONTENT_TYPE_SSE) for media_type in _accepted_types(request))


def _accepted_types(request: web.Request) -> list[str]:
    return [media_type.strip() for media_type in request.headers.get("accept", "").split(",")]


def _is_json_content(request: web.Request) -> bool:
    content_type = request.headers.get("content-type", "")
    content_type_parts = [part.strip() for part in content_type.split(";")[0].split(",")]
    return any(part == CONTENT_TYPE_JSON for part in content_type_parts)


def _refused(
    status: HTTPStatus,
    message: str,
    code: int = INVALID_REQUEST,
    request_id: RequestId | None = None,
    data: object = None,
) -> Refused:
    return Refused(status=status, error=ErrorData(code=code, message=message, data=data), request_id=request_id)
