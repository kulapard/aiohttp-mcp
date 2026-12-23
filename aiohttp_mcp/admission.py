"""Request admission: whether the server handles a request, and at which protocol version.

Admission runs before the server handles a request and before any response
starts, so a refusal carries its own HTTP status (ADR 0002). The terms
(admission, served version, supported versions) are defined in GLOSSARY.md.
Admission reads HTTP; nothing in ``protocol/`` does. Only a POST reaches it:
the server answers every other HTTP method with 405 (ADR 0003).
"""

import base64
import binascii
from dataclasses import dataclass
from http import HTTPStatus
from typing import Any

from aiohttp import hdrs, web
from pydantic import TypeAdapter, ValidationError

from .protocol.models import (
    CLIENT_CAPABILITIES_META_KEY,
    DEFAULT_SERVED_VERSION,
    HEADER_MISMATCH,
    INVALID_PARAMS,
    INVALID_REQUEST,
    LOG_LEVEL_META_KEY,
    LOG_LEVELS,
    MCP_METHOD_HEADER,
    MCP_NAME_HEADER,
    MCP_PROTOCOL_VERSION_HEADER,
    PARSE_ERROR,
    PROTOCOL_VERSION_META_KEY,
    UNSUPPORTED_PROTOCOL_VERSION,
    VERSION_RULES,
    ErrorData,
    JSONRPCError,
    JSONRPCMessage,
    JSONRPCNotification,
    JSONRPCRequest,
    JSONRPCResponse,
)
from .protocol.typedefs import RequestId

# Maximum size for incoming messages
MAXIMUM_MESSAGE_SIZE = 4 * 1024 * 1024  # 4MB
# Most elements a batch may carry: its requests all run at once, so one POST must not start an unbounded number of
# tool calls (2025-03-26, Tools, Security Considerations: servers MUST "Rate limit tool invocations")
MAXIMUM_BATCH_SIZE = 100

# Content types
CONTENT_TYPE_JSON = "application/json"
CONTENT_TYPE_SSE = "text/event-stream"

# 2026-07-28, Streamable HTTP, Standard Request Headers: the params field each method copies into Mcp-Name
_NAME_PARAMS = {"tools/call": "name", "prompts/get": "name", "resources/read": "uri"}
# Value Encoding: a value that is not plain ASCII is sent Base64-encoded over UTF-8 between these markers
_BASE64_PREFIX = "=?base64?"
_BASE64_SUFFIX = "?="

_INVALID_ID = "Invalid Request: id must be a string or an integer"

# Reads a body once, so that the id check and the message models see the same value
_JSON: TypeAdapter[Any] = TypeAdapter(Any)


@dataclass(frozen=True, slots=True, kw_only=True)
class Admitted:
    """A request the server handles at ``served_version``; ``message`` is the parsed body of the POST."""

    served_version: str
    message: JSONRPCMessage


@dataclass(frozen=True, slots=True, kw_only=True)
class AdmittedBatch:
    """A JSON array the server handles at ``served_version``: the requests it carries, in order.

    Each element is a request to handle, or the error that answers an element admission refused. Notifications are
    left out, and so is every element of an array of responses: a batch without elements gets 202.
    """

    served_version: str
    elements: list[JSONRPCRequest | JSONRPCError]


@dataclass(frozen=True, slots=True, kw_only=True)
class Refused:
    """A request the server refuses: the endpoint answers it with ``status`` and ``error``.

    ``request_id`` is the id of the refused JSON-RPC request, or None when the message is a notification
    or a response, or admission could not read it: the error then has no id.
    """

    status: HTTPStatus
    error: ErrorData
    request_id: RequestId | None = None


async def admit(request: web.Request, supported_versions: list[str]) -> Admitted | AdmittedBatch | Refused:
    """Decide whether the server handles the POST ``request``, and at which served version.

    Checks, in order: Accept, Content-Type, size, parse, request id, then version, ``_meta``, ``Mcp-Method``,
    ``Mcp-Name`` (``_admit_message``). A JSON array is a batch (``_admit_batch``).
    """
    refused = _check_media_types(request)
    if refused is not None:
        return refused

    body = await _read_body(request)
    if body is None:
        return _refused(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "Payload Too Large: Message exceeds maximum size")

    try:
        raw = _JSON.validate_json(body)
        if isinstance(raw, list):
            return _admit_batch(request, raw, supported_versions)
        # Basic, Requests: "Requests MUST include a string or integer ID.
        # Unlike base JSON-RPC, the ID MUST NOT be null." Read it before the message models do: they coerce a bool
        # to 1 and match an invalid request to another model
        if _has_invalid_request_id(raw):
            return _refused(HTTPStatus.BAD_REQUEST, _INVALID_ID)
        message = JSONRPCMessage.model_validate(raw)
    except ValidationError as e:
        return _invalid_body(e)
    return _admit_message(request, message, supported_versions)


def _invalid_body(error: ValidationError) -> Refused:
    """Refuse a body that is not JSON (``PARSE_ERROR``) or not a JSON-RPC message (``INVALID_PARAMS``)."""
    if any(err["type"] == "json_invalid" for err in error.errors()):
        return _refused(HTTPStatus.BAD_REQUEST, f"Parse error: {error!s}", PARSE_ERROR)
    return _refused(HTTPStatus.BAD_REQUEST, f"Validation error: {error!s}", INVALID_PARAMS)


def _admit_message(request: web.Request, message: JSONRPCMessage, supported_versions: list[str]) -> Admitted | Refused:
    """Admit a single message.

    Checks, in order: version, then for a request ``_meta``, ``Mcp-Method``, ``Mcp-Name``.
    """
    # A refused notification or response answers no request of the client: its error has no id
    request_id = message.root.id if isinstance(message.root, JSONRPCRequest) else None
    served_version = _served_version(request, supported_versions, request_id)
    if isinstance(served_version, Refused):
        return served_version
    if isinstance(message.root, JSONRPCRequest):
        refused = _check_request_meta(request, message.root, served_version) or _check_standard_headers(
            request, message.root, served_version
        )
        if refused is not None:
            return refused
    return Admitted(served_version=served_version, message=message)


def _check_media_types(request: web.Request) -> Refused | None:
    """Check that the client accepts both JSON and SSE, and sends JSON."""
    if not (_accepts_json(request) and _accepts_sse(request)):
        return _refused(
            HTTPStatus.NOT_ACCEPTABLE,
            "Not Acceptable: Client must accept both application/json and text/event-stream",
        )
    if not _is_json_content(request):
        return _refused(
            HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "Unsupported Media Type: Content-Type must be application/json"
        )
    return None


def _admit_batch(request: web.Request, raw: list[Any], supported_versions: list[str]) -> AdmittedBatch | Refused:
    """Admit a JSON array, which only 2025-03-26 serves (``VersionRules.batches``).

    Checks, in order: version, that the array serves batches, is not empty, has at most ``MAXIMUM_BATCH_SIZE``
    elements, and does not mix responses with requests or notifications. An element refused alone (an invalid
    message or id, ``initialize``, or ``_meta``) gets its own error in its place, and the other elements are still
    handled.
    """
    served_version = _served_version(request, supported_versions, None)
    if isinstance(served_version, Refused):
        return served_version
    if not VERSION_RULES[served_version].batches:
        return _refused(HTTPStatus.BAD_REQUEST, "Invalid Request: a batch is served only at 2025-03-26")
    # JSON-RPC 2.0, Batch: an empty array gets one Invalid Request error
    if not raw:
        return _refused(HTTPStatus.BAD_REQUEST, "Invalid Request: the batch is empty")
    if len(raw) > MAXIMUM_BATCH_SIZE:
        return _refused(HTTPStatus.BAD_REQUEST, f"Invalid Request: a batch has more than {MAXIMUM_BATCH_SIZE} elements")

    messages = [_batch_element(element) for element in raw]
    sent = [message.root for message in messages if isinstance(message, JSONRPCMessage)]
    # Streamable HTTP, Sending Messages to the Server, item 3 lists an array of requests and notifications and an
    # array of responses, not one that mixes them
    if any(isinstance(m, JSONRPCRequest | JSONRPCNotification) for m in sent) and any(
        isinstance(m, JSONRPCResponse | JSONRPCError) for m in sent
    ):
        return _refused(
            HTTPStatus.BAD_REQUEST, "Invalid Request: a batch cannot mix responses with requests or notifications"
        )
    return AdmittedBatch(served_version=served_version, elements=_batch_elements(request, messages, served_version))


def _batch_elements(
    request: web.Request, messages: list[JSONRPCMessage | ErrorData], served_version: str
) -> list[JSONRPCRequest | JSONRPCError]:
    """The elements of an admitted batch, in order: each request to handle, or the error that answers an element.

    Notifications and responses are left out.
    """
    elements: list[JSONRPCRequest | JSONRPCError] = []
    for message in messages:
        if isinstance(message, ErrorData):
            elements.append(JSONRPCError(error=message))
        elif isinstance(message.root, JSONRPCRequest):
            elements.append(_batch_request(request, message.root, served_version))
    return elements


def _batch_element(raw: Any) -> JSONRPCMessage | ErrorData:
    """The element ``raw`` of a batch as a message, or the error that answers it if it is none.

    The envelope is checked as sent, before the message models fill in a missing ``jsonrpc`` or read a response
    that sets both ``result`` and ``error``: such an element must neither run nor count as a response. JSON-RPC 2.0,
    Request object: ``jsonrpc`` "MUST be exactly "2.0"" and ``params``, if present, a structured value; 2025-03-26,
    Basic, Responses: a response "MUST NOT set both". An element with a ``method`` and a ``result`` or an
    ``error`` is neither a request nor a response: it would run as one, or refuse the batch as mixed as the other.
    """
    if _has_invalid_request_id(raw):
        return ErrorData(code=INVALID_REQUEST, message=_INVALID_ID)
    not_a_message = ErrorData(code=INVALID_REQUEST, message="Invalid Request: not a JSON-RPC request or notification")
    if (
        not isinstance(raw, dict)
        or raw.get("jsonrpc") != "2.0"
        or ("params" in raw and raw["params"] is None)
        or ("result" in raw and "error" in raw)
        or ("method" in raw and ("result" in raw or "error" in raw))
    ):
        return not_a_message
    try:
        return JSONRPCMessage.model_validate(raw)
    except ValidationError:
        return not_a_message


def _batch_request(
    request: web.Request, rpc_request: JSONRPCRequest, served_version: str
) -> JSONRPCRequest | JSONRPCError:
    """The request of a batch to handle, or the error that answers it."""
    # 2025-03-26, Lifecycle, Initialization: "The initialize request MUST NOT be part of a JSON-RPC batch"
    if rpc_request.method == "initialize":
        error = ErrorData(code=INVALID_REQUEST, message="Invalid Request: initialize must not be part of a batch")
        return JSONRPCError(id=rpc_request.id, error=error)
    refused = _check_request_meta(request, rpc_request, served_version)
    if refused is not None:
        return JSONRPCError(id=rpc_request.id, error=refused.error)
    return rpc_request


def _has_invalid_request_id(raw: Any) -> bool:
    """True if ``raw`` is a JSON object with a ``method`` and an ``id`` that is not a string or an integer.

    An object without a ``method`` is not a request.
    """
    if not isinstance(raw, dict) or "method" not in raw or "id" not in raw:
        return False
    request_id = raw["id"]
    return not (isinstance(request_id, str) or (isinstance(request_id, int) and not isinstance(request_id, bool)))


def _served_version(request: web.Request, supported_versions: list[str], request_id: RequestId | None) -> str | Refused:
    """The version the request names, or 2025-03-26 if it names none; refused unless the application serves it,
    or if the request names more than one.

    2026-07-28, Streamable HTTP, Protocol Version Header: a server that supports clients
    earlier than 2025-06-18 "MAY treat a request that omits the header as protocol version 2025-03-26".
    """
    values = request.headers.getall(MCP_PROTOCOL_VERSION_HEADER, [DEFAULT_SERVED_VERSION])
    if len(values) > 1:
        # Admission would serve the first and a gateway may read the last: a 2026-07-28 request whose Mcp-Method and
        # Mcp-Name it trusts would then be served at a legacy version that does not check them
        return _refused(
            HTTPStatus.BAD_REQUEST,
            "Bad Request: MCP-Protocol-Version header is repeated",
            UNSUPPORTED_PROTOCOL_VERSION,
            request_id=request_id,
            data={"supported": supported_versions, "requested": ", ".join(values)},
        )
    protocol_version: str = values[0]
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
        if level not in LOG_LEVELS:
            return _refused(
                HTTPStatus.BAD_REQUEST,
                f"Invalid params: params._meta {LOG_LEVEL_META_KEY} must be one of {', '.join(LOG_LEVELS)}",
                INVALID_PARAMS,
                request_id=rpc_request.id,
            )
    return None


def _check_standard_headers(request: web.Request, rpc_request: JSONRPCRequest, served_version: str) -> Refused | None:
    """Check that ``Mcp-Method`` and ``Mcp-Name`` are present and match the body, at the versions that define them.

    2026-07-28, Streamable HTTP, Server Validation: servers "MUST reject requests where the values specified in the
    headers do not match the corresponding values in the request body", with 400 and HeaderMismatch, also when a
    required header is missing or contains invalid characters. Header values are case-sensitive (Case Sensitivity).
    A repeated header is malformed. A request whose body has no string name or uri skips the ``Mcp-Name`` check:
    its method rejects the params.
    """
    if not VERSION_RULES[served_version].standard_headers:
        return None

    method = _single_header(request, MCP_METHOD_HEADER)
    if isinstance(method, _Malformed):
        return _header_mismatch(method.message, rpc_request)
    if method != rpc_request.method:
        return _header_mismatch(
            f"Header mismatch: {MCP_METHOD_HEADER} header does not match the request method", rpc_request
        )

    name_param = _NAME_PARAMS.get(rpc_request.method)
    params = rpc_request.params or {}
    if name_param is None or not isinstance(body_name := params.get(name_param), str):
        return None
    name = _single_header(request, MCP_NAME_HEADER, encoded=True)
    if isinstance(name, _Malformed):
        return _header_mismatch(name.message, rpc_request)
    if name != body_name:
        return _header_mismatch(
            f"Header mismatch: {MCP_NAME_HEADER} header does not match params.{name_param}", rpc_request
        )
    return None


@dataclass(frozen=True, slots=True)
class _Malformed:
    """A standard header that is missing, repeated or does not decode; ``message`` says which."""

    message: str


def _single_header(request: web.Request, name: str, *, encoded: bool = False) -> str | _Malformed:
    """The value of header ``name``, decoded from the Base64 sentinel format if ``encoded`` allows it.

    2026-07-28, Streamable HTTP, Value Encoding: a plain value is visible ASCII, space or tab; the markers
    are case-sensitive.
    """
    values = request.headers.getall(name, None)
    if not values:
        return _Malformed(f"Header mismatch: {name} header is missing")
    if len(values) > 1:
        return _Malformed(f"Header mismatch: {name} header is repeated")
    value: str = values[0]
    if not all(" " <= char <= "~" or char == "\t" for char in value):
        return _Malformed(f"Header mismatch: {name} header contains invalid characters")
    if not (encoded and value.startswith(_BASE64_PREFIX) and value.endswith(_BASE64_SUFFIX)):
        return value
    not_base64 = _Malformed(f"Header mismatch: {name} header is not Base64-encoded UTF-8")
    # "=?base64?=" matches both markers, which overlap in it
    if len(value) < len(_BASE64_PREFIX) + len(_BASE64_SUFFIX):
        return not_base64
    try:
        return base64.b64decode(value[len(_BASE64_PREFIX) : -len(_BASE64_SUFFIX)], validate=True).decode()
    except (binascii.Error, UnicodeDecodeError):
        return not_base64


def _header_mismatch(message: str, rpc_request: JSONRPCRequest) -> Refused:
    return _refused(HTTPStatus.BAD_REQUEST, message, HEADER_MISMATCH, request_id=rpc_request.id)


def _accepts_json(request: web.Request) -> bool:
    return any(media_type.startswith(CONTENT_TYPE_JSON) for media_type in _accepted_types(request))


def _accepts_sse(request: web.Request) -> bool:
    return any(media_type.startswith(CONTENT_TYPE_SSE) for media_type in _accepted_types(request))


def _accepted_types(request: web.Request) -> list[str]:
    accept = request.headers.get(hdrs.ACCEPT)
    if accept is None:
        return []
    return [media_type.strip() for media_type in accept.split(",")]


async def _read_body(request: web.Request) -> bytes | None:
    """The body of ``request``, or None when it is larger than the server takes.

    aiohttp enforces the application's ``client_max_size`` (1 MiB by default) while it reads the body, before
    ``MAXIMUM_MESSAGE_SIZE`` can be checked.

    The bytes are not decoded here: the JSON parser reads them as UTF-8, whatever ``charset`` Content-Type declares,
    and refuses other bytes as invalid JSON. 2026-07-28, Transports, Messages: "JSON-RPC messages MUST be UTF-8
    encoded."
    """
    try:
        body = await request.read()
    except web.HTTPRequestEntityTooLarge:
        return None
    return None if len(body) > MAXIMUM_MESSAGE_SIZE else body


def _is_json_content(request: web.Request) -> bool:
    content_type = request.headers.get(hdrs.CONTENT_TYPE)
    if content_type is None:
        return False
    return any(part.strip() == CONTENT_TYPE_JSON for part in content_type.split(";")[0].split(","))


def _refused(
    status: HTTPStatus,
    message: str,
    code: int = INVALID_REQUEST,
    request_id: RequestId | None = None,
    data: object = None,
) -> Refused:
    return Refused(status=status, error=ErrorData(code=code, message=message, data=data), request_id=request_id)
