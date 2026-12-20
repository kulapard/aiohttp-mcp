"""Message types passed between the transport and the server.

Replaces mcp.shared.message.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aiohttp.web import Request

from .models import JSONRPCMessage
from .typedefs import RequestId


@dataclass
class ServerMessageMetadata:
    """Metadata attached to a message passed between the transport and the server.

    The transport sets ``served_version`` on a client message to the version admission
    found: the one the request names, or 2025-03-26 if it names none.
    """

    related_request_id: RequestId | None = None
    request: Request | None = None
    served_version: str | None = None


@dataclass
class SessionMessage:
    """A JSON-RPC message with optional metadata, as passed through transport streams."""

    message: JSONRPCMessage
    metadata: ServerMessageMetadata | None = field(default=None)
