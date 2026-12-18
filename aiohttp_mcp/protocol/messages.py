"""Session and event message types for MCP transport layer.

Replaces mcp.shared.message and mcp.server.streamable_http event types.
"""

from __future__ import annotations

import abc
import uuid
from collections import defaultdict, deque
from collections.abc import Awaitable, Callable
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
    found: the one the request names, or 2025-03-26 if it names none. In a legacy
    session the server serves the version agreed at ``initialize`` instead.
    """

    related_request_id: RequestId | None = None
    request: Request | None = None
    served_version: str | None = None


@dataclass
class SessionMessage:
    """A JSON-RPC message with optional metadata, as passed through transport streams."""

    message: JSONRPCMessage
    metadata: ServerMessageMetadata | None = field(default=None)


@dataclass
class EventMessage:
    """A JSON-RPC message with an optional event ID for SSE resumability."""

    message: JSONRPCMessage
    event_id: str | None = None


class EventStore(abc.ABC):
    """Abstract base class for event stores supporting resumability.

    One store serves every session of the process. The transport scopes each stream ID
    by session, so a store treats stream IDs as opaque keys.

    MCP spec 2026-07-28 removes SSE resumability and `Last-Event-ID`, so event stores
    apply only to clients on earlier protocol versions.
    """

    @abc.abstractmethod
    async def store_event(self, stream_id: str | RequestId, message: JSONRPCMessage) -> str:
        """Store an event and return its event ID. Event IDs must be unique across all streams."""
        ...

    @abc.abstractmethod
    async def replay_events_after(
        self,
        last_event_id: str,
        send_callback: Callable[[EventMessage], Awaitable[None]],
    ) -> str | None:
        """Replay events after the given event ID.

        Returns the ID of the stream the event belongs to, even when no events follow it.
        Returns None only for an unknown event ID: the server then answers 400 Bad Request.
        An exception makes the server answer 500 Internal Server Error.
        """
        ...


class InMemoryEventStore(EventStore):
    """In-memory event store for SSE resumability.

    Stores events in memory, keyed by stream ID. Each event gets a unique
    UUID-based event ID. Suitable for single-process deployments and testing.

    Keeps at most ``max_events`` events across all streams and evicts the oldest
    first. A client resuming from an evicted event gets 400 Bad Request.

    For production deployments with multiple processes or persistence needs,
    implement a custom EventStore backed by Redis, a database, etc.
    """

    def __init__(self, max_events: int = 10_000) -> None:
        if max_events < 1:
            raise ValueError("max_events must be at least 1")
        self.max_events = max_events
        self._events_by_stream: dict[str, deque[tuple[str, JSONRPCMessage]]] = defaultdict(deque)
        self._event_id_to_stream: dict[str, str] = {}
        self._event_ids_oldest_first: deque[str] = deque()

    async def store_event(self, stream_id: str | RequestId, message: JSONRPCMessage) -> str:
        event_id = uuid.uuid4().hex
        key = str(stream_id)
        self._events_by_stream[key].append((event_id, message))
        self._event_id_to_stream[event_id] = key
        self._event_ids_oldest_first.append(event_id)
        if len(self._event_ids_oldest_first) > self.max_events:
            self._evict_oldest()
        return event_id

    def _evict_oldest(self) -> None:
        oldest_id = self._event_ids_oldest_first.popleft()
        stream_id = self._event_id_to_stream.pop(oldest_id)
        events = self._events_by_stream[stream_id]
        events.popleft()
        if not events:
            del self._events_by_stream[stream_id]

    async def replay_events_after(
        self,
        last_event_id: str,
        send_callback: Callable[[EventMessage], Awaitable[None]],
    ) -> str | None:
        stream_id = self._event_id_to_stream.get(last_event_id)
        if stream_id is None:
            return None

        events = list(self._events_by_stream[stream_id])
        start_index = next(i for i, (eid, _) in enumerate(events) if eid == last_event_id) + 1
        for event_id, message in events[start_index:]:
            await send_callback(EventMessage(message, event_id))

        return stream_id
