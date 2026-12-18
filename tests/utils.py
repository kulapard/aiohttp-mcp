import asyncio
from uuid import uuid4

import anyio
from aiohttp import ClientResponse
from mcp.server.streamable_http import EventCallback

from aiohttp_mcp import AiohttpMCP
from aiohttp_mcp.types import EventMessage, EventStore, JSONRPCMessage


def register_mcp_resources(mcp: AiohttpMCP) -> None:
    """Register MCP resources."""

    @mcp.tool()
    def echo_tool(message: str) -> str:
        """Echo a message as a tool"""
        return f"Tool echo: {message}"

    @mcp.resource("echo://{message}", description="Echo a message as a resource. The is template resource")
    def echo_resource(message: str) -> str:
        """Echo a message as a resource. The is template resource"""
        return f"Resource echo: {message}"

    @mcp.resource("config://my-config", description="Return a config resource. This is static resource")
    def config_resource() -> str:
        """Return a config resource. This is static resource"""
        return "This is a config resource"

    @mcp.prompt()
    def echo_prompt(message: str) -> str:
        """Create an echo prompt"""
        return f"Please process this message: {message}"


async def running_tasks_once_settled(floor: int) -> int:
    """Count running tasks, giving tasks that are ending a moment to finish."""
    for _ in range(50):
        if len(asyncio.all_tasks()) <= floor:
            break
        await asyncio.sleep(0.02)
    return len(asyncio.all_tasks())


class InMemoryEventStore(EventStore):
    """Event store that keeps every event and replays the rest of its stream, as an application's store would."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str, JSONRPCMessage | None]] = []

    async def store_event(self, stream_id: str, message: JSONRPCMessage | None) -> str:
        event_id = uuid4().hex
        self.events.append((event_id, stream_id, message))
        return event_id

    async def replay_events_after(self, last_event_id: str, send_callback: EventCallback) -> str | None:
        index = next((i for i, (event_id, _, _) in enumerate(self.events) if event_id == last_event_id), None)
        if index is None:
            return None
        stream_id = self.events[index][1]
        for event_id, event_stream_id, message in self.events[index + 1 :]:
            if event_stream_id == stream_id and message is not None:
                await send_callback(EventMessage(message, event_id))
        return stream_id

    def _event_with(self, text: str) -> tuple[str, str, JSONRPCMessage | None]:
        return next(event for event in self.events if event[2] is not None and text in event[2].model_dump_json())

    def event_id_with(self, text: str) -> str:
        """ID of the stored event whose message contains `text`."""
        return self._event_with(text)[0]

    def stream_id_with(self, text: str) -> str:
        """Stream ID under which the event whose message contains `text` was stored."""
        return self._event_with(text)[1]


async def read_body_until(response: ClientResponse, text: str, timeout: float = 2.0) -> str:
    """Read a response body until it contains `text`, it ends, or `timeout` passes."""
    body = ""
    with anyio.move_on_after(timeout):
        async for chunk in response.content.iter_any():
            body += chunk.decode()
            if text in body:
                break
    return body
