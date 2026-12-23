import asyncio
from collections.abc import AsyncGenerator
from contextlib import AsyncExitStack, asynccontextmanager
from typing import Self

from anthropic import Anthropic
from anthropic.types import (
    AssistantMessageParam,
    ContentBlock,
    MessageParam,
    TextBlock,
    ToolParam,
    ToolResultBlockParam,
    ToolUseBlock,
    UserMessageParam,
)
from dotenv import load_dotenv
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

load_dotenv()  # load environment variables from .env

MCP_SERVER_URL = "http://localhost:8080/mcp"
ANTHROPIC_MODEL = "claude-sonnet-5-5"
MAX_TOKENS = 1000


class MCPClient:
    def __init__(self: Self):
        # Initialize session and client objects
        self.session: ClientSession | None = None
        self.exit_stack: AsyncExitStack = AsyncExitStack()
        self.anthropic: Anthropic = Anthropic()

    @asynccontextmanager
    async def connect(self, url: str) -> AsyncGenerator[None, None]:
        async with streamable_http_client(url) as (read_stream, write_stream):
            async with ClientSession(read_stream, write_stream) as session:
                self.session = session

                await session.initialize()
                # List available tools
                response = await self.session.list_tools()
                tools = response.tools
                print("\nConnected to server with tools:", [tool.name for tool in tools])
                yield

    async def process_query(self, query: str) -> str:
        """Process a query using Claude and available tools"""
        assert self.session, "Session not initialized"

        # Prepare the initial message
        messages: list[MessageParam] = [
            UserMessageParam(
                role="user",
                content=query,
            )
        ]

        tools_list = await self.session.list_tools()
        available_tools = [
            ToolParam(
                name=tool.name,
                description=tool.description or "",
                input_schema=tool.input_schema,
            )
            for tool in tools_list.tools
        ]

        # Initial Claude API call
        response = self.anthropic.messages.create(
            model=ANTHROPIC_MODEL,
            max_tokens=MAX_TOKENS,
            messages=messages,
            tools=available_tools,
        )

        # Process response and handle tool calls
        final_text: list[str] = []

        assistant_message_content: list[ContentBlock] = []
        for content in response.content:
            if isinstance(content, TextBlock):
                final_text.append(content.text)
                assistant_message_content.append(content)
            elif isinstance(content, ToolUseBlock):
                tool_name = content.name
                tool_args = content.input

                # Execute tool call
                call_tool_result = await self.session.call_tool(tool_name, tool_args)
                final_text.append(f"[Calling tool {tool_name} with args {tool_args}]")

                assistant_message_content.append(content)
                messages.append(
                    AssistantMessageParam(
                        role="assistant",
                        content=assistant_message_content,
                    )
                )
                messages.append(
                    UserMessageParam(
                        role="user",
                        content=[
                            ToolResultBlockParam(
                                type="tool_result",
                                tool_use_id=content.id,
                                content=call_tool_result.content,  # type: ignore[typeddict-item]  # ty: ignore[invalid-argument-type]
                            )
                        ],
                    )
                )

                # Get next response from Claude
                response = self.anthropic.messages.create(
                    model=ANTHROPIC_MODEL,
                    max_tokens=MAX_TOKENS,
                    messages=messages,
                    tools=available_tools,
                )
                content = response.content[0]
                if isinstance(content, TextBlock):
                    final_text.append(content.text)
                else:
                    raise TypeError(f"Expected TextBlock type, got {type(content)}")

        return "\n".join(final_text)

    async def chat_loop(self) -> None:
        """Run an interactive chat loop"""
        print("\nMCP Client Started!")
        print("Type your queries or 'quit' to exit.")

        while True:
            try:
                query = input("\nQuery: ").strip()  # noqa: ASYNC250 - nothing else runs while it waits for the user

                if query.lower() == "quit":
                    break

                response = await self.process_query(query)
                print("\n" + response)

            except Exception as e:  # noqa: BLE001 - shows any error to the user and goes on
                print(f"\nError: {e!s}")

    async def cleanup(self) -> None:
        """Clean up resources"""
        await self.exit_stack.aclose()


async def main() -> None:
    client = MCPClient()
    try:
        async with client.connect(MCP_SERVER_URL):
            await client.chat_loop()
    finally:
        await client.cleanup()


if __name__ == "__main__":
    asyncio.run(main())
