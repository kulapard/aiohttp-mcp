# aiohttp-mcp

![GitHub Actions Workflow Status](https://img.shields.io/github/actions/workflow/status/kulapard/aiohttp-mcp/ci.yml?branch=master)
[![codecov](https://codecov.io/gh/kulapard/aiohttp-mcp/graph/badge.svg?token=BW3WBM8OVF)](https://codecov.io/gh/kulapard/aiohttp-mcp)
[![pre-commit.ci status](https://results.pre-commit.ci/badge/github/kulapard/aiohttp-mcp/master.svg)](https://results.pre-commit.ci/latest/github/kulapard/aiohttp-mcp/master)
[![PyPI - Version](https://img.shields.io/pypi/v/aiohttp-mcp?color=blue&label=pypi%20package)](https://pypi.org/project/aiohttp-mcp)
[![GitHub pre-release](https://img.shields.io/github/v/release/kulapard/aiohttp-mcp?include_prereleases&label=pre-release)](https://github.com/kulapard/aiohttp-mcp/releases)
[![PyPI Downloads](https://static.pepy.tech/badge/aiohttp-mcp)](https://pepy.tech/projects/aiohttp-mcp)
![PyPI - Python Version](https://img.shields.io/pypi/pyversions/aiohttp-mcp)
![GitHub License](https://img.shields.io/github/license/kulapard/aiohttp-mcp?style=flat&color=blue)

---

Tools for building [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) servers on top of [aiohttp](https://docs.aiohttp.org/).

Implements the MCP protocol natively — no heavy SDK dependencies. Only 3 runtime dependencies: `aiohttp`, `aiohttp-sse`, `pydantic` (see [Requirements](#requirements)).

## Features

- Native MCP protocol implementation: 2026-07-28 and the legacy versions 2025-11-25, 2025-06-18 and 2025-03-26 (see [Protocol 2026-07-28](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/protocol.md#protocol-2026-07-28))
- Streamable HTTP transport, with SSE streaming or JSON responses (see [Response Modes](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/http.md#response-modes))
- Easy integration with aiohttp web applications
- Tool, Resource, and Prompt support with decorator-based registration (see [Tools, Resources and Prompts](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/tools-resources-prompts.md#tools-resources-and-prompts))
- Shared state via `ctx.app` and per-request data via `ctx.request` (see [Context Access](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/context.md#context-access))
- No sessions: any instance of a multi-instance deployment can serve any request (see [No Sessions](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/http.md#no-sessions))
- `Origin` check against DNS rebinding, configured with `allowed_origins` (see [Allowed Origins](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/http.md#allowed-origins))
- Async-first design with full type hints

## Installation

With [uv](https://docs.astral.sh/uv/) package manager:

```bash
uv add aiohttp-mcp
```

Or with pip:

```bash
pip install aiohttp-mcp
```

## Upgrading from 0.7.x

1.0 removes sessions and changes the API: see [Upgrading from 0.7.x](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/upgrading.md) before you upgrade.

## Quick Start

### Basic Server Setup

Create a simple MCP server with a custom tool:

```python
import datetime
from zoneinfo import ZoneInfo

from aiohttp import web

from aiohttp_mcp import AiohttpMCP, build_mcp_app

# Initialize MCP
mcp = AiohttpMCP()


# Define a tool
@mcp.tool()
def get_time(timezone: str) -> str:
    """Get the current time in the specified timezone."""
    tz = ZoneInfo(timezone)
    return datetime.datetime.now(tz).isoformat()


# Create and run the application
app = build_mcp_app(mcp, path="/mcp")
web.run_app(app)
```

### Using as a Sub-Application

You can also use aiohttp-mcp as a sub-application in your existing aiohttp server:

```python
import datetime
from zoneinfo import ZoneInfo

from aiohttp import web

from aiohttp_mcp import AiohttpMCP, setup_mcp_subapp

mcp = AiohttpMCP()


# Define a tool
@mcp.tool()
def get_time(timezone: str) -> str:
    """Get the current time in the specified timezone."""
    tz = ZoneInfo(timezone)
    return datetime.datetime.now(tz).isoformat()


# Create your main application
app = web.Application()

# Add MCP as a sub-application
setup_mcp_subapp(app, mcp, prefix="/mcp")

web.run_app(app)
```

### Client Example

Here's how to create a client that interacts with the MCP server using the `mcp` client library:

```python
import asyncio

from mcp import Client


async def main():
    # Connect to the MCP server (mcp >= 2.3)
    async with Client("http://localhost:8080/mcp") as client:
        # List available tools
        tools = await client.list_tools()
        print("Available tools:", [tool.name for tool in tools.tools])

        # Call a tool
        result = await client.call_tool("get_time", {"timezone": "UTC"})
        print("Current time in UTC:", result.content)


if __name__ == "__main__":
    asyncio.run(main())
```

## Usage

These examples register on the `AiohttpMCP` of the [Quick Start](#quick-start). [Documentation](#documentation) lists the pages with the details.

### Tools, Resources and Prompts

A decorator on `AiohttpMCP` registers a function as a tool, a resource or a prompt:

```python
@mcp.tool()
def add(a: int, b: int) -> int:
    """Add two numbers."""
    return a + b


@mcp.resource("greeting://{name}")
def greeting(name: str) -> str:
    """A greeting for a name."""
    return f"Hello, {name}!"


@mcp.prompt()
def review_code(code: str, language: str = "Python") -> str:
    """Ask for a review of a piece of code."""
    return f"Review this {language} code and list its bugs:\n\n{code}"
```

### Context

Declare `ctx: Context` as a parameter to read the request and the application's shared state, and to send log messages and progress to the client:

```python
from aiohttp_mcp import Context


@mcp.tool()
async def my_tool(query: str, ctx: Context) -> str:
    user_id = ctx.request.headers.get("X-User-ID", "anonymous")
    return f"Result for {user_id}"
```

## Documentation

- [Tools, Resources and Prompts](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/tools-resources-prompts.md): registration, arguments, reading a resource from a tool, server name and version
- [Callable Forms](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/callable-forms.md): which functions and annotations can be registered
- [Results and Errors](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/results.md): structured results, images and audio, what a client gets when something fails
- [Context and Shared Resources](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/context.md): the request, logging, progress, database pools and HTTP clients
- [HTTP and Deployment](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/http.md): SSE and JSON responses, authentication, allowed origins, shutdown
- [Protocol Versions](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/protocol.md): MCP 2026-07-28 and the legacy versions, cancellation, subscriptions, batches
- [Upgrading from 0.7.x](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/upgrading.md)

For more examples, check the [examples](https://github.com/kulapard/aiohttp-mcp/tree/master/examples) directory.

## Requirements

- Python 3.11 or higher
- aiohttp >= 3.11.0, < 4.0.0
- aiohttp-sse >= 3.0, < 4.0.0
- pydantic >= 2.11.0, < 3.0.0

## Contributing

Contributions are welcome! Please feel free to submit a Pull Request. [CONTRIBUTING.md](https://github.com/kulapard/aiohttp-mcp/blob/master/CONTRIBUTING.md) describes the development environment and the checks.

## License

This project is licensed under the MIT License - see the [LICENSE](https://github.com/kulapard/aiohttp-mcp/blob/master/LICENSE) file for details.
