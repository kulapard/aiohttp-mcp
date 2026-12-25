"""Tests for aiohttp_mcp.protocol.context — Context, contextvars, and find_context_kwarg."""

from __future__ import annotations

import inspect
import types
from collections.abc import Callable
from typing import Any
from unittest.mock import AsyncMock

import pytest

from aiohttp_mcp.protocol.context import (
    Context,
    RequestContext,
    find_context_kwarg,
    get_current_context,
    set_current_context,
)
from aiohttp_mcp.protocol.func_metadata import resolved_signature
from aiohttp_mcp.protocol.models import LoggingLevel

# ---------------------------------------------------------------------------
# Context properties
# ---------------------------------------------------------------------------


async def test_app_property_raises_without_request() -> None:
    ctx = Context()
    with pytest.raises(RuntimeError, match="No HTTP request context available"):
        _ = ctx.app


async def test_request_id_from_context() -> None:
    ctx = Context(RequestContext(request_id="req-123"))
    assert ctx.request_id == "req-123"


# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------


async def test_log_no_sender() -> None:
    """log() is a no-op when send_notification is None."""
    ctx = Context()
    # Should not raise
    await ctx.log("info", "msg")


async def test_log_with_logger_name() -> None:
    sender = AsyncMock()
    ctx = Context(RequestContext(log_level="debug"), send_notification=sender)
    await ctx.log("info", "test message", logger_name="my.logger")
    sender.assert_called_once_with(
        "notifications/message",
        {"level": "info", "data": "test message", "logger": "my.logger"},
    )


async def test_log_levels() -> None:
    sender = AsyncMock()
    ctx = Context(RequestContext(log_level="debug"), send_notification=sender)
    await ctx.debug("d")
    await ctx.info("i")
    await ctx.warning("w")
    await ctx.error("e")
    assert sender.call_count == 4


@pytest.mark.parametrize("min_level", [None, "debug"])
async def test_log_at_an_unknown_level_raises(min_level: LoggingLevel | None) -> None:
    """Whether or not the request asks for log messages, so a tool's mistake shows at every version."""
    ctx = Context(RequestContext(log_level=min_level), send_notification=AsyncMock())
    levels = "debug, info, notice, warning, error, critical, alert, emergency"
    with pytest.raises(ValueError, match=f"^Unknown log level: 'verbose'; expected one of {levels}$"):
        await ctx.log("verbose", "m")  # type: ignore[arg-type]


async def test_log_at_a_level_outside_the_helpers() -> None:
    sender = AsyncMock()
    ctx = Context(RequestContext(log_level="notice"), send_notification=sender)
    await ctx.log("info", "dropped")
    await ctx.log("critical", "sent")
    sender.assert_called_once_with("notifications/message", {"level": "critical", "data": "sent"})


async def test_log_without_level_is_a_no_op() -> None:
    """A request that asks for no log messages gets none."""
    sender = AsyncMock()
    ctx = Context(RequestContext(), send_notification=sender)
    await ctx.error("e")
    sender.assert_not_called()


# ---------------------------------------------------------------------------
# Progress reporting
# ---------------------------------------------------------------------------


async def test_report_progress_no_sender() -> None:
    ctx = Context()
    # Should not raise
    await ctx.report_progress(0.5)


@pytest.mark.parametrize("token", ["tok-1", 0, ""])
async def test_report_progress_sends_progress_token(token: str | int) -> None:
    sender = AsyncMock()
    ctx = Context(RequestContext(request_id="req-1", progress_token=token), send_notification=sender)
    await ctx.report_progress(0.5, total=1.0, message="halfway")
    sender.assert_called_once_with(
        "notifications/progress",
        {"progressToken": token, "progress": 0.5, "total": 1.0, "message": "halfway"},
    )


async def test_report_progress_without_progress_token() -> None:
    sender = AsyncMock()
    ctx = Context(RequestContext(request_id="req-1"), send_notification=sender)
    await ctx.report_progress(0.3)
    sender.assert_not_called()


# ---------------------------------------------------------------------------
# Resource reading
# ---------------------------------------------------------------------------


async def test_read_resource_raises_without_reader() -> None:
    ctx = Context()
    with pytest.raises(RuntimeError, match=r"^read_resource is not available outside of a server request$"):
        await ctx.read_resource("res://x")


async def test_read_resource_calls_reader() -> None:
    reader = AsyncMock(return_value=["content"])
    ctx = Context(read_resource=reader)
    result = await ctx.read_resource("res://x")
    reader.assert_called_once_with("res://x")
    assert result == ["content"]


# ---------------------------------------------------------------------------
# contextvars: set/get
# ---------------------------------------------------------------------------


async def test_set_and_get_current_context() -> None:
    ctx = Context()
    set_current_context(ctx)
    try:
        assert get_current_context() is ctx
    finally:
        set_current_context(None)


async def test_get_current_context_raises_when_unset() -> None:
    set_current_context(None)
    with pytest.raises(ValueError, match=r"^No MCP context is currently set$"):
        get_current_context()


# ---------------------------------------------------------------------------
# find_context_kwarg
# ---------------------------------------------------------------------------


def context_kwarg(fn: Callable[..., Any]) -> str | None:
    """``find_context_kwarg`` of ``fn``'s resolved signature, as registration calls it."""
    return find_context_kwarg(resolved_signature(fn, "Tool 'fn'"))


def test_find_context_kwarg_found() -> None:
    def fn(x: int, ctx: Context) -> None: ...

    assert context_kwarg(fn) == "ctx"


def test_find_context_kwarg_not_found() -> None:
    def fn(x: int, y: str) -> None: ...

    assert context_kwarg(fn) is None


def test_find_context_kwarg_no_annotation() -> None:
    def fn(x) -> None: ...  # type: ignore[no-untyped-def]

    assert context_kwarg(fn) is None


def test_find_context_kwarg_union_type() -> None:
    def fn(ctx: Context | None) -> None: ...

    assert context_kwarg(fn) == "ctx"


@pytest.mark.parametrize("optional", [False, True])
def test_find_context_kwarg_generic_alias_of_context(optional: bool) -> None:
    def fn(x: int, ctx: Context) -> None: ...

    alias = types.GenericAlias(Context, (int,))
    fn.__annotations__["ctx"] = alias | None if optional else alias

    # Not through resolved_signature: Context takes no type parameters, so before Python 3.15 the alias does not resolve
    assert find_context_kwarg(inspect.signature(fn)) == "ctx"
