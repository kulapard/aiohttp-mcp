# Coding Standards

What to hold a change against in review. `CLAUDE.md` has the rules of the project (protocol facts, `VERSION_RULES`, `Contract`, admission, dependencies, testing, where docs go) and `docs/adr/` its decisions: they apply too and are not repeated here. ruff and ty check formatting, imports, types and complexity, so leave those to `make lint`.

## Scope

- Every new parameter, field, option, timeout or abstraction answers a requirement of the issue or a failure that can happen. Remove one that does not.
- Use what the repo has, then the standard library, then an installed dependency, and only then new code.
- The change is complete: callers, tests, fixtures, configuration and docs follow it.
- Never simplify away validation of client input, protection against data loss, or a security check.
- A decision in an ADR or a merged PR stands. Look for one (`git log -- <path>`) before changing behaviour that looks wrong.

## Specification

Protocol behaviour matches the text of the MCP specification: https://modelcontextprotocol.io/specification/2026-07-28 and https://modelcontextprotocol.io/specification/2025-11-25. That text is the source of truth, over issues, pull requests and the `mcp` SDK.

## Style

- Use the terms of `GLOSSARY.md` in names, docstrings, errors and tests, and none it lists under _Avoid_.
- A comment or docstring says what the code cannot: the reason, the constraint, the section of the MCP specification or the RFC, the issue (`#184`). Remove one that restates the code.
- Private names start with `_`. A constant that does not change is a `frozenset` or a tuple.
- `Any` is for data that has no type yet, such as JSON from a client or the callable of an application. `# ty: ignore` and `# noqa` name their code, and give the reason where it is not obvious.
- An error message says what is wrong and names the function, parameter or header.

## Testing

- A bug fix has a test that fails without it. New branches, parsers and security checks have tests of their own.
- Test what a client or an application sees, not private methods, unless the function is a unit with rules of its own.
- The name of a test says the behaviour: `test_refused_registration_does_not_warn_of_overwriting`. Cases that differ in data only are `pytest.param(..., id="...")` rows of one test.
- Compare the whole result, or the exact message, rather than a part of it: a surviving mutant is often an assertion that is too loose.
- An expected value comes from a source other than the code: the specification, a worked example, a known literal. One computed the way the code does it can never fail.
- A mock returns, raises and sends only what the real dependency does.
- Write one test, then the code that passes it, then the next test. Tests written all at once check imagined behaviour.
- Wait for an event, not for a fixed time. Poll only for a state that has no event.

## Architecture

- A rule has one home: before adding a check, find the module that owns the decision (Modules in `CLAUDE.md`).
- Nothing blocks the event loop, and no task outlives the request or application that started it.
- A broad `except` logs the traceback or raises again. `asyncio.CancelledError` goes on; code that stops it says in a comment whose cancellation it is.
- A change of the public API (what `aiohttp_mcp/__init__.py` exports, and the parameters of it) is one the issue asks for.
