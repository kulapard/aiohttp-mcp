# CLAUDE.md

aiohttp-mcp is a Python 3.11+ library that serves the Model Context Protocol (MCP) on aiohttp. It implements the protocol itself: `mcp` is a dev dependency, used only as a client in tests and examples.

This file holds what the code does not show. How a module works is in its docstrings and comments, behaviour for users in `docs/*.md`, decisions in `docs/adr/`, terms in `GLOSSARY.md`: read those of the area you change.

## Commands

- **Install**: `make install`, in each worktree: it runs `uv sync --all-extras` and installs the pre-commit git hook
- **Test**: `uv run pytest`, one file: `uv run pytest tests/test_<module>.py`
- **Lint**: `make lint` (pre-commit with ruff, ty). Run it before every commit; do not commit code that fails it
- **CRAP score**: `make crap` runs the tests, then checks that every function of `aiohttp_mcp/` scores below 8 (complexity 7 at most, and covered). CI checks it on every Python version
- **Mutation gate**: `make mutation` runs the tests on the mutants of the functions of `aiohttp_mcp/` changed since `origin/master`, and fails on each one they do not notice. CI runs it on PRs, and `make mutation-all`, every mutant, on master. A PR that deletes or weakens tests needs `make mutation-all` before the merge: start it on the branch with `gh workflow run ci.yml --ref <branch>`, once the PR run of the last commit is in progress or done. Only one run of a branch can wait, and a newer one cancels it: a full run would cancel a waiting PR run, and does not count for the required `check`. If that happened, `gh run rerun <PR run>`. Do not run either locally: push and let CI decide. If CI names surviving mutants, run only those, all in one command: `uv run mutmut run <mutant>...`, then `uv run mutmut show <mutant>` prints the change of one. An edit of a function renumbers its mutants: run them all then, `uv run mutmut run '<function>__mutmut_*'`, with the function as in the name of the mutant. One exception: the implementing and revising agents of Sandcastle and the Repo Assistant, which do not see CI, run `make mutation` once before each commit. A mutant that survives on master is handled in the next PR, and no release is made until master is green. Handle a surviving mutant in this order: simplify the code if the changed part has no effect; add a test if a client or an application can see the change; otherwise `# pragma: no mutate` with the reason, last because it covers its whole line
- **Sandcastle**: agents that work on the open issues labelled `Sandcastle` and `ready-for-agent`, and open a pull request for each. The maintainer runs them from another, private repository. An issue with an open design decision goes back to `needs-triage` (`docs/agents/decided-design.md`). Another agent verifies most branches before the pull request; one with open findings is a draft for the maintainer. `.sandcastle/` has what these agents read here: `checks.md`, the commands before a commit and the verifier's test command, and `CODING_STANDARDS.md`. Keep both in step with this file
- **Repo Assistant**: `.github/workflows/repo-assistant.yml` runs Claude twice a day on the maintainer's subscription: it triages new issues, and opens one draft pull request at most, for a bug labelled `ready-for-agent` or an improvement. Its prompts are in `.github/repo-assistant/`. The sessions never write to GitHub; `scripts/repo_assistant.py` decides what they read and checks what they return
- **CI Doctor**: `.github/workflows/ci-doctor.yml` runs Claude on the maintainer's subscription when Build fails on master: it opens an issue `[ci] ...` with the likely root cause and next steps. It only diagnoses. Its prompt is `.github/ci-doctor/diagnose.md`; the session never writes to GitHub, and `scripts/ci_doctor.py` checks what it returns

Run Python tools and scripts with `uv run`.

## Modules

In `aiohttp_mcp/`, in the order a request passes them:

- `app.py`: `AppBuilder`, `build_mcp_app()` (standalone) and `setup_mcp_subapp()` (into an existing application)
- `origin.py`: the Origin check, before anything else
- `streamable_http_endpoint.py`: the one handler of each HTTP request; cancellation, subscriptions, shutdown
- `admission.py`: `admit()` serves or refuses a POST, and at which served version
- `protocol/server.py`: `MCPServer`, the JSON-RPC dispatch
- `protocol/registry.py`: registers and runs tools, resources and prompts
- `streamable_http.py`: writes the response, as JSON or an SSE stream

Around them:

- `core.py`: `AiohttpMCP`, the public class with the decorators
- `protocol/contract.py`: `Contract`, what the annotations of a function promise: input and output schema, argument validation, the data of a result
- `protocol/func_metadata.py`: resolves signatures
- `protocol/context.py`: `Context`, the request context tools use
- `protocol/models.py`: the MCP models and `VERSION_RULES`
- `protocol/versions/`: the classes of each version, one module per version, and the conversion of a result to them
- `utils/discover.py`: imports modules to find decorated functions

## Rules

- Protocol facts come from the MCP specification text, not from issues, PRs or the `mcp` SDK. Quote the section when code or a test depends on it.
- Behaviour that changes with the served version is a field of `VERSION_RULES`, never a version check. The fields of an entity go in the classes of each version that defines them, `protocol/versions/v<version>.py`: full and independent sets, no inheritance between versions; what replaces a class a version does not have is next to them. `tests/test_version_classes.py` compares them with the official `schema.json`.
- Admission reads HTTP; nothing in `protocol/` does. `MCPServer` gets the served version as an argument, and converts what the registry returns to it; `Registry` never sees a version.
- Annotations decide the data a function receives and a client gets, at every version; the version decides only the packaging (ADR 0005). `Contract` never sees a version.
- The server keeps no state between requests, at any version (ADR 0003).
- In SSE mode a response waits for the first message of its request before it opens a stream, at every version (ADR 0002).
- A callable or annotation either works or is refused at registration with `InvalidSignature`: an allowlist of supported forms, on the signature `resolved_signature` returns (ADR 0004). Nothing else reads annotations; no private pydantic API, no frame inspection.
- Runtime dependencies are `aiohttp`, `aiohttp-sse` and `pydantic` only. A change that needs a newer release raises the lower bound in `pyproject.toml`.
- Known limits are listed in #239, open 1.x work in #175.

## Testing

- Before you write a test, look for the one that checks the same behaviour, and add a row to it. Parametrize by version, response mode or kind (tool, resource, prompt) only where the code tells them apart; for each kind of result one test runs at every version (ADR 0005).
- An admission rule is a table row in `tests/test_admission.py`, not a transport test. HTTP tests keep one test per kind of decision, to check the wiring.
- Build the headers of raw requests with `rpc_headers(version, message)` from `tests/utils.py`.
- `tests/test_mcp_client_interop.py` drives the server with the official client over real HTTP.
- Test disconnects as `tests/test_disconnect.py` does, on `web.AppRunner` defaults and with `handler_cancellation=True`: `TestServer` alone covers only the second.
- `make test-floors` runs the suite on Python 3.11 with the lowest dependencies allowed, without `mcp`, in a temporary environment. The CI job `test-floors` calls it. `uv sync` and `uv run` do not fit: they install the dev dependency `mcp`, which lifts pydantic above the floor.

## Documentation Policy

Docs ship in the same PR as the change. Each fact has one home:

- **`CHANGELOG.md`**: an entry under `[Unreleased]` for every meaningful change
- **`README.md`**: what a first run needs, requirements, and the list of the pages in `docs/`. A new feature goes here only if a first run needs it. Links are absolute, since PyPI shows this file
- **`docs/<page>.md`**: public API, behaviour users see. Links between pages are relative
- **`CONTRIBUTING.md`**: setup and checks for contributors
- **Docstrings and comments**: how the code works, and why
- **`docs/adr/`**: a decision that is hard to reverse, surprising and a real trade-off
- **`CLAUDE.md`**: only a new command, module or rule that spans modules. Implementation details do not go here

## Agent docs

- Issues and specs are GitHub Issues of `kulapard/aiohttp-mcp`, via `gh`: `docs/agents/issue-tracker.md`
- Triage labels: `docs/agents/triage-labels.md`; what `ready-for-agent` needs: `docs/agents/decided-design.md`
- Glossary and ADRs, how to use them: `docs/agents/domain.md`
- Before dispatching a worker, start its spec from `docs/agents/worker-brief.md` (implement an issue) or `docs/agents/review-brief.md` (review a PR)
- The OpenHands reviewer of pull requests takes its focus from `.agents/skills/custom-codereview-guide.md`
