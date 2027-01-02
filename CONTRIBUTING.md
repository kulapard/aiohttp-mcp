# Contributing

Contributions are welcome! Set up the environment, and run the tests and `make lint` before you commit.

## Setup Development Environment

1. Clone the repository:

```bash
git clone https://github.com/kulapard/aiohttp-mcp.git
cd aiohttp-mcp
```

2. Install the development dependencies and the git hook that runs the pre-commit hooks on every commit:

```bash
make install
```

It creates the project's `.venv` itself. The hook runs from the `.venv` of the checkout, so run `make install` in each worktree. Run commands with `uv run`, as the commands below and the Makefile do, without activating it.

`uv.lock` pins the version of every development dependency. After you change the dependencies in `pyproject.toml`, run `uv lock` and commit the file: CI fails if the two do not match.

## Running Tests

```bash
uv run pytest
```

## Checking the CRAP Score

```bash
make crap
```

Runs the tests, then fails if a function of `aiohttp_mcp/` has a CRAP score of 8 or more: complexity² · (1 − coverage)³ + complexity, per function. CI runs the same check on every supported Python version.

## Checking the Tests with Mutants

CI runs `make mutation` on pull requests; you do not need to run it before you push. It changes one thing at a time in the functions of `aiohttp_mcp/` that differ from `origin/master`, and fails if the tests do not notice a change. On master CI runs `make mutation-all`, which covers every function of the package. For a pull request that deletes or weakens tests, a maintainer starts it on the branch, once the run of the last commit is in progress or done: `gh workflow run ci.yml --ref <branch>`.

If the check names mutants, run those and look at the change of each:

```bash
uv run mutmut run <mutant>...
uv run mutmut show <mutant>
```

## Linting

```bash
make lint
```

It runs the pre-commit hooks (ruff, codespell and the file checks) and ty. Every commit must pass it.

## Checking the Package

```bash
make package-check
```

Builds the package, and fails if the sdist or the wheel lacks a file of `aiohttp_mcp/` that git tracks. CI runs it; run it yourself when you change the build settings in `pyproject.toml` or add a file that is not Python.
