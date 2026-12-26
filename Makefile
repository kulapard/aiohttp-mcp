.PHONY: install build clean publish test test-floors crap crap-check mutation mutation-all lint env sandcastle

# Load environment variables from .env file if it exists
-include .env
export

all: crap lint

# Create and activate virtual environment
venv:
	uv venv
	@echo "Activate with: source .venv/bin/activate"

# Generate .env file from template if it doesn't exist
env-file:
	@if [ -f .env ]; then \
		echo "Error: .env file already exists. Please edit it directly."; \
		exit 1; \
	else \
		cp .env.example .env; \
		echo "Created .env file from template. Please edit it with your PyPI token."; \
	fi

# Install the development dependencies and the pre-commit git hook.
# Worktrees share the hook, and pre-commit writes the path of the virtualenv it is installed from into it. Git runs the
# hook at the root of the checkout of the commit, so a relative path makes each checkout use its own virtualenv (#291)
install: HOOK = "$$(git rev-parse --git-common-dir)/hooks/pre-commit"
install:
	uv sync --all-extras
	uv run pre-commit install
	perl -pi -e 's|^INSTALL_PYTHON=.*|INSTALL_PYTHON=.venv/bin/python|' $(HOOK)
	@grep -qx 'INSTALL_PYTHON=.venv/bin/python' $(HOOK) || { echo "Error: INSTALL_PYTHON is not .venv/bin/python in" $(HOOK); exit 1; }

# Build the package
build:
	uv build

# Clean build artifacts
clean:
	rm -rf `find . -name __pycache__`
	rm -f `find . -type f -name '*.py[co]' `
	rm -f `find . -type f -name '*~' `
	rm -f `find . -type f -name '.*~' `
	rm -rf `find . -name ".cache"`
	rm -rf `find . -name ".pytest_cache"`
	rm -rf `find . -name ".ruff_cache"`
	rm -rf htmlcov
	rm -rf *.egg-info
	rm -f .coverage
	rm -f coverage.json
	rm -f .coverage.*
	rm -rf mutants
	rm -rf build
	rm -rf dist

# Publish to PyPI (requires PyPI token in .env file)
publish:
	@if [ ! -f .env ]; then \
		echo "Error: .env file not found. Run 'make env' to create it from template."; \
		exit 1; \
	fi
	uv build
	uv publish

# Run tests
test:
	uv run pytest

# Run the suite on Python 3.11 with the lowest direct runtime dependencies pyproject.toml allows, in a temporary
# environment. The dev dependency mcp needs a newer pydantic, so it and its interop tests stay out.
# --python keeps uv off .venv, also when it is active. -c pins every runtime dependency, so no test tool can lift one.
# The test tools are pytest and the two plugins [tool.pytest.ini_options] needs (pytest-asyncio for asyncio_mode,
# pytest-cov for --cov): add a plugin the suite needs here too
test-floors:
	@set -eu; \
	dir=$$(mktemp -d); \
	trap 'rm -rf "$$dir"' EXIT; \
	trap 'exit 1' HUP INT TERM; \
	python="$$dir/venv/bin/python"; \
	set -x; \
	uv venv --python 3.11 "$$dir/venv"; \
	uv pip compile pyproject.toml --python "$$python" --resolution lowest-direct -o "$$dir/floors.txt"; \
	"$$python" scripts/floors.py "$$dir/floors.txt"; \
	uv pip install --python "$$python" -e . -c "$$dir/floors.txt" pytest pytest-asyncio pytest-cov; \
	"$$python" -m pytest --ignore=tests/test_mcp_client_interop.py

# Run tests, then check the CRAP score of every function
crap:
	uv run pytest
	$(MAKE) crap-check

# Check the CRAP score of every function on the coverage data of the last test run (.coverage)
crap-check:
	uv run coverage json -q -o coverage.json
	uv run scripts/crap.py coverage.json

# Run the tests on the mutants of the functions changed since master, and check that they notice each one.
# From scratch: mutmut keeps a verdict of an earlier run that a change it does not track, as in tests/utils.py, may flip
mutation:
	rm -rf mutants
	uv run scripts/mutation.py

# The same on every mutant of the package
mutation-all:
	rm -rf mutants
	uv run scripts/mutation.py --all

cov-dev:
	@uv run pytest --cov-report=html
	@open -n "file://`pwd`/htmlcov/index.html"

# Run linting
lint: pre-commit ty

ty:
	uv run ty check

pre-commit:
	uv run pre-commit run --all-files

pre-commit-update:
	uv run pre-commit autoupdate

# Let agents revise the Sandcastle pull requests whose review asks for changes, then work on the open issues labelled
# Sandcastle and ready-for-agent, and open a pull request for each. Needs TYPESAFE_API_KEY
sandcastle: .sandcastle/node_modules
	.sandcastle/node_modules/.bin/tsx .sandcastle/main.mts

.sandcastle/node_modules: .sandcastle/package-lock.json
	npm ci --prefix .sandcastle
	@touch $@

# Create a new release
release: clean build publish

# Show help
help:
	@echo "Available commands:"
	@echo "  make venv       - Create virtual environment"
	@echo "  make env        - Generate .env file from template (if not exists)"
	@echo "  make install    - Install the development dependencies and the pre-commit git hook"
	@echo "  make build      - Build the package using uv build"
	@echo "  make clean      - Clean build artifacts"
	@echo "  make publish    - Publish to PyPI (requires UV_PUBLISH_TOKEN in .env)"
	@echo "  make test       - Run tests"
	@echo "  make test-floors - Run tests on Python 3.11 with the lowest dependencies allowed"
	@echo "  make crap       - Run tests, then check the CRAP score of every function"
	@echo "  make mutation   - Check that the tests notice the mutants of the functions changed since master"
	@echo "  make mutation-all - The same for every mutant of the package"
	@echo "  make lint       - Run linting"
	@echo "  make format     - Format code"
	@echo "  make sandcastle - Run agents on the open issues labelled Sandcastle and ready-for-agent"
	@echo "  make release    - Create a new release (clean, build, publish)"
	@echo ""
	@echo "Example runners:"
	@echo "  make run-server              - Run basic MCP server"
	@echo "  make run-server              - Run basic MCP server"
	@echo "  make run-server-auth         - Run auth example server"
	@echo "  make run-server-context      - Run context example server"
	@echo "  make run-server-custom       - Run custom handler server"
	@echo "  make run-server-subapp       - Run sub-application server"
	@echo "  make run-client              - Run MCP client"
	@echo "  make run-inspector           - Run MCP inspector"

run-inspector:
	npx @modelcontextprotocol/inspector

run-client:
	uv run examples/client.py

run-server:
	uv run examples/server.py

run-server-auth:
	uv run examples/server_auth.py

run-server-context:
	uv run examples/server_context.py

run-server-custom:
	uv run examples/server_custom.py

run-server-subapp:
	uv run examples/server_subapp.py
