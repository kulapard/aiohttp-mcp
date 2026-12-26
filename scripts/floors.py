"""Check that a constraints file pins every direct runtime dependency to its lower bound in ``pyproject.toml``.

``uv pip compile --resolution lowest-direct`` silently takes the next release when the lower bound is yanked or another
direct dependency needs more, and the suite would then pass above the bound that ``pyproject.toml`` declares.

Usage: ``python scripts/floors.py CONSTRAINTS``; ``make test-floors`` writes the file and runs this before it installs
anything, so only the standard library is there.
"""

import re
import sys
import tomllib
from pathlib import Path

PYPROJECT = Path(__file__).resolve().parent.parent / "pyproject.toml"
_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]*"


def _normalized(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _release(version: str) -> str:
    """``version`` without trailing zeros: 3.0 and 3.0.0 are the same release."""
    return re.sub(r"(\.0)+$", "", version)


def errors(dependencies: list[str], constraints: str) -> list[str]:
    """One message for each of ``dependencies`` that ``constraints`` does not pin to its lower bound."""
    pins = re.findall(rf"^({_NAME})==(\S+)", constraints, re.MULTILINE)
    pinned = {_normalized(name): version for name, version in pins}
    found = []
    for dependency in dependencies:
        name = _normalized(re.findall(_NAME, dependency)[0])
        lower = re.search(r">=\s*([^,;\s]+)", dependency)
        if lower is None:
            found.append(f"{name}: no lower bound in pyproject.toml")
        elif _release(pinned.get(name, "")) != _release(lower[1]):
            found.append(f"{name}: declared >={lower[1]}, resolved {pinned.get(name, 'nothing')}")
    return found


def main(argv: list[str]) -> None:
    if len(argv) != 1:
        raise SystemExit("Usage: python scripts/floors.py CONSTRAINTS")
    dependencies = tomllib.loads(PYPROJECT.read_text())["project"]["dependencies"]
    if found := errors(dependencies, Path(argv[0]).read_text()):
        raise SystemExit("\n".join(found))


if __name__ == "__main__":
    main(sys.argv[1:])
