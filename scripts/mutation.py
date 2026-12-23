"""Check that the tests notice every mutant of the modules under the mutation gate (issue #260).

mutmut changes one thing at a time in the modules ``only_mutate`` lists (``[tool.mutmut]`` in ``pyproject.toml``) and
runs the tests that reach it. A mutant passes when a test fails on it or it runs out of time. Any other outcome fails
the check, one this script does not know included, and so does a listed module without mutants: it was renamed, say,
or mutmut could not parse it.

Usage: ``uv run scripts/mutation.py`` after ``uv run mutmut run``; ``make mutation`` runs both.
"""

import subprocess
import sys
import tomllib
from collections import Counter
from fnmatch import fnmatch
from pathlib import Path

PASSED = frozenset({"killed", "timeout"})

ROOT = Path(__file__).resolve().parent.parent
RESULTS = ["uv", "run", "mutmut", "results", "--all", "true"]


def outcomes(results: str) -> dict[str, str]:
    """The outcome of each mutant in the output of ``mutmut results --all true``, by the mutant's name."""
    found: dict[str, str] = {}
    for line in results.splitlines():
        name, separator, outcome = line.strip().partition(": ")
        if not separator or "__mutmut_" not in name:
            raise SystemExit(f"Not a mutant and its outcome from mutmut: {line!r}")
        found[name] = outcome
    return found


def without_mutants(modules: list[str], found: dict[str, str]) -> list[str]:
    """The ``modules``, paths or patterns as in ``only_mutate``, that no mutant of ``found`` belongs to."""
    # A mutant is named after its module: aiohttp_mcp.origin.x__is_local_origin__mutmut_1
    bases = {name.rpartition(".")[0].replace(".", "/") for name in found}
    paths = [f"{base}{suffix}" for base in bases for suffix in (".py", "/__init__.py")]
    return [module for module in modules if not any(fnmatch(path, module) for path in paths)]


def verdict(modules: list[str], found: dict[str, str]) -> tuple[bool, str]:
    """Whether every mutant passes and every module has some, and what to print."""
    if not found:
        return False, "No mutants: run make mutation"
    errors = []
    failed = [f"  {name}: {outcome}" for name, outcome in found.items() if outcome not in PASSED]
    if failed:
        errors.append("Mutants the tests do not notice (uv run mutmut show <mutant>):\n" + "\n".join(failed))
    missing = without_mutants(modules, found)
    if missing:
        errors.append("No mutants in:\n" + "\n".join(f"  {module}" for module in missing))
    if errors:
        return False, "\n".join(errors)
    counts = Counter(found.values())
    return True, f"The tests notice all {len(found)} mutants: " + ", ".join(f"{counts[o]} {o}" for o in sorted(counts))


def main() -> int:
    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    results = subprocess.run(RESULTS, cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8")
    passed, message = verdict(config["tool"]["mutmut"]["only_mutate"], outcomes(results.stdout))
    (sys.stdout if passed else sys.stderr).write(message + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
