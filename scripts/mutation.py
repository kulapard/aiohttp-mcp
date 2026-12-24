"""Check that the tests notice the mutants of the modules under the mutation gate (issue #260).

mutmut changes one thing at a time in the modules ``only_mutate`` lists (``[tool.mutmut]`` in ``pyproject.toml``) and
runs the tests that reach it. A mutant passes when a test fails on it or it runs out of time. Any other outcome fails
the check, one this script does not know included, and so does a listed module without mutants: it was renamed, say,
or mutmut could not parse it.

By default only the mutants of changed functions run: those whose source differs from the merge base with
``origin/master``, uncommitted changes included. If there are none, mutmut does not run, and a listed module fails only
if it has no file. So a pull request that weakens a test without touching the code, changes a constant outside a
function, or moves every function out of a listed module can pass here and fail on master, where ``--all`` runs every
mutant. A change of ``[tool.mutmut]`` or of the mutmut release runs every mutant too: it can bring mutants to functions
that did not change.

Usage: ``uv run scripts/mutation.py [--all]``. ``make mutation`` and ``make mutation-all`` remove earlier results first.
"""

import argparse
import ast
import subprocess
import sys
import tomllib
from collections import Counter
from collections.abc import Iterator
from fnmatch import fnmatch
from pathlib import Path
from typing import Any

PASSED = frozenset({"killed", "timeout"})

ROOT = Path(__file__).resolve().parent.parent
BASE = "origin/master"
MUTMUT = ["uv", "run", "mutmut"]
# What mutmut 3.10.0 fails with when no mutant has a name it was given
NOTHING_MATCHES = "AssertionError: Filtered for specific mutants, but nothing matches"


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


def verdict(modules: list[str], found: dict[str, str], functions: set[str] | None = None) -> tuple[bool, str]:
    """Whether every mutant, or every mutant of ``functions``, passes and every module has some, and what to print."""
    if not found:
        return False, "No mutants: mutmut did not get to generate them"
    checked = {
        name: outcome
        for name, outcome in found.items()
        if functions is None or name.rpartition("__mutmut_")[0] in functions
    }
    errors = []
    failed = [f"  {name}: {outcome}" for name, outcome in checked.items() if outcome not in PASSED]
    if failed:
        errors.append("Mutants the tests do not notice (uv run mutmut show <mutant>):\n" + "\n".join(failed))
    missing = without_mutants(modules, found)
    if missing:
        errors.append("No mutants in:\n" + "\n".join(f"  {module}" for module in missing))
    if errors:
        return False, "\n".join(errors)
    if not checked:
        return True, "The changed functions have no mutants, so mutmut found nothing to run"
    counts = Counter(checked.values())
    return True, f"The tests notice all {len(checked)} mutants: " + ", ".join(
        f"{counts[o]} {o}" for o in sorted(counts)
    )


def functions_of(path: str, source: str) -> dict[str, list[str]]:
    """The source of each function and method of the module at ``path``, by the name mutmut gives it.

    A list, since a property's getter and setter share a name. A nested function belongs to the one around it.
    """
    module = path.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
    lines = source.split("\n")  # as ast counts them: splitlines() also breaks at a form feed or U+2028
    found: dict[str, list[str]] = {}

    def definitions(node: ast.AST, prefix: str) -> Iterator[tuple[str, ast.FunctionDef | ast.AsyncFunctionDef]]:
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.FunctionDef | ast.AsyncFunctionDef):
                yield f"{module}.{prefix}{child.name}", child
            elif isinstance(child, ast.ClassDef):
                yield from definitions(child, f"xǁ{child.name}ǁ")
            else:
                yield from definitions(child, prefix)

    for name, function in definitions(ast.parse(source), "x_"):
        # From the first decorator; whole lines, so that a comment counts: it may be "pragma: no mutate"
        start = min([function.lineno, *(decorator.lineno for decorator in function.decorator_list)])
        found.setdefault(name, []).append("\n".join(lines[start - 1 : function.end_lineno]))
    return found


def changed_functions(path: str, before: str, after: str) -> set[str]:
    """The functions of the module at ``path`` that are new in ``after``, or differ from ``before``."""
    old = functions_of(path, before)
    return {name for name, source in functions_of(path, after).items() if old.get(name) != source}


def gate(pyproject: str) -> tuple[Any, list[str]]:
    """What decides which mutants there are: the settings of mutmut and its pinned release."""
    config = tomllib.loads(pyproject)
    dev = config.get("dependency-groups", {}).get("dev", [])
    return config["tool"].get("mutmut"), [pin for pin in dev if str(pin).startswith("mutmut")]


def report(line: str) -> None:
    """Write a line now, before the output of mutmut that follows it."""
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def git(*args: str) -> str:
    """The output of a git command, which must succeed."""
    done = subprocess.run(["git", *args], cwd=ROOT, capture_output=True, encoding="utf-8", check=False)
    if done.returncode:
        raise SystemExit(f"git {' '.join(args)} failed: {done.stderr.strip()}")
    return done.stdout


def changed_since_base(modules: list[str]) -> set[str] | None:
    """The changed functions of ``modules``, or None if every mutant has to run."""
    base = git("merge-base", BASE, "HEAD").strip()
    report(f"Changes since {base[:12]}, the merge base with {BASE}")
    if gate(git("show", f"{base}:pyproject.toml")) != gate((ROOT / "pyproject.toml").read_text(encoding="utf-8")):
        report("The settings or the release of mutmut changed: every mutant runs")
        return None
    tracked = set(git("ls-tree", "-r", "--name-only", base).splitlines())
    paths = [file.relative_to(ROOT).as_posix() for file in sorted((ROOT / "aiohttp_mcp").rglob("*.py"))]
    # A renamed module has no changed functions under its old name, and without mutmut no verdict would miss it
    if missing := [module for module in modules if not any(fnmatch(path, module) for path in paths)]:
        raise SystemExit("No files for only_mutate in pyproject.toml:\n" + "\n".join(f"  {m}" for m in missing))
    changed: set[str] = set()
    for path in paths:
        if any(fnmatch(path, module) for module in modules):
            before = git("show", f"{base}:{path}") if path in tracked else ""
            changed |= changed_functions(path, before, (ROOT / path).read_text(encoding="utf-8"))
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description="Check that the tests notice the mutants of the changed functions")
    parser.add_argument("--all", action="store_true", help="check every mutant of the modules under the gate")
    everything = parser.parse_args().all

    config = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    modules = config["tool"]["mutmut"]["only_mutate"]
    functions = None if everything else changed_since_base(modules)
    if functions is not None:
        report("\n".join([f"Changed functions under the gate: {len(functions)}", *sorted(functions)]))
        if not functions:
            return 0

    run = subprocess.run(
        [*MUTMUT, "run", *(f"{name}__mutmut_*" for name in sorted(functions or ()))],
        cwd=ROOT,
        check=False,
        stderr=subprocess.PIPE,
        encoding="utf-8",
    )
    # A changed function may have no mutants. Any other failure is one, whatever the outcomes it left
    failed = run.returncode != 0 and not (functions and NOTHING_MATCHES in run.stderr)
    if failed:
        sys.stderr.write(f"{run.stderr}mutmut run failed with exit code {run.returncode}\n")
    results = subprocess.run(
        [*MUTMUT, "results", "--all", "true"], cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8"
    )
    passed, message = verdict(modules, outcomes(results.stdout), functions)
    (sys.stdout if passed else sys.stderr).write(message + "\n")
    return 0 if passed and not failed else 1


if __name__ == "__main__":
    sys.exit(main())
