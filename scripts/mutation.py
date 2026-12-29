"""Check that the tests notice the mutants of ``aiohttp_mcp/`` (issue #260).

mutmut changes one thing at a time in the package, new modules included, and runs the tests that reach it. A mutant
passes when a test fails on it or it runs out of time. Any other outcome fails the check, one this script does not know
included, and so does a module mutmut cannot parse: it would go unchecked.

By default only the mutants of changed functions run: those whose source differs from the merge base with
``origin/master``, uncommitted changes included. If there are none, mutmut does not run. So a pull request that weakens
a test without touching the code, or changes a constant outside a function, can pass here and fail on master, where
``--all`` runs every mutant. A change of ``[tool.mutmut]`` or of the mutmut release runs every mutant too: it can bring
mutants to functions that did not change.

``--all --shard 2/4`` runs the mutants of every fourth function, from the second on, so that CI can split the full run
into parallel jobs. Each of them also fails on a mutant of a function this script does not find: no job would run it.

Usage: ``uv run scripts/mutation.py [--all [--shard <number>/<count>]]``. ``make mutation`` and ``make mutation-all``
remove earlier results first.
"""

import argparse
import ast
import os
import subprocess
import sys
import tomllib
from collections import Counter
from pathlib import Path
from typing import Any

PASSED = frozenset({"killed", "timeout"})

ROOT = Path(__file__).resolve().parent.parent
BASE = "origin/master"
MUTMUT = ["uv", "run", "mutmut"]
# What mutmut 3.10.0 fails with when no mutant has a name it was given
NOTHING_MATCHES = "AssertionError: Filtered for specific mutants, but nothing matches"
# mutmut leaves a module it cannot parse without mutants, and drops the warning if the run succeeds: fail the run
PARSE_ERRORS_FAIL = {"PYTHONWARNINGS": "error:Unsupported syntax in:SyntaxWarning"}


def outcomes(results: str) -> dict[str, str]:
    """The outcome of each mutant in the output of ``mutmut results --all true``, by the mutant's name."""
    found: dict[str, str] = {}
    for line in results.splitlines():
        name, separator, outcome = line.strip().partition(": ")
        if not separator or "__mutmut_" not in name:
            raise SystemExit(f"Not a mutant and its outcome from mutmut: {line!r}")
        found[name] = outcome
    return found


def verdict(
    found: dict[str, str], functions: set[str] | None = None, known: set[str] | None = None
) -> tuple[bool, str]:
    """Whether every mutant, or every mutant of ``functions``, passes, and what to print.

    ``known`` are the functions of all shards: a mutant of another one fails the check.
    """
    if not found:
        return False, "No mutants: mutmut did not get to generate them"
    lost = [name for name in found if known is not None and name.rpartition("__mutmut_")[0] not in known]
    if lost:
        return False, "\n  ".join(["Mutants of functions that are in no shard:", *lost])
    checked = {
        name: outcome
        for name, outcome in found.items()
        if functions is None or name.rpartition("__mutmut_")[0] in functions
    }
    failed = [f"  {name}: {outcome}" for name, outcome in checked.items() if outcome not in PASSED]
    if failed:
        return False, "Mutants the tests do not notice (uv run mutmut show <mutant>):\n" + "\n".join(failed)
    if not checked:
        return True, "The changed functions have no mutants, so mutmut found nothing to run"
    counts = Counter(checked.values())
    return True, f"The tests notice all {len(checked)} mutants: " + ", ".join(
        f"{counts[o]} {o}" for o in sorted(counts)
    )


def functions_of(path: str, source: str) -> dict[str, str]:
    """The source of each function mutmut can mutate in the module at ``path``, by the name mutmut gives it.

    Those are the functions at the top level and the methods of the classes there. A nested function belongs to the one
    around it. Of definitions that share a name, as overloads and properties do, the last counts: mutmut leaves out
    functions with such decorators.
    """
    module = path.removesuffix(".py").removesuffix("/__init__").replace("/", ".")
    lines = source.split("\n")  # as ast counts them: splitlines() also breaks at a form feed or U+2028
    found: dict[str, str] = {}
    for statement in ast.parse(source).body:
        prefix, body = (
            (f"xǁ{statement.name}ǁ", statement.body) if isinstance(statement, ast.ClassDef) else ("x_", [statement])
        )
        for function in body:
            if isinstance(function, ast.FunctionDef | ast.AsyncFunctionDef):
                # From the first decorator; whole lines, so that a comment counts: it may be "pragma: no mutate"
                start = min([function.lineno, *(decorator.lineno for decorator in function.decorator_list)])
                found[f"{module}.{prefix}{function.name}"] = "\n".join(lines[start - 1 : function.end_lineno])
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


def shard_of(functions: set[str], shard: str) -> set[str]:
    """The part of ``functions`` that ``shard`` runs, as ``2/4``: the second of four.

    It takes every fourth function, not a quarter in a row: neighbours are often equally slow to check.
    """
    number, _, count = shard.partition("/")
    if not (number.isdecimal() and count.isdecimal() and 1 <= int(number) <= int(count)):
        raise SystemExit(f"Not a shard, such as 2/4: {shard!r}")
    return set(sorted(functions)[int(number) - 1 :: int(count)])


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


def package_modules() -> dict[str, str]:
    """The source of each module of the package, by its path from the root."""
    return {
        file.relative_to(ROOT).as_posix(): file.read_text(encoding="utf-8")
        for file in sorted((ROOT / "aiohttp_mcp").rglob("*.py"))
    }


def changed_since_base() -> set[str] | None:
    """The changed functions of the package, or None if every mutant has to run."""
    base = git("merge-base", BASE, "HEAD").strip()
    report(f"Changes since {base[:12]}, the merge base with {BASE}")
    if gate(git("show", f"{base}:pyproject.toml")) != gate((ROOT / "pyproject.toml").read_text(encoding="utf-8")):
        report("The settings or the release of mutmut changed: every mutant runs")
        return None
    tracked = set(git("ls-tree", "-r", "--name-only", base).splitlines())
    changed: set[str] = set()
    for path, source in package_modules().items():
        before = git("show", f"{base}:{path}") if path in tracked else ""
        changed |= changed_functions(path, before, source)
    return changed


def main() -> int:
    parser = argparse.ArgumentParser(description="Check that the tests notice the mutants of the changed functions")
    parser.add_argument("--all", action="store_true", help="check every mutant of the package")
    parser.add_argument("--shard", metavar="NUMBER/COUNT", help="with --all: check only this part of the functions")
    args = parser.parse_args()
    if args.shard and not args.all:
        parser.error("--shard needs --all")

    known: set[str] | None = None
    functions: set[str] | None = None
    if args.shard:
        known = {name for path, source in package_modules().items() for name in functions_of(path, source)}
        functions = shard_of(known, args.shard)
        report(f"Shard {args.shard}: {len(functions)} of {len(known)} functions")
    elif not args.all:
        functions = changed_since_base()
        if functions is not None:
            report("\n".join([f"Changed functions: {len(functions)}", *sorted(functions)]))
            if not functions:
                return 0

    run = subprocess.run(
        [*MUTMUT, "run", *(f"{name}__mutmut_*" for name in sorted(functions or ()))],
        cwd=ROOT,
        check=False,
        stderr=subprocess.PIPE,
        encoding="utf-8",
        env={**os.environ, **PARSE_ERRORS_FAIL},
    )
    # A changed function may have no mutants. Any other failure is one, whatever the outcomes it left
    failed = run.returncode != 0 and not (functions and NOTHING_MATCHES in run.stderr)
    if failed:
        sys.stderr.write(f"{run.stderr}mutmut run failed with exit code {run.returncode}\n")
    results = subprocess.run(
        [*MUTMUT, "results", "--all", "true"], cwd=ROOT, check=True, stdout=subprocess.PIPE, encoding="utf-8"
    )
    passed, message = verdict(outcomes(results.stdout), functions, known)
    (sys.stdout if passed else sys.stderr).write(message + "\n")
    return 0 if passed and not failed else 1


if __name__ == "__main__":
    sys.exit(main())
