"""``scripts/crap.py`` (#219): ruff's complexities matched with coverage.py's report, the score and the verdict.

Nothing here runs ruff, which ``test-floors`` does not install.
"""

import importlib.util
import sys
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("crap_script", ROOT / "scripts" / "crap.py")
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module  # dataclasses look up the module of the class
    spec.loader.exec_module(module)
    return module


crap = _load_script()


def diagnostic(path: str, row: int, complexity: int) -> dict[str, Any]:
    """A C901 diagnostic as ``ruff check --output-format json`` writes it."""
    return {
        "code": "C901",
        "filename": str(ROOT / path),
        "location": {"row": row, "column": 5},
        "message": f"`f` is too complex ({complexity} > 0)",
    }


def report(functions: dict[str, dict[str, Any]]) -> dict[str, Any]:
    """A coverage.py JSON report with one file."""
    return {"meta": {"version": "7.18.0"}, "files": {"aiohttp_mcp/a.py": {"functions": functions}}}


def function(start_line: int, percent_covered: float) -> dict[str, Any]:
    return {"start_line": start_line, "summary": {"percent_covered": percent_covered}}


def test_complexities_by_file_and_def_line() -> None:
    found = crap.complexities([diagnostic("aiohttp_mcp/a.py", 3, 7), diagnostic("aiohttp_mcp/b/c.py", 9, 1)], ROOT)

    assert found == {("aiohttp_mcp/a.py", 3): 7, ("aiohttp_mcp/b/c.py", 9): 1}


def test_complexities_refuse_another_diagnostic() -> None:
    syntax_error = {**diagnostic("aiohttp_mcp/a.py", 3, 7), "code": None, "message": "SyntaxError: Expected ':'"}

    with pytest.raises(SystemExit, match="Not a C901 complexity from ruff: None"):
        crap.complexities([syntax_error], ROOT)


@pytest.mark.parametrize(
    ("complexity", "coverage", "score"),
    [(10, 1.0, 10.0), (10, 0.0, 110.0), (5, 0.5, 8.125), (1, 0.0, 2.0)],
)
def test_score(complexity: int, coverage: float, score: float) -> None:
    assert crap.Score("aiohttp_mcp/a.py", 1, "f", complexity, coverage).crap == pytest.approx(score)


def test_scores_highest_first_without_module_level_code() -> None:
    functions = {"": function(1, 0.0), "f": function(3, 100.0), "C.g": function(7, 50.0)}

    found = crap.scores(report(functions), {("aiohttp_mcp/a.py", 3): 2, ("aiohttp_mcp/a.py", 7): 5})

    assert [(s.name, s.line, s.complexity, s.coverage) for s in found] == [("C.g", 7, 5, 0.5), ("f", 3, 2, 1.0)]


@pytest.mark.parametrize("version", ["7.13.5", "7.17.2"])
def test_scores_refuse_a_report_of_an_older_coverage(version: str) -> None:
    old = {**report({"f": function(3, 100.0)}), "meta": {"version": version}}

    with pytest.raises(SystemExit, match=rf"coverage\.py {version} wrote the report; this check needs 7\.17\.3"):
        crap.scores(old, {("aiohttp_mcp/a.py", 3): 2})


def test_scores_of_a_report_from_a_prerelease() -> None:
    newer = {**report({"f": function(3, 100.0)}), "meta": {"version": "7.18.1a0"}}

    assert [s.name for s in crap.scores(newer, {("aiohttp_mcp/a.py", 3): 2})] == ["f"]


def test_scores_refuse_a_function_missing_from_the_report() -> None:
    """A property's getter, which coverage.py before 7.17.3 left out, or a function of a module never imported."""
    with pytest.raises(SystemExit, match=r"Not in the coverage report:\n  aiohttp_mcp/a\.py:3\n  aiohttp_mcp/b\.py:1$"):
        crap.scores(
            report({"C.prop": function(10, 100.0)}),
            {("aiohttp_mcp/a.py", 3): 5, ("aiohttp_mcp/a.py", 10): 1, ("aiohttp_mcp/b.py", 1): 5},
        )


def test_scores_refuse_a_function_without_complexity() -> None:
    functions = {"f": function(3, 100.0), "h": function(9, 100.0)}

    with pytest.raises(SystemExit, match=r"No complexity from ruff for:\n  aiohttp_mcp/a\.py:9 h$"):
        crap.scores(report(functions), {("aiohttp_mcp/a.py", 3): 2})


def test_verdict_below_the_ceiling() -> None:
    found = [crap.Score("aiohttp_mcp/a.py", 3, "f", 9, 1.0), crap.Score("aiohttp_mcp/a.py", 9, "g", 2, 1.0)]

    passed, message = crap.verdict(found, 10)

    assert passed
    assert message == (
        "Highest CRAP score 9.0 (aiohttp_mcp/a.py:3 f: complexity 9, coverage 100.0%, CRAP 9.0), below the ceiling 10"
    )


def test_verdict_lists_scores_at_or_above_the_ceiling() -> None:
    found = [
        crap.Score("aiohttp_mcp/a.py", 3, "f", 5, 0.0),
        crap.Score("aiohttp_mcp/a.py", 9, "g", 10, 1.0),
        crap.Score("aiohttp_mcp/a.py", 20, "h", 9, 1.0),
    ]

    passed, message = crap.verdict(found, 10)

    assert not passed
    assert message == (
        "CRAP score of 10 or more, the ceiling:\n"
        "  aiohttp_mcp/a.py:3 f: complexity 5, coverage 0.0%, CRAP 30.0\n"
        "  aiohttp_mcp/a.py:9 g: complexity 10, coverage 100.0%, CRAP 10.0"
    )


def test_verdict_without_functions() -> None:
    assert crap.verdict([], 10) == (False, "No functions in the coverage report")
