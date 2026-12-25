"""Check the CRAP score of every function in ``aiohttp_mcp/`` (issue #219).

CRAP = complexity² · (1 - coverage)³ + complexity, per function. The complexity is the one ruff's ``C901`` caps
(mccabe), and the coverage is ``summary.percent_covered`` of coverage.py's JSON report (lines and branches
together, as ``branch = true``). Each function of the report is matched with its complexity on its file and the
line of its ``def``, both ways: a function ruff counts that the report lacks (a module never imported, say) fails
the check, as does one of the report that ruff does not count.

Usage: ``uv run scripts/crap.py coverage.json``; ``make crap-check`` writes the report from ``.coverage`` and runs it.
"""

import json
import re
import subprocess
import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import TypedDict, cast

# Every function must score below this (#220): a complexity of 7 at most, and more coverage the more complex
CEILING = 8.0

ROOT = Path(__file__).resolve().parent.parent
PACKAGE = "aiohttp_mcp"
# Every function gets a C901 message with its complexity at a cap of 0, and --ignore-noqa keeps a noqa comment for
# C901, which lifts the lint cap, from hiding a function here
RUFF = [
    *["uv", "run", "ruff", "check", PACKAGE, "--select", "C901", "--config", "lint.mccabe.max-complexity = 0"],
    *["--ignore-noqa", "--output-format", "json", "--exit-zero"],
]
_COMPLEXITY = re.compile(r"is too complex \((\d+) > 0\)$")
# Before 7.17.3, coverage.py kept one entry for a repeated name, such as a property's getter and setter: the last
MINIMUM_COVERAGE = (7, 17, 3)


# The JSON this check reads, with only the keys it reads, for the type checkers: nothing checks them at run time


class RuffLocation(TypedDict):
    row: int


class RuffDiagnostic(TypedDict):
    """A diagnostic of ``ruff check --output-format json``."""

    code: str | None  # None for a syntax error
    filename: str
    location: RuffLocation
    message: str


class CoverageSummary(TypedDict):
    percent_covered: float


class CoverageFunction(TypedDict):
    start_line: int
    summary: CoverageSummary


class CoverageFile(TypedDict):
    functions: dict[str, CoverageFunction]


class CoverageMeta(TypedDict):
    version: str


class CoverageReport(TypedDict):
    """A coverage.py JSON report."""

    meta: CoverageMeta
    files: dict[str, CoverageFile]


@dataclass(frozen=True)
class Score:
    path: str
    line: int
    name: str
    complexity: int
    coverage: float  # 0 to 1

    @property
    def crap(self) -> float:
        return self.complexity**2 * (1 - self.coverage) ** 3 + self.complexity

    def __str__(self) -> str:
        return (
            f"{self.path}:{self.line} {self.name}: complexity {self.complexity}, "
            f"coverage {self.coverage:.1%}, CRAP {self.crap:.1f}"
        )


def complexities(diagnostics: list[RuffDiagnostic], root: Path) -> dict[tuple[str, int], int]:
    """The complexity of each function in ruff's JSON output, by its file (relative to ``root``) and ``def`` line."""
    found: dict[tuple[str, int], int] = {}
    for diagnostic in diagnostics:
        match = _COMPLEXITY.search(diagnostic["message"])
        if diagnostic["code"] != "C901" or match is None:
            raise SystemExit(f"Not a C901 complexity from ruff: {diagnostic['code']} {diagnostic['message']!r}")
        path = Path(diagnostic["filename"]).resolve().relative_to(root).as_posix()
        found[path, diagnostic["location"]["row"]] = int(match[1])
    return found


def _check_version(report: CoverageReport) -> None:
    version = report["meta"]["version"]
    if tuple(int(part) for part in re.findall(r"\d+", version)[:3]) < MINIMUM_COVERAGE:
        raise SystemExit(f"coverage.py {version} wrote the report; this check needs 7.17.3 or later (uv sync)")


def _functions(report: CoverageReport) -> Iterator[tuple[str, int, str, float]]:
    """The file, ``def`` line, name and coverage (0 to 1) of each function of a coverage.py JSON report."""
    for path, file in report["files"].items():
        for name, function in file["functions"].items():
            if name:  # "" holds the code outside any function
                yield path, function["start_line"], name, function["summary"]["percent_covered"] / 100


def scores(report: CoverageReport, complexity: dict[tuple[str, int], int]) -> list[Score]:
    """A score for each function of a coverage.py JSON report, highest first.

    Every function of the report must have a complexity, and every function with a complexity must be in the report.
    """
    _check_version(report)
    found: list[Score] = []
    unmatched: list[str] = []
    for path, line, name, coverage in _functions(report):
        if (path, line) in complexity:
            found.append(Score(path, line, name, complexity[path, line], coverage))
        else:
            unmatched.append(f"{path}:{line} {name}")
    missing = sorted(complexity.keys() - {(score.path, score.line) for score in found})
    errors = []
    if unmatched:
        errors.append("No complexity from ruff for:\n" + "\n".join(f"  {u}" for u in unmatched))
    if missing:
        errors.append("Not in the coverage report:\n" + "\n".join(f"  {path}:{line}" for path, line in missing))
    if errors:
        raise SystemExit("\n".join(errors))
    return sorted(found, key=lambda score: score.crap, reverse=True)


def verdict(found: list[Score], ceiling: float) -> tuple[bool, str]:
    """Whether every score is below ``ceiling``, and what to print."""
    if not found:
        return False, "No functions in the coverage report"
    over = [score for score in found if score.crap >= ceiling]
    if over:
        lines = "\n".join(f"  {score}" for score in over)
        return False, f"CRAP score of {ceiling:g} or more, the ceiling:\n{lines}"
    return True, f"Highest CRAP score {found[0].crap:.1f} ({found[0]}), below the ceiling {ceiling:g}"


def main(argv: list[str]) -> int:
    if len(argv) != 1:
        raise SystemExit("Usage: uv run scripts/crap.py coverage.json")
    report = cast(CoverageReport, json.loads(Path(argv[0]).read_text()))
    ruff = subprocess.run(RUFF, cwd=ROOT, check=True, stdout=subprocess.PIPE, text=True)
    diagnostics = cast(list[RuffDiagnostic], json.loads(ruff.stdout))
    passed, message = verdict(scores(report, complexities(diagnostics, ROOT)), CEILING)
    (sys.stdout if passed else sys.stderr).write(message + "\n")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
