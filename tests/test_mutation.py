"""``scripts/mutation.py`` (#262): mutmut's results read, and the verdict on them.

Nothing here runs mutmut, which ``test-floors`` does not install.
"""

import mutation  # scripts/ is on the path: pythonpath in [tool.pytest.ini_options]
import pytest

ORIGIN = "aiohttp_mcp/origin.py"
FIRST = "aiohttp_mcp.origin.x__is_local_origin__mutmut_1"
METHOD = "aiohttp_mcp.origin.xǁOriginCheckǁallows__mutmut_2"


def test_outcomes_by_mutant() -> None:
    results = f"    {FIRST}: killed\n    {METHOD}: no tests\n"

    assert mutation.outcomes(results) == {FIRST: "killed", METHOD: "no tests"}


@pytest.mark.parametrize("line", ["Traceback (most recent call last):", "Warning: no results"])
def test_outcomes_refuse_another_line(line: str) -> None:
    with pytest.raises(SystemExit, match="Not a mutant and its outcome from mutmut"):
        mutation.outcomes(f"    {FIRST}: killed\n{line}\n")


def test_verdict_killed_and_timeout_pass() -> None:
    assert mutation.verdict([ORIGIN], {FIRST: "timeout", METHOD: "killed"}) == (
        True,
        "The tests notice all 2 mutants: 1 killed, 1 timeout",
    )


@pytest.mark.parametrize(
    "outcome",
    [
        "survived",
        "no tests",
        "suspicious",
        "segfault",
        "skipped",
        "caught by type check",
        # What an unfinished run leaves
        "not checked",
        "check was interrupted by user",
        "an outcome of a later mutmut",
    ],
)
def test_verdict_names_a_mutant_with_any_other_outcome(outcome: str) -> None:
    assert mutation.verdict([ORIGIN], {FIRST: "killed", METHOD: outcome}) == (
        False,
        f"Mutants the tests do not notice (uv run mutmut show <mutant>):\n  {METHOD}: {outcome}",
    )


def test_verdict_without_mutants() -> None:
    assert mutation.verdict([ORIGIN], {}) == (False, "No mutants: run make mutation")


def test_verdict_names_a_listed_module_without_mutants() -> None:
    modules = [ORIGIN, "aiohttp_mcp/renamed.py", "aiohttp_mcp/protocol/*"]

    assert mutation.verdict(modules, {FIRST: "killed"}) == (
        False,
        "No mutants in:\n  aiohttp_mcp/renamed.py\n  aiohttp_mcp/protocol/*",
    )


@pytest.mark.parametrize("module", ["aiohttp_mcp/protocol/versions/__init__.py", "aiohttp_mcp/protocol/*"])
def test_verdict_finds_the_mutants_of_a_package_and_of_a_pattern(module: str) -> None:
    passed, _ = mutation.verdict([module], {"aiohttp_mcp.protocol.versions.x_convert__mutmut_1": "killed"})

    assert passed
