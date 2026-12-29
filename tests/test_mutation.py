"""``scripts/mutation.py`` (#262): mutmut's results read, and the verdict on them.

Nothing here runs mutmut, which ``test-floors`` does not install.
"""

import os
import subprocess
import sys
from pathlib import Path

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
    assert mutation.verdict({FIRST: "timeout", METHOD: "killed"}) == (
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
    assert mutation.verdict({FIRST: "killed", METHOD: outcome}) == (
        False,
        f"Mutants the tests do not notice (uv run mutmut show <mutant>):\n  {METHOD}: {outcome}",
    )


def test_verdict_without_mutants() -> None:
    assert mutation.verdict({}) == (False, "No mutants: mutmut did not get to generate them")


def test_verdict_on_changed_functions_leaves_out_the_others() -> None:
    longer = "aiohttp_mcp.origin.x__is_local_origin_too__mutmut_1"  # its name starts with that of FIRST
    found = {FIRST: "killed", METHOD: "not checked", longer: "not checked"}

    assert mutation.verdict(found, {"aiohttp_mcp.origin.x__is_local_origin"}) == (
        True,
        "The tests notice all 1 mutants: 1 killed",
    )


def test_verdict_refuses_a_changed_function_mutmut_did_not_get_to() -> None:
    passed, message = mutation.verdict({METHOD: "not checked"}, {"aiohttp_mcp.origin.xǁOriginCheckǁallows"})

    assert not passed
    assert METHOD in message


def test_verdict_on_a_changed_function_without_mutants() -> None:
    assert mutation.verdict({FIRST: "not checked"}, {"aiohttp_mcp.origin.x_plain"}) == (
        True,
        "The changed functions have no mutants, so mutmut found nothing to run",
    )


MODULE = """\
LIMIT = 1

def first(a=1):
    def nested():
        return a
    return nested

class Check:
    @property
    def size(self):
        return 1

    async def allows(self):
        return True  # pragma: no mutate
"""
CHECK_SIZE = "aiohttp_mcp.origin.xǁCheckǁsize"
CHECK_ALLOWS = "aiohttp_mcp.origin.xǁCheckǁallows"


@pytest.mark.parametrize(
    ("old", "new", "changed"),
    [
        pytest.param("", "", set(), id="nothing"),
        pytest.param("LIMIT = 1\n", "LIMIT = 2\n\n\n", set(), id="constant, which also moves the functions"),
        pytest.param("a=1", "a=2", {"aiohttp_mcp.origin.x_first"}, id="default"),
        pytest.param("return a\n", "return -a\n", {"aiohttp_mcp.origin.x_first"}, id="nested function"),
        pytest.param("    @property\n", "", {CHECK_SIZE}, id="removed decorator"),
        pytest.param("  # pragma: no mutate", "", {CHECK_ALLOWS}, id="removed pragma"),
        pytest.param("LIMIT = 1", "# \f \u2028\nLIMIT = 1", set(), id="characters only splitlines() breaks at"),
        pytest.param("def first", "def second", {"aiohttp_mcp.origin.x_second"}, id="new name"),
    ],
)
def test_changed_functions(old: str, new: str, changed: set[str]) -> None:
    assert mutation.changed_functions(ORIGIN, MODULE, MODULE.replace(old, new, 1)) == changed


def test_every_function_of_a_new_module_is_changed() -> None:
    path = "aiohttp_mcp/protocol/versions/__init__.py"

    assert mutation.changed_functions(path, "", "def convert(): ...") == {"aiohttp_mcp.protocol.versions.x_convert"}


PYPROJECT = """\
[project]
version = "1"
[dependency-groups]
dev = ["mutmut==3.10.0", "ruff>=0.17"]
[tool.mutmut]
pytest_add_cli_args = ["--no-cov"]
"""


@pytest.mark.parametrize(
    ("old", "new", "same"),
    [
        ('version = "1"', 'version = "2"', True),
        ("ruff>=0.17", "ruff>=0.18", True),
        ("mutmut==3.10.0", "mutmut==3.11.0", False),
        ("--no-cov", "--quiet", False),
    ],
)
def test_gate_changes_with_mutmut_only(old: str, new: str, same: bool) -> None:
    assert (mutation.gate(PYPROJECT) == mutation.gate(PYPROJECT.replace(old, new))) is same


def test_every_function_is_in_one_shard() -> None:
    functions = {f"f{number}" for number in range(10)}
    shards = [mutation.shard_of(functions, f"{number}/4") for number in range(1, 5)]

    assert set().union(*shards) == functions
    assert sorted(len(shard) for shard in shards) == [2, 2, 3, 3]


@pytest.mark.parametrize("shard", ["0/4", "5/4", "1", "1/", "a/4", "1/0"])
def test_another_shard_is_refused(shard: str) -> None:
    with pytest.raises(SystemExit, match="Not a shard"):
        mutation.shard_of({"f"}, shard)


def test_a_change_below_a_form_feed_is_seen() -> None:
    before = "# \f\ndef first():\n    return 1\n"

    assert mutation.changed_functions(ORIGIN, before, before.replace("1", "2")) == {"aiohttp_mcp.origin.x_first"}


SOURCE = "def first(): ...\n"
FIRST_PATTERN = "aiohttp_mcp.origin.x_first__mutmut_*"
KILLED = "aiohttp_mcp.origin.x_first__mutmut_1: killed\n"
OTHER = "aiohttp_mcp.origin.x_other__mutmut_1: not checked\n"
SECOND = "aiohttp_mcp.origin.x_second__mutmut_1: not checked\n"


@pytest.mark.parametrize(
    ("args", "source", "pyproject", "run", "results", "names", "exit_code"),
    [
        pytest.param([], SOURCE, PYPROJECT, (0, ""), "", None, 0, id="nothing changed"),
        pytest.param([], SOURCE + "#\ndef first(): 1", PYPROJECT, (0, ""), KILLED, [FIRST_PATTERN], 0, id="killed"),
        pytest.param([], "def first(): 1", PYPROJECT, (1, "boom"), KILLED, [FIRST_PATTERN], 1, id="failed run"),
        pytest.param(
            [], "def first(): 1", PYPROJECT, (1, mutation.NOTHING_MATCHES), OTHER, [FIRST_PATTERN], 0, id="no mutants"
        ),
        pytest.param(
            [], "def first(): 1", PYPROJECT, (-9, ""), OTHER, [FIRST_PATTERN], 1, id="no mutants, interrupted run"
        ),
        pytest.param([], SOURCE, PYPROJECT.replace("3.10", "3.11"), (0, ""), KILLED, [], 0, id="another mutmut"),
        pytest.param(["--all"], SOURCE, PYPROJECT, (0, ""), KILLED, [], 0, id="all"),
        pytest.param(["--all"], SOURCE, PYPROJECT, (0, ""), OTHER, [], 1, id="all, one not checked"),
        pytest.param(["--all"], SOURCE, PYPROJECT, (0, ""), "", [], 1, id="all, no mutants"),
        pytest.param(
            ["--all", "--shard", "1/2"],
            SOURCE + "def second(): ...",
            PYPROJECT,
            (0, ""),
            KILLED + SECOND,
            [FIRST_PATTERN],
            0,
            id="shard, the other one not checked",
        ),
        pytest.param(
            ["--all", "--shard", "1/1"],
            SOURCE,
            PYPROJECT,
            (0, ""),
            KILLED + OTHER,
            [FIRST_PATTERN],
            1,
            id="shard, a mutant of an unknown function",
        ),
        pytest.param(
            ["--all", "--shard", "1/1"], SOURCE, PYPROJECT, (0, ""), "", [FIRST_PATTERN], 1, id="shard, no mutants"
        ),
    ],
)
def test_main(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    args: list[str],
    source: str,
    pyproject: str,
    run: tuple[int, str],
    results: str,
    names: list[str] | None,
    exit_code: int,
) -> None:
    """``names`` are the patterns ``mutmut run`` gets, none for every mutant; None if it does not run."""
    (tmp_path / "aiohttp_mcp").mkdir()
    (tmp_path / ORIGIN).write_text(source, encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(pyproject, encoding="utf-8")
    base = {"pyproject.toml": PYPROJECT, ORIGIN: SOURCE}
    runs: list[list[str]] = []

    def git(command: str, *rest: str) -> str:
        return {"merge-base": "abc\n", "ls-tree": "\n".join(base)}.get(command) or base[rest[0].removeprefix("abc:")]

    def mutmut(command: list[str], **_: object) -> subprocess.CompletedProcess[str]:
        if "results" in command:
            return subprocess.CompletedProcess(command, 0, stdout=results)
        runs.append(command[len(mutation.MUTMUT) + 1 :])
        return subprocess.CompletedProcess(command, run[0], stderr=run[1])

    monkeypatch.setattr(mutation, "ROOT", tmp_path)
    monkeypatch.setattr(mutation, "git", git)
    monkeypatch.setattr(subprocess, "run", mutmut)
    monkeypatch.setattr("sys.argv", ["mutation.py", *args])

    assert mutation.main() == exit_code
    assert runs == ([] if names is None else [names])


def test_a_new_module_is_checked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    (tmp_path / "aiohttp_mcp/utils").mkdir(parents=True)
    (tmp_path / ORIGIN).write_text(SOURCE, encoding="utf-8")
    (tmp_path / "aiohttp_mcp/utils/new.py").write_text(SOURCE, encoding="utf-8")
    (tmp_path / "pyproject.toml").write_text(PYPROJECT, encoding="utf-8")
    base = {"abc:pyproject.toml": PYPROJECT, f"abc:{ORIGIN}": SOURCE}

    def git(command: str, *rest: str) -> str:
        return {"merge-base": "abc", "ls-tree": ORIGIN}.get(command) or base[rest[0]]

    monkeypatch.setattr(mutation, "ROOT", tmp_path)
    monkeypatch.setattr(mutation, "git", git)

    assert mutation.changed_since_base() == {"aiohttp_mcp.utils.new.x_first"}


@pytest.mark.parametrize(
    ("message", "fails"), [("Unsupported syntax in aiohttp_mcp/new.py (...), skipping", True), ("other", False)]
)
def test_a_module_mutmut_cannot_parse_fails_the_run(message: str, fails: bool) -> None:
    warn = f"import warnings; warnings.warn(SyntaxWarning({message!r}))"

    done = subprocess.run([sys.executable, "-c", warn], env={**os.environ, **mutation.PARSE_ERRORS_FAIL}, check=False)

    assert (done.returncode != 0) is fails


def test_a_missing_base_is_refused(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    monkeypatch.setattr(mutation, "ROOT", tmp_path)

    with pytest.raises(SystemExit, match=r"git merge-base origin/master HEAD failed: .*origin/master"):
        mutation.changed_since_base()
