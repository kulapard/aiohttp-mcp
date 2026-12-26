"""``scripts/floors.py``: whether the versions resolved for ``make test-floors`` are the declared lower bounds."""

from pathlib import Path

import floors  # scripts/ is on the path: pythonpath in [tool.pytest.ini_options]
import pytest


@pytest.mark.parametrize(
    ("dependency", "constraints", "expected"),
    [
        pytest.param("pydantic>=2.11.0,<3.0.0", "pydantic==2.11.0", [], id="lower-bound"),
        pytest.param("aiohttp-sse>=3.0", "aiohttp-sse==3.0.0", [], id="more-zeros-in-the-pin"),
        pytest.param("aiohttp-sse>=3.0.0", "aiohttp-sse==3.0", [], id="more-zeros-in-the-bound"),
        pytest.param("Aiohttp_SSE<4, >= 3.0", "aiohttp-sse==3.0", [], id="other-spelling-of-the-name"),
        pytest.param(
            "pydantic>=2.11.0",
            "pydantic==2.11.1",
            ["pydantic: declared >=2.11.0, resolved 2.11.1"],
            id="newer-release",
        ),
        pytest.param("foo>=3.1", "foo==3.10", ["foo: declared >=3.1, resolved 3.10"], id="zero-inside-a-number"),
        pytest.param(
            "pydantic>=2.11.0",
            "# pydantic==2.11.0\npydantic-core==2.11.0",
            ["pydantic: declared >=2.11.0, resolved nothing"],
            id="no-pin",
        ),
        pytest.param("pydantic<3", "pydantic==2.0", ["pydantic: no lower bound in pyproject.toml"], id="no-bound"),
    ],
)
def test_errors(dependency: str, constraints: str, expected: list[str]) -> None:
    assert floors.errors([dependency], constraints) == expected


def test_main_names_every_dependency_off_its_bound(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\ndependencies = ["a>=1", "b>=2", "c"]\n')
    monkeypatch.setattr(floors, "PYPROJECT", pyproject)
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("a==1.1\n    # via x\nb==2.0\nc==1\n")
    with pytest.raises(SystemExit) as exit_info:
        floors.main([str(constraints)])
    assert exit_info.value.code == "a: declared >=1, resolved 1.1\nc: no lower bound in pyproject.toml"


def test_main_accepts_the_lower_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pyproject = tmp_path / "pyproject.toml"
    pyproject.write_text('[project]\ndependencies = ["a>=1", "b>=2"]\n')
    monkeypatch.setattr(floors, "PYPROJECT", pyproject)
    constraints = tmp_path / "constraints.txt"
    constraints.write_text("a==1\nb==2.0\n")
    floors.main([str(constraints)])


def test_main_without_a_file_prints_the_usage() -> None:
    with pytest.raises(SystemExit, match=r"^Usage: "):
        floors.main([])
