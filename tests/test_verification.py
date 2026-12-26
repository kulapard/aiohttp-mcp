"""``scripts/verification.py``: what follows a verification of a Sandcastle branch. Nothing here runs an agent."""

import io
import json
import subprocess
from pathlib import Path
from typing import Any

import pytest
import verification  # scripts/ is on the path: pythonpath in [tool.pytest.ini_options]

# The output of codex exec --json 0.180.0 at the usage limit, on 2026-12-26. It exits with 1 and writes no report
LIMIT = (
    "You\u2019ve hit your usage limit. Upgrade to Pro (https://chatgpt.com/explore/pro), visit "
    "https://chatgpt.com/settings/usage to purchase more credits or try again at 10:16 PM."
)
LIMIT_EVENTS = "\n".join(
    [
        '{"type":"thread.started","thread_id":"01a2b3d8-2e14-7ec0-bfae-6a70401718f8"}',
        '{"type":"turn.started"}',
        json.dumps({"type": "error", "message": LIMIT}, ensure_ascii=False),
        json.dumps({"type": "turn.failed", "error": {"message": LIMIT}}, ensure_ascii=False),
    ]
)
OVERLOADED_EVENTS = '{"type":"turn.failed","error":{"message":"Selected model is at capacity."}}'


def finding(severity: str = "blocker", **changes: Any) -> dict[str, Any]:
    return {
        "severity": severity,
        "axis": "spec",
        "file": "aiohttp_mcp/core.py",
        "line": 7,
        "problem": f"A {severity}.",
        "scenario": "An empty name gives a 500.",
        "rule": "The issue: refuse an empty name",
        **changes,
    }


def report(*findings: dict[str, Any]) -> str:
    return json.dumps({"findings": findings})


def codex(text: str = "", error: str | None = None, events: str = "", verifier: str = "all") -> dict[str, Any]:
    return {"verifier": verifier, "by": "codex", "report": text, "error": error, "events": events}


def claude(text: str = "", error: str | None = None, verifier: str = "all") -> dict[str, Any]:
    return {"verifier": verifier, "by": "claude", "report": text, "error": error}


def verified(*attempts: dict[str, Any], answer: str | None = None) -> dict[str, Any]:
    """One verification: the attempts at it, and the answer of the implementer to its findings."""
    return {"attempts": list(attempts), "answer": answer}


LIMITED = {"error": "exit code 1", "events": LIMIT_EVENTS}
AT_LIMIT = codex(**LIMITED)
FIXED = verified(codex(report(finding())), answer="Fixed, with a test.")


@pytest.mark.parametrize(
    ("rounds", "expected"),
    [
        pytest.param([verified(codex(report()))], "open", id="no-findings"),
        pytest.param([verified(codex(report(finding("nit"))))], "open", id="only-nits"),
        pytest.param([verified(codex(report(finding())))], "fix", id="blocker-in-round-1"),
        pytest.param([FIXED, verified(codex(report(finding())))], "fix", id="blocker-in-round-2"),
        pytest.param([FIXED, FIXED, verified(codex(report(finding())))], "draft", id="blocker-in-round-3"),
        pytest.param([verified(codex(report(finding("should-fix"))))], "fix", id="should-fix"),
        pytest.param([FIXED, FIXED, verified(codex(report(finding("should-fix"))))], "draft", id="should-fix-at-last"),
        pytest.param([FIXED, FIXED, verified(codex(report(finding("nit"))))], "open", id="nit-in-round-3"),
        pytest.param([FIXED, verified(codex(report()))], "open", id="fixed"),
        pytest.param([verified(codex("No findings."))], "draft", id="not-json"),
        pytest.param([verified(codex(report(finding("major"))))], "draft", id="unknown-severity"),
        pytest.param([verified(codex('{"findings": [{"severity": "nit"}]}'))], "draft", id="missing-fields"),
        pytest.param([verified(codex(report(finding(extra=1))))], "draft", id="extra-field"),
        pytest.param([verified(codex(report(finding("nit", line=True))))], "draft", id="line-is-a-boolean"),
        pytest.param([verified(AT_LIMIT, claude(report(finding("nit", line="7"))))], "draft", id="line-is-a-string"),
        pytest.param([verified(codex())], "draft", id="no-report"),
        pytest.param([verified(AT_LIMIT)], "claude", id="codex-at-its-limit"),
        pytest.param([FIXED, FIXED, verified(AT_LIMIT)], "claude", id="codex-at-its-limit-in-round-3"),
        pytest.param([verified(codex(error="exit code 1", events=OVERLOADED_EVENTS))], "draft", id="codex-overloaded"),
        pytest.param([verified(codex(error="exit code 2"))], "draft", id="codex-without-events"),
        pytest.param([verified(codex(report(), error="timed out"))], "draft", id="codex-timed-out"),
        pytest.param([verified(AT_LIMIT, claude(report()))], "open", id="claude-finds-nothing"),
        pytest.param([verified(AT_LIMIT, claude(report(finding())))], "fix", id="claude-finds-a-blocker"),
        pytest.param([FIXED, FIXED, verified(AT_LIMIT, claude(report(finding())))], "draft", id="claude-in-round-3"),
        pytest.param([verified(AT_LIMIT, claude(error="Idle for 600 s"))], "draft", id="both-fail"),
        pytest.param([verified(AT_LIMIT, claude("Fine."))], "draft", id="claude-not-json"),
    ],
)
def test_next(rounds: list[dict[str, Any]], expected: str) -> None:
    assert verification.decide(rounds)["next"] == expected


@pytest.mark.parametrize(
    ("message", "expected"),
    [
        pytest.param("You\u2019ve hit your usage limit. Try again later.", "claude", id="usage-limit"),
        pytest.param("Your workspace is out of credits. Add credits to continue.", "claude", id="out-of-credits"),
        pytest.param("You hit your spend cap. Raise it to continue.", "claude", id="spend-cap"),
        pytest.param("Quota exceeded. Check your plan and billing details.", "claude", id="quota"),
        pytest.param("Unexpected error: You\u2019ve hit your usage limit.", "draft", id="not-at-the-start"),
    ],
)
def test_messages_that_count_as_a_usage_limit(message: str, expected: str) -> None:
    events = json.dumps({"type": "turn.failed", "error": {"message": message}}, ensure_ascii=False)

    assert verification.decide([verified(codex(error="exit code 1", events=events))])["next"] == expected


def test_usage_limit_in_the_work_of_codex_is_no_limit() -> None:
    """An issue or a file about the limit, as #296, comes back in the events of the commands."""
    events = "\n".join(
        [
            json.dumps({"type": "item.completed", "item": {"type": "command_execution", "aggregated_output": LIMIT}}),
            "not an event",
            OVERLOADED_EVENTS,
        ]
    )

    assert verification.decide([verified(codex(error="exit code 1", events=events))])["next"] == "draft"


def test_the_implementer_gets_no_nits() -> None:
    result = verification.decide([verified(codex(report(finding("nit"), finding(), finding("should-fix"))))])

    assert result["findings"] == [finding(), finding("should-fix")]


@pytest.mark.parametrize(
    "rounds",
    [
        pytest.param([verified(codex(report(finding("nit"))))], id="at-once"),
        pytest.param([FIXED, verified(codex(report()))], id="after-a-fix"),
    ],
)
def test_no_note_when_codex_did_every_verification(rounds: list[dict[str, Any]]) -> None:
    assert verification.decide(rounds)["note"] == ""


def test_note_names_the_verifications_of_claude() -> None:
    rounds = [
        verified(AT_LIMIT, claude(report(finding())), answer="Fixed."),
        FIXED,
        verified(AT_LIMIT, claude(report())),
    ]

    assert verification.decide(rounds)["note"] == (
        "## Verification\n\n"
        "Codex was at its usage limit in verification 1, 3 of 3: Claude Code did it instead, with the model of the "
        "implementer."
    )


def test_note_of_a_draft_with_findings() -> None:
    rounds = [
        verified(codex(report(finding(), finding("nit"))), answer="Fixed, with a test."),
        verified(codex(report(finding("should-fix"))), answer="Rejected: ADR 0003."),
        verified(codex(report(finding("should-fix", line=9)))),
    ]

    assert verification.decide(rounds)["note"] == (
        "## Verification\n\n"
        "**Draft: findings remain after 3 verifications.** The maintainer decides.\n\n"
        "### Findings of verification 1\n\n"
        "- **blocker** (spec) `aiohttp_mcp/core.py:7`: A blocker.\n"
        "  - Scenario: An empty name gives a 500.\n"
        "  - Violates: The issue: refuse an empty name\n\n"
        "Answer of the implementer:\n\n"
        "Fixed, with a test.\n\n"
        "### Findings of verification 2\n\n"
        "- **should-fix** (spec) `aiohttp_mcp/core.py:7`: A should-fix.\n"
        "  - Scenario: An empty name gives a 500.\n"
        "  - Violates: The issue: refuse an empty name\n\n"
        "Answer of the implementer:\n\n"
        "Rejected: ADR 0003.\n\n"
        "### Findings of verification 3\n\n"
        "- **should-fix** (spec) `aiohttp_mcp/core.py:9`: A should-fix.\n"
        "  - Scenario: An empty name gives a 500.\n"
        "  - Violates: The issue: refuse an empty name"
    )


def test_note_of_a_draft_whose_verification_did_not_finish() -> None:
    rounds = [FIXED, verified(AT_LIMIT, claude(error="Idle for 600 s"))]

    assert verification.decide(rounds)["note"] == (
        "## Verification\n\n"
        "**Draft: verification 2 did not finish, so this branch is not verified.**\n\n"
        f"```text\nCodex: {LIMIT}\nClaude Code: Idle for 600 s\n```\n\n"
        "### Findings of verification 1\n\n"
        "- **blocker** (spec) `aiohttp_mcp/core.py:7`: A blocker.\n"
        "  - Scenario: An empty name gives a 500.\n"
        "  - Violates: The issue: refuse an empty name\n\n"
        "Answer of the implementer:\n\n"
        "Fixed, with a test."
    )


@pytest.mark.parametrize(
    ("attempt", "expected"),
    [
        pytest.param(
            codex(error="exit code 1", events=OVERLOADED_EVENTS), "Selected model is at capacity.", id="event"
        ),
        pytest.param(codex(error="timed out"), "timed out", id="no-event"),
        pytest.param(codex("Fine."), "The report does not match the schema: ", id="invalid-report"),
    ],
)
def test_note_gives_the_reason_of_a_failure(attempt: dict[str, Any], expected: str) -> None:
    assert f"```text\nCodex: {expected}" in verification.decide([verified(attempt)])["note"]


DESIGN = codex(report(finding(axis="design")), verifier="design")
SPEC = codex(report(finding("nit"), finding("should-fix")), verifier="spec")
STANDARDS = codex(report(), verifier="standards")


def test_the_implementer_gets_the_findings_of_all_verifiers_in_one_list() -> None:
    assert verification.decide([verified(DESIGN, SPEC, STANDARDS)]) == {
        "next": "fix",
        "verifiers": [],
        "findings": [finding(axis="design"), finding("should-fix")],
        "note": "",
    }


@pytest.mark.parametrize(
    ("rounds", "expected"),
    [
        pytest.param([FIXED, FIXED, verified(DESIGN, SPEC, STANDARDS)], "draft", id="findings-in-round-3"),
        pytest.param(
            [FIXED, verified(*(codex(report(), verifier=axis) for axis in ("design", "spec", "standards")))],
            "open",
            id="no-findings",
        ),
    ],
)
def test_next_after_several_verifiers(rounds: list[dict[str, Any]], expected: str) -> None:
    assert verification.decide(rounds)["next"] == expected


def test_one_verifier_that_does_not_finish_makes_a_draft() -> None:
    """The findings of the others are in it: the maintainer decides on them."""
    rounds = [verified(codex(report(), verifier="design"), SPEC, codex(error="timed out", verifier="standards"))]

    assert verification.decide(rounds) == {
        "next": "draft",
        "verifiers": [],
        "findings": [],
        "note": (
            "## Verification\n\n"
            "**Draft: verification 1 did not finish, so this branch is not verified.**\n\n"
            "```text\nCodex (standards): timed out\n```\n\n"
            "### Findings of verification 1\n\n"
            "- **should-fix** (spec) `aiohttp_mcp/core.py:7`: A should-fix.\n"
            "  - Scenario: An empty name gives a 500.\n"
            "  - Violates: The issue: refuse an empty name"
        ),
    }


def test_claude_does_only_the_work_of_the_verifiers_at_the_limit() -> None:
    at_limit = verified(DESIGN, codex(**LIMITED, verifier="spec"), codex(**LIMITED, verifier="standards"))

    decision = verification.decide([at_limit])

    assert (decision["next"], decision["verifiers"]) == ("claude", ["spec", "standards"])


def test_claude_is_not_tried_when_another_verifier_failed() -> None:
    rounds = [verified(DESIGN, codex(**LIMITED, verifier="spec"), codex(error="timed out", verifier="standards"))]

    decision = verification.decide(rounds)

    assert decision["next"] == "draft"
    assert f"```text\nCodex (spec): {LIMIT}\nCodex (standards): timed out\n```" in decision["note"]


def test_a_draft_gives_no_reason_for_a_verifier_that_claude_finished() -> None:
    limited = [codex(**LIMITED, verifier=axis) for axis in ("spec", "standards")]
    done = [claude(report(), verifier="spec"), claude(error="Idle for 600 s", verifier="standards")]

    assert verification.decide([verified(codex(report(), verifier="design"), *limited, *done)]) == {
        "next": "draft",
        "verifiers": [],
        "findings": [],
        "note": (
            "## Verification\n\n"
            "**Draft: verification 1 did not finish, so this branch is not verified.**\n\n"
            f"```text\nCodex (standards): {LIMIT}\nClaude Code (standards): Idle for 600 s\n```\n\n"
            "Codex was at its usage limit in verification 1 (spec) of 1: Claude Code did it instead, with the model of "
            "the implementer."
        ),
    }


def test_note_names_the_verifiers_claude_stood_in_for() -> None:
    limited = [codex(**LIMITED, verifier=axis) for axis in ("spec", "standards")]
    done = [claude(report(), verifier=axis) for axis in ("spec", "standards")]
    rounds = [verified(codex(report(), verifier="design"), *limited, *done)]

    assert verification.decide(rounds) == {
        "next": "open",
        "verifiers": [],
        "findings": [],
        "note": (
            "## Verification\n\n"
            "Codex was at its usage limit in verification 1 (spec, standards) of 1: Claude Code did it instead, with "
            "the model of the implementer."
        ),
    }


@pytest.mark.parametrize(
    ("added", "optional", "expected"),
    [
        pytest.param(49, False, ["all"], id="49-lines"),
        pytest.param(50, False, ["design", "spec", "standards"], id="50-lines"),
        pytest.param(49, True, [], id="49-lines-mechanical"),
        pytest.param(50, True, ["design", "spec", "standards"], id="50-lines-mechanical"),
    ],
)
def test_verifiers_by_the_size_of_the_change(added: int, optional: bool, expected: list[str]) -> None:
    assert verification.verifiers(added, optional) == expected


@pytest.fixture
def branch(tmp_path: Path) -> Path:
    """A repository whose branch adds 50 lines to the package and removes 10, and adds more elsewhere."""

    def git(*args: str) -> None:
        config = ["-c", "user.name=Test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"]
        subprocess.run(["git", "-C", str(tmp_path), *config, *args], check=True, capture_output=True)

    def write(path: str, content: bytes) -> None:
        (tmp_path / path).parent.mkdir(exist_ok=True)
        (tmp_path / path).write_bytes(content)

    git("init")
    write("aiohttp_mcp/core.py", b"old\n" * 10)
    git("add", ".")
    git("commit", "-m", "Base")
    git("update-ref", "refs/remotes/origin/master", "HEAD")
    write("aiohttp_mcp/core.py", b"new\n" * 20)
    write("aiohttp_mcp/new.py", b"new\n" * 30)
    write("aiohttp_mcp/logo.png", b"\0\n\n")
    for path in ("tests/test_core.py", "docs/core.md", "scripts/core.py", "aiohttp_mcp_extra/core.py"):
        write(path, b"new\n" * 100)
    git("add", ".")
    git("commit", "-m", "Change")
    return tmp_path


def test_only_lines_added_to_the_package_count(branch: Path) -> None:
    assert verification.added_lines(str(branch)) == 50


def test_main_prints_the_verifiers(
    branch: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setattr("sys.argv", ["verification.py", "--verifiers", str(branch), "--optional"])
    verification.main()

    assert json.loads(capsys.readouterr().out) == ["design", "spec", "standards"]


def test_schema_is_strict() -> None:
    """The structured output of OpenAI takes only objects with every property required and no others."""
    schema = json.loads(verification.schema())
    objects = [schema, *schema["$defs"].values()]

    assert [set(found["required"]) for found in objects] == [{"findings"}, set(finding())]
    assert all(found["properties"].keys() == set(found["required"]) for found in objects)
    assert all(found["additionalProperties"] is False for found in objects)


def test_main(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    monkeypatch.setattr("sys.argv", ["verification.py"])
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps([verified(codex(report()))])))
    verification.main()
    assert json.loads(capsys.readouterr().out) == {
        "next": "open",
        "verifiers": [],
        "findings": [],
        "note": "",
    }

    monkeypatch.setattr("sys.argv", ["verification.py", "--schema"])
    verification.main()
    assert capsys.readouterr().out.strip() == verification.schema()
