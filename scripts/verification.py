"""Decide what follows a verification of a Sandcastle branch: a fix, a pull request, or a draft.

``.sandcastle/main.mts`` first asks it which verifiers a verification needs: one for each axis of
``docs/agents/review-brief.md`` if the change is large, one for ``all`` of them if not.

It runs it again when all of them have ended. It reads the verifications so far as JSON from the standard input, oldest
first: ``[{"attempts": [...], "answer"}]``. ``answer`` is what the implementer said to the findings. An attempt is
``{"verifier", "by", "report", "error", "events"}``: the verifier as above, ``codex`` or ``claude``, its last message,
why it failed or ``null``, and for Codex the output of ``codex exec --json``.

It prints ``{"next", "verifiers", "findings", "note"}``. ``next`` is one of:

- ``claude``: Codex is at its usage limit, so Claude Code does the work of ``verifiers``. No other error leads there
- ``fix``: the implementer handles ``findings``, and a new verification follows
- ``open``: open the pull request
- ``draft``: open it as a draft, since findings remain after the last verification, or this one did not finish

``note`` is what the pull request says about the verification, in Markdown. Empty if there is nothing to say. A nit
goes to the log only: it is in neither.

Usage::

    uv run scripts/verification.py < verifications.json
    uv run scripts/verification.py --schema  # print the JSON schema of a report
    uv run scripts/verification.py --verifiers <worktree> [--optional]  # print the verifiers its branch needs, as JSON
"""

import argparse
import json
import subprocess
import sys
from collections.abc import Sequence
from typing import Any, Literal, get_args

from pydantic import BaseModel, ConfigDict, ValidationError

# At most two fixes (#296)
MAX_VERIFICATIONS = 3
# Lines added to the package from which a change is large (#297)
LARGE = 50
Axis = Literal["design", "spec", "standards"]
# How the message of a failed turn begins when Codex is at a limit: the maintainer's list in #296
LIMITS = (
    "You\u2019ve hit your usage limit",
    "Your workspace is out of credits",
    "You hit your spend cap",
    "Quota exceeded",
)
NAMES = {"codex": "Codex", "claude": "Claude Code"}


class Finding(BaseModel):
    model_config = ConfigDict(extra="forbid")

    severity: Literal["blocker", "should-fix", "nit"]
    axis: Axis
    file: str
    line: int
    problem: str
    scenario: str
    rule: str


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[Finding]


def added_lines(worktree: str) -> int:
    """The lines the branch in ``worktree`` adds to the package. Tests, documentation and scripts do not count."""
    diff = ["git", "-C", worktree, "diff", "--numstat", "origin/master...HEAD", "--", "aiohttp_mcp/"]
    added = [line.split("\t")[0] for line in subprocess.check_output(diff, encoding="utf-8").splitlines()]
    return sum(int(count) for count in added if count != "-")  # "-": a binary file


def verifiers(added: int, optional: bool) -> list[str]:
    """Who verifies a change. ``optional`` is for a small mechanical one, which needs nobody unless it is large."""
    if added >= LARGE:
        return list(get_args(Axis))
    return [] if optional else ["all"]


def schema() -> str:
    return json.dumps(Report.model_json_schema())


def turn_error(events: str) -> str | None:
    """Why the turn of Codex failed, by the output of ``codex exec --json``."""
    for line in events.splitlines():
        try:
            event = json.loads(line)
        except ValueError:  # a line cut off by the timeout
            continue
        if event["type"] == "turn.failed":
            return str(event["error"]["message"])
    return None


def at_limit(attempt: dict[str, Any]) -> bool:
    """Whether Codex is at its usage limit. The events have no error code, only the message."""
    return (turn_error(attempt.get("events", "")) or "").startswith(LIMITS)


def result(attempt: dict[str, Any]) -> tuple[list[Finding], str | None]:
    """The findings of the attempt that need a fix, or why it gave no valid report."""
    if attempt["error"] is not None:
        return [], turn_error(attempt.get("events", "")) or str(attempt["error"])
    try:
        # Strict: the text of Claude Code meets the schema only here, and true or "7" is no line number
        report = Report.model_validate_json(attempt["report"], strict=True)
    except ValidationError as error:
        return [], f"The report does not match the schema: {error}"
    return [finding for finding in report.findings if finding.severity != "nit"], None


def final(verification: dict[str, Any]) -> list[dict[str, Any]]:
    """The last attempt of each verifier: that of Claude Code, if Codex was at its limit."""
    return list({attempt["verifier"]: attempt for attempt in verification["attempts"]}.values())


def to_fix(verification: dict[str, Any]) -> list[Finding]:
    """The findings of all verifiers that need a fix."""
    return [finding for attempt in final(verification) for finding in result(attempt)[0]]


def failures(verification: dict[str, Any]) -> list[str]:
    """Why each verifier that did not finish failed, with both reasons if Claude Code failed too."""
    unfinished = {attempt["verifier"] for attempt in final(verification) if result(attempt)[1]}
    return [
        f"{NAMES[attempt['by']]}{among([attempt['verifier']])}: {result(attempt)[1]}"
        for attempt in verification["attempts"]
        if attempt["verifier"] in unfinished
    ]


def among(names: list[str]) -> str:
    """Which verifiers of several, in brackets. Empty for the one that does it all."""
    return "" if names == ["all"] else f" ({', '.join(names)})"


def listed(finding: Finding) -> str:
    return (
        f"- **{finding.severity}** ({finding.axis}) `{finding.file}:{finding.line}`: {finding.problem}\n"
        f"  - Scenario: {finding.scenario}\n"
        f"  - Violates: {finding.rule}"
    )


def history(rounds: list[dict[str, Any]]) -> list[str]:
    """The findings of each verification, with the answers to them."""
    parts: list[str] = []
    for number, verification in enumerate(rounds, 1):
        if findings := to_fix(verification):
            parts += [f"### Findings of verification {number}", "\n".join(map(listed, findings))]
        if verification["answer"]:
            parts += ["Answer of the implementer:", verification["answer"]]
    return parts


def note(rounds: list[dict[str, Any]], draft: str | None) -> str:
    """What the pull request says about the verification. ``draft`` is why it is a draft, if it is one."""
    by_claude = [
        f"{number}{among(names)}"
        for number, verification in enumerate(rounds, 1)
        if (
            names := [
                attempt["verifier"]
                for attempt in final(verification)
                if attempt["by"] == "claude" and result(attempt)[1] is None
            ]
        )
    ]
    parts = [draft] if draft else []
    if by_claude:
        parts.append(
            f"Codex was at its usage limit in verification {', '.join(by_claude)} of {len(rounds)}: Claude Code did it "
            "instead, with the model of the implementer."
        )
    if draft:
        parts += history(rounds)
    return "\n\n".join(["## Verification", *parts]) if parts else ""


def decision(
    following: str, note: str = "", *, findings: Sequence[Finding] = (), verifiers: Sequence[str] = ()
) -> dict[str, Any]:
    return {
        "next": following,
        "verifiers": list(verifiers),
        "findings": [finding.model_dump() for finding in findings],
        "note": note,
    }


def decide(rounds: list[dict[str, Any]]) -> dict[str, Any]:
    failed = [attempt for attempt in final(rounds[-1]) if result(attempt)[1]]
    # Claude Code cannot save a verification in which another verifier failed for good
    if failed and all(at_limit(attempt) for attempt in failed):
        return decision("claude", verifiers=[attempt["verifier"] for attempt in failed])
    if failed:
        reasons = "\n".join(failures(rounds[-1]))
        draft = (
            f"**Draft: verification {len(rounds)} did not finish, so this branch is not verified.**"
            f"\n\n```text\n{reasons}\n```"
        )
        return decision("draft", note(rounds, draft))
    findings = to_fix(rounds[-1])
    if not findings:
        return decision("open", note(rounds, None))
    if len(rounds) < MAX_VERIFICATIONS:
        return decision("fix", findings=findings)
    draft = f"**Draft: findings remain after {len(rounds)} verifications.** The maintainer decides."
    return decision("draft", note(rounds, draft))


def main() -> None:
    parser = argparse.ArgumentParser(description="Decide what follows a verification of a Sandcastle branch")
    parser.add_argument("--schema", action="store_true", help="print the JSON schema of a report")
    parser.add_argument("--verifiers", metavar="WORKTREE", help="print the verifiers the branch in this worktree needs")
    parser.add_argument("--optional", action="store_true", help="with --verifiers: none unless the change is large")
    args = parser.parse_args()
    if args.schema:
        output = schema()
    elif args.verifiers:
        output = json.dumps(verifiers(added_lines(args.verifiers), args.optional))
    else:
        output = json.dumps(decide(json.load(sys.stdin)))
    sys.stdout.write(output + "\n")


if __name__ == "__main__":
    main()
