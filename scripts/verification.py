"""Decide what follows a verification of a Sandcastle branch: a fix, a pull request, or a draft.

``.sandcastle/main.mts`` runs it after each attempt to verify a branch. It reads the verifications so far as JSON from
the standard input, oldest first: ``[{"attempts": [...], "answer"}]``. ``answer`` is what the implementer said to the
findings. An attempt is ``{"by", "report", "error", "events"}``: ``codex`` or ``claude``, its last message, why it
failed or ``null``, and for Codex the output of ``codex exec --json``.

It prints ``{"next", "findings", "note"}``. ``next`` is one of:

- ``claude``: Codex is at its usage limit, so Claude Code does this verification. No other error leads there
- ``fix``: the implementer handles ``findings``, and a new verification follows
- ``open``: open the pull request
- ``draft``: open it as a draft, since findings remain after the last verification, or this one did not finish

``note`` is what the pull request says about the verification, in Markdown. Empty if there is nothing to say. A nit
goes to the log only: it is in neither.

Usage::

    uv run scripts/verification.py < verifications.json
    uv run scripts/verification.py --schema  # print the JSON schema of a report
"""

import argparse
import json
import sys
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, ValidationError

# At most two fixes (#296)
MAX_VERIFICATIONS = 3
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
    axis: Literal["design", "spec", "standards"]
    file: str
    line: int
    problem: str
    scenario: str
    rule: str


class Report(BaseModel):
    model_config = ConfigDict(extra="forbid")

    findings: list[Finding]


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
        findings, _ = result(verification["attempts"][-1])
        if findings:
            parts += [f"### Findings of verification {number}", "\n".join(map(listed, findings))]
        if verification["answer"]:
            parts += ["Answer of the implementer:", verification["answer"]]
    return parts


def note(rounds: list[dict[str, Any]], draft: str | None) -> str:
    """What the pull request says about the verification. ``draft`` is why it is a draft, if it is one."""
    last = [done["attempts"][-1] for done in rounds]
    by_claude = [
        str(number) for number, done in enumerate(last, 1) if done["by"] == "claude" and result(done)[1] is None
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


def decide(rounds: list[dict[str, Any]]) -> dict[str, Any]:
    attempts = rounds[-1]["attempts"]
    if at_limit(attempts[-1]):
        return {"next": "claude", "findings": [], "note": ""}
    findings, failure = result(attempts[-1])
    if failure:
        reasons = "\n".join(f"{NAMES[attempt['by']]}: {result(attempt)[1]}" for attempt in attempts)
        draft = (
            f"**Draft: verification {len(rounds)} did not finish, so this branch is not verified.**"
            f"\n\n```text\n{reasons}\n```"
        )
        return {"next": "draft", "findings": [], "note": note(rounds, draft)}
    if not findings:
        return {"next": "open", "findings": [], "note": note(rounds, None)}
    if len(rounds) < MAX_VERIFICATIONS:
        return {"next": "fix", "findings": [finding.model_dump() for finding in findings], "note": ""}
    draft = f"**Draft: findings remain after {len(rounds)} verifications.** The maintainer decides."
    return {"next": "draft", "findings": [], "note": note(rounds, draft)}


def main() -> None:
    parser = argparse.ArgumentParser(description="Decide what follows a verification of a Sandcastle branch")
    parser.add_argument("--schema", action="store_true", help="print the JSON schema of a report")
    args = parser.parse_args()
    sys.stdout.write((schema() if args.schema else json.dumps(decide(json.load(sys.stdin)))) + "\n")


if __name__ == "__main__":
    main()
