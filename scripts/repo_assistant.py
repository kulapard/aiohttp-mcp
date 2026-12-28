"""The parts of the Repo Assistant (``.github/workflows/repo-assistant.yml``) that decide what Claude sees and does.

Claude never writes to GitHub: it returns JSON or a patch, and a job without the Claude token checks that here. Two
sessions keep strangers and the shell apart: triage reads issues by anyone and has no shell, the code session has a
shell and reads only text by the repository owner.

Usage, all of it from the workflow, with the standard library only::

    repo_assistant.py queue OWNER RUN_NUMBER ISSUES PRS OUT   # writes OUT/triage.json and OUT/code.json
    repo_assistant.py triage TRIAGE RESULT                    # prints the labels and comments to apply
    repo_assistant.py pull-request CODE RESULT RUN_URL PATHS  # prints the title and body of the pull request
"""

import json
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import Any

BRANCH_PREFIX = "repo-assistant/"
MAX_TRIAGED = 5
MAX_OPEN_PRS = 3
MAX_COMMENT = 1500

# An issue with one of these was triaged, or belongs to another agent
TRIAGED = frozenset(
    {"needs-triage", "needs-info", "ready-for-agent", "ready-for-human", "wontfix", "Sandcastle", "openhands"}
    | {"openhands-triage", "priority:low", "priority:medium", "priority:high"}
)
NOT_TO_FIX = frozenset({"Sandcastle", "openhands", "needs-triage", "needs-info", "wontfix"})
TYPES = frozenset({"bug", "enhancement", "documentation", "question"})
STATES = frozenset({"needs-triage", "needs-info"})

_EDITABLE = re.compile(r"aiohttp_mcp/.+|(tests|examples)/[^/]+\.py|docs/[^/]+\.md|README\.md|CHANGELOG\.md")


def _labels(issue: dict[str, Any]) -> set[str]:
    return {label["name"] for label in issue["labels"]}


def _owner_text(item: dict[str, Any], owner: str) -> dict[str, Any] | None:
    """``item`` with what ``owner`` wrote and nothing else, or ``None`` if that is nothing."""
    comments = [comment["body"] for comment in item["comments"] if comment["author"]["login"] == owner]
    if item["author"]["login"] == owner:
        return {
            "number": item["number"],
            "title": item["title"],
            "body": item["body"],
            "owner_comments": comments,
        }
    return {"number": item["number"], "owner_comments": comments} if comments else None


def triage_input(issues: list[dict[str, Any]]) -> dict[str, Any]:
    """The oldest new issues in full, and the titles of all issues to find duplicates among."""
    new = [
        issue
        for issue in sorted(issues, key=lambda issue: issue["number"])
        if issue["state"] == "OPEN" and not issue["author"]["is_bot"] and not _labels(issue) & TRIAGED
    ]
    return {
        "new": [
            {
                "number": issue["number"],
                "title": issue["title"],
                "body": issue["body"],
                "comments": [
                    {"author": comment["author"]["login"], "body": comment["body"]} for comment in issue["comments"]
                ],
            }
            for issue in new[:MAX_TRIAGED]
        ],
        "all": [{"number": issue["number"], "state": issue["state"], "title": issue["title"]} for issue in issues],
    }


def _fixes(issues: list[dict[str, Any]], open_prs: list[dict[str, Any]], owner: str) -> list[dict[str, Any]]:
    """The bugs the owner approved that no open pull request closes, oldest first, in the owner's words."""
    taken = {reference["number"] for pr in open_prs for reference in pr["closingIssuesReferences"]}
    return [
        text
        for issue in sorted(issues, key=lambda issue: issue["number"])
        if issue["state"] == "OPEN" and issue["number"] not in taken
        if (labels := _labels(issue)) >= {"bug", "ready-for-agent"} and not labels & NOT_TO_FIX
        if (text := _owner_text(issue, owner))
    ]


def code_input(
    issues: list[dict[str, Any]], prs: list[dict[str, Any]], owner: str, audit_file: str
) -> dict[str, Any] | None:
    """The work of the code session, or ``None`` while enough of its pull requests wait for a review."""
    # A fork can use the prefix too, and anyone can write any text into a pull request
    own = [
        pr
        for pr in prs
        if pr["author"]["login"] == "app/github-actions"
        and not pr["isCrossRepository"]
        and pr["headRefName"].startswith(BRANCH_PREFIX)
    ]
    open_prs = [pr for pr in prs if pr["state"] == "OPEN"]
    if sum(pr["state"] == "OPEN" for pr in own) >= MAX_OPEN_PRS:
        return None
    return {
        "fixes": _fixes(issues, open_prs, owner),
        "audit_file": audit_file,
        "open_prs": [
            {"number": pr["number"], "title": pr["title"]}
            for pr in open_prs
            if pr in own or pr["author"]["login"] == owner
        ],
        "own_rejected_prs": [
            {
                "number": pr["number"],
                "title": pr["title"],
                "owner_comments": [
                    comment["body"] for comment in pr["comments"] if comment["author"]["login"] == owner
                ],
            }
            for pr in own
            if pr["state"] == "CLOSED"
        ],
        "open_issues": [text for issue in issues if issue["state"] == "OPEN" and (text := _owner_text(issue, owner))],
    }


def _comment(text: str, duplicate_of: int | None) -> str:
    """The comment to post, or nothing. A stranger's issue may have dictated ``text``.

    So it goes into a code block, where GitHub makes no links and notifies nobody, whatever the text is.
    """
    parts = [] if duplicate_of is None else [f"Possible duplicate of #{duplicate_of}."]
    # The shell drops NUL, which may join two runs of backticks, and jq fails on a lone surrogate
    text = "".join(char for char in text if char.isprintable() or char.isspace()).strip()
    if len(text) > MAX_COMMENT or "sk-ant-" in text:
        sys.stderr.write("A comment was not posted: it is too long, or holds a token\n")
    elif text:
        # Only a line of at least as many backticks closes the block
        fence = "`" * max(3, 1 + max(map(len, re.findall("`+", text)), default=0))
        lines = [part for line in text.splitlines() for part in textwrap.wrap(line, 90) or [""]]
        parts.append("\n".join(["Repo Assistant, an automated agent:", "", f"{fence}text", *lines, fence]))
    return "\n\n".join(parts)


def triage_actions(given: dict[str, Any], result: dict[str, Any]) -> list[dict[str, Any]]:
    """The labels and the comment for each issue Claude was given; ``ValueError`` for anything it was not asked for."""
    new = {issue["number"] for issue in given["new"]}
    known = {issue["number"] for issue in given["all"]}
    actions = []
    for item in result["issues"]:
        number, duplicate_of = item["number"], item["duplicate_of"]
        if number not in new:
            raise ValueError(f"Issue {number} was not given, or is there twice")
        if item["type"] not in {*TYPES, None} or item["state"] not in STATES:
            raise ValueError(f"Issue {number}: labels {item['type']!r}, {item['state']!r} are not allowed")
        if duplicate_of is not None and (duplicate_of == number or duplicate_of not in known):
            raise ValueError(f"Issue {number}: {duplicate_of} is no other issue")
        new.remove(number)
        labels = [item["state"]]
        if item["type"] is not None:
            labels.append(item["type"])
        if duplicate_of is not None:
            labels.append("duplicate")
        actions.append({"number": number, "labels": labels, "comment": _comment(item["comment"], duplicate_of)})
    return actions


def pull_request(given: dict[str, Any], result: dict[str, Any], run_url: str, paths: list[str]) -> dict[str, str]:
    """The title and body for the patch that changes ``paths``; ``ValueError`` for a patch that must not be opened."""
    if not paths:
        raise ValueError("The patch is empty")
    if refused := [path for path in paths if not _EDITABLE.fullmatch(path) or ".." in path.split("/")]:
        raise ValueError(f"The patch changes files it may not: {', '.join(refused)}")
    title = " ".join(result["title"].split())
    if not title or not result["body"].strip():
        raise ValueError("The pull request has no title or no body")
    closes = ""
    if (fixed := result["fixes_issue"]) is not None:
        if fixed not in {issue["number"] for issue in given["fixes"]}:
            raise ValueError(f"Issue {fixed} was not given to fix")
        closes = f"\n\nCloses #{fixed}"
    footer = f"\n\n---\nOpened by the [Repo Assistant]({run_url}), an automated agent."
    return {"title": title, "body": result["body"].strip() + closes + footer}


def audited_files() -> list[str]:
    """The modules and pages of ``docs/`` that the code session looks at, one per run."""
    patterns = ["aiohttp_mcp/*.py", "docs/*.md", ":!:*/__init__.py", ":!:docs/adr", ":!:docs/agents"]
    return subprocess.run(
        ["git", "ls-files", *patterns], check=True, capture_output=True, text=True
    ).stdout.splitlines()


def _load(path: str) -> Any:
    return json.loads(Path(path).read_text())


def main(argv: list[str]) -> None:
    match argv:
        case ["queue", owner, run_number, issues_path, prs_path, out]:
            issues, files = _load(issues_path), audited_files()
            audit_file = files[int(run_number) % len(files)]
            code = code_input(issues, _load(prs_path), owner, audit_file)
            Path(out, "triage.json").write_text(json.dumps(triage_input(issues), indent=1))
            Path(out, "code.json").write_text(json.dumps(code, indent=1))
        case ["triage", given, result]:
            sys.stdout.write(json.dumps(triage_actions(_load(given), _load(result))))
        case ["pull-request", given, result, run_url, paths]:
            names = Path(paths).read_text().splitlines()
            sys.stdout.write(json.dumps(pull_request(_load(given), _load(result), run_url, names)))
        case _:
            raise SystemExit(__doc__)


if __name__ == "__main__":
    main(sys.argv[1:])
