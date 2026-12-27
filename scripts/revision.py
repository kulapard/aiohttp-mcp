"""Find the pull request of Sandcastle whose review asks for changes.

``.sandcastle/main.mts`` runs it before it looks for a new issue. Prints ``{"number", "branch", "head", "review"}`` of
the oldest such pull request as JSON, or ``null``.

The verdict is the last line of a review by ``korok-reviewer[bot]``, before the line that names the model. Only the
latest verdict on the current head counts. A head Sandcastle has answered without a commit is not taken again: its
comment makes the reviewer review the same head once more, under a new ID, so that the ID of the review would not end
the loop. A draft waits for the maintainer and is skipped.

Usage: ``uv run scripts/revision.py``
"""

import json
import re
import subprocess
import sys
from typing import Any

REVIEWER = 373634519  # The user ID of korok-reviewer[bot], once korok-crew[bot]: a rename of the App changes the login
BRANCHES = "sandcastle/"
CHANGES_REQUESTED = "🔄 CHANGES REQUESTED"
VERDICTS = frozenset({"✅ APPROVED", CHANGES_REQUESTED, "⏸ INCONCLUSIVE", "🛑 MAINTAINER DECISION REQUIRED"})
# Not a dismissed or a pending review
SUBMITTED = frozenset({"COMMENTED", "APPROVED", "CHANGES_REQUESTED"})
MODEL_LINE = re.compile(r"LLM profile: .* · Model: .*")


def verdict(body: str | None) -> str | None:
    """The verdict a review ends with. None for one without: a reply in a thread is a review with an empty body."""
    lines = [line.strip() for line in (body or "").splitlines()]
    lines = [line for line in lines if line and not MODEL_LINE.fullmatch(line)]
    return lines[-1] if lines and lines[-1] in VERDICTS else None


def requesting_review(reviews: list[dict[str, Any]], head: str) -> int | None:
    """The ID of the reviewer's latest review with a verdict on ``head``, if it asks for changes."""
    verdicts = [
        (str(review["submitted_at"]), int(review["id"]), found)
        for review in reviews
        # The user of a deleted account is null
        if (review["user"] or {}).get("id") == REVIEWER
        and review["commit_id"] == head
        and review["state"] in SUBMITTED
        and (found := verdict(review["body"]))
    ]
    if not verdicts:
        return None
    _, review_id, latest = max(verdicts)
    return review_id if latest == CHANGES_REQUESTED else None


def answered(comments: list[dict[str, Any]], host: str, head: str) -> bool:
    """Whether Sandcastle, which comments with the login of the ``host``, has answered a review of ``head``."""
    # main.mts writes the marker. One by anyone else must not keep a pull request from its revision
    marker = f"<!-- sandcastle-answer: {head} -->"
    return any((comment["user"] or {}).get("login") == host and marker in comment["body"] for comment in comments)


def is_candidate(pull: dict[str, Any]) -> bool:
    """Whether the pull request is from a Sandcastle branch of this repository, not of a fork, and not a draft."""
    source = pull["head"]["repo"]  # null when the fork is deleted
    return bool(
        pull["head"]["ref"].startswith(BRANCHES)
        and source
        and source["full_name"] == pull["base"]["repo"]["full_name"]
        and not pull["draft"]  # main.mts opens a draft when the maintainer has to decide
    )


def output(*command: str) -> str:
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


def api(path: str) -> list[dict[str, Any]]:
    """Every item of a list of the GitHub API."""
    pages = json.loads(output("gh", "api", "--paginate", "--slurp", f"repos/{{owner}}/{{repo}}/{path}"))
    return [item for page in pages for item in page]


def main() -> None:
    # The heads from git: for a moment after a push the API can still give the old one, with the review just handled
    refs = output("git", "ls-remote", "origin", f"refs/heads/{BRANCHES}*")
    heads = {ref.removeprefix("refs/heads/"): sha for sha, ref in (line.split("\t") for line in refs.splitlines())}
    # Not "gh api user", which refuses the token of a GitHub App
    host = output("gh", "api", "graphql", "-f", "query={viewer{login}}", "--jq", ".data.viewer.login").strip()
    found = None
    for pull in api("pulls?state=open&sort=created&direction=asc&per_page=100"):
        number, branch = pull["number"], pull["head"]["ref"]
        if not is_candidate(pull) or branch not in heads:
            continue
        head = heads[branch]
        review = requesting_review(api(f"pulls/{number}/reviews?per_page=100"), head)
        if review is None:
            continue
        if not answered(api(f"issues/{number}/comments?per_page=100"), host, head):
            found = {"number": number, "branch": branch, "head": head, "review": review}
            break
    sys.stdout.write(json.dumps(found) + "\n")


if __name__ == "__main__":
    main()
