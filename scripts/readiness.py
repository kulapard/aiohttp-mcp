"""Find the issue Sandcastle starts on, and check that its design is decided.

``.sandcastle/main.mts`` runs it when no pull request needs a revision. It takes the candidates in order
(``is_candidate``, ``order``) and asks Jev, a model of TypeSafe that answers yes/no questions with a probability, about
the text of each. The first one whose design is decided is printed as JSON, ``{"number", "text", "review"}``, or
``null`` if there is none. Each one before it goes back to triage, with a comment that says why.

``text`` is what Jev judged, and all the implementer gets: the title, the body and the comments of the repository owner.
The repository is public, and a comment by anyone else is not a decision. ``review`` is false for a small mechanical
change: it is verified only if it turns out large (``scripts/verification.py``).

An error of TypeSafe ends the script before it changes the issue. ``TYPESAFE_API_KEY`` is read from the environment.
Keep it out of ``.sandcastle/.env``, which the agents can read.

Usage::

    uv run scripts/readiness.py
    uv run scripts/readiness.py --check N  # print the answers and the decision on issue N, change nothing
    uv run scripts/readiness.py --hand-back N --questions=TEXT  # back to triage with the implementer's questions
"""

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from typing import Any

NEEDED = frozenset({"Sandcastle", "ready-for-agent"})
UNTRIAGED = frozenset({"needs-triage", "needs-info"})
PRIORITIES = ("priority:high", "priority:medium", "priority:low")
# "Blocked by: #1, #2", the form of docs/agents/issue-tracker.md, also inside a line and without the colon
BLOCKED_BY = re.compile(r"\bblocked by[:* \t]*((?:#\d+(?:[ \t]*,)?(?:[ \t]+and\b)?[ \t]*)+)", re.IGNORECASE)

ISSUES = """
query($owner: String!, $repo: String!, $endCursor: String) {
  repository(owner: $owner, name: $repo) {
    issues(first: 50, after: $endCursor, states: OPEN, labels: ["Sandcastle"]) {
      nodes {
        number
        body
        labels(first: 100) { nodes { name } }
        closedByPullRequestsReferences { totalCount }
        blockedBy(first: 100) { nodes { state } }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""

API = "https://api.typesafe.ai/v1/systemone"
# The thresholds below were measured on this version with exactly these questions (#295): a change of either means
# measuring again
MODEL = "jev-1.14.0"
QUESTIONS = {
    "behaviour": {
        "question": (
            "Does the text in `issue` and `comments` state concretely what will be different once the work is done?"
        ),
        "yes_when": (
            "It states the resulting behaviour, output or state of the code base, so two developers would build "
            "the same visible result"
        ),
        "no_when": "It only names a feature or a problem, or leaves the resulting behaviour to be designed",
    },
    "api_touched": {
        "question": (
            "Does the work add or change public API that applications call: a class, function, decorator, "
            "parameter or setting?"
        ),
        "yes_when": "Applications get a new or changed name or signature",
        "no_when": "Only internals, tests, docs, tooling or the content of responses change",
    },
    "api_given": {
        "question": "Are the names and signatures of the new or changed public API given as decided?",
        "yes_when": "Exact names, and how an application calls them, are given as decided",
        "no_when": "They are missing, or are listed as a question or only as a proposal",
    },
    "protocol_touched": {
        "question": "Does the work change what the server sends or accepts under the MCP protocol?",
        "yes_when": "Messages, error codes, fields or headers of the protocol change",
        "no_when": "The protocol messages stay the same",
    },
    "protocol_cited": {
        "question": "Is the section of the MCP specification that the work depends on named or quoted?",
        "yes_when": "A section or a sentence of the specification is named or quoted",
        "no_when": "No section of the specification is named",
    },
    "acceptance": {
        "question": "Are there acceptance criteria that a test or a command can check?",
        "yes_when": "There is a list of criteria with observable results",
        "no_when": "There are no criteria, or only vague goals",
    },
    "open_decision": {
        "question": "Is a design decision still open, which has to be made before the work can start?",
        "yes_when": (
            "The text lists questions to decide or says that the design comes first, and no later part of `issue`"
            " or `comments` answers them"
        ),
        "no_when": (
            "There are no such questions, or a later part of the text, such as an agent brief or a section of "
            "decisions, answers each one"
        ),
    },
    "scope": {
        "question": "Does the text say what does not belong to the work?",
        "yes_when": "Non-goals, out-of-scope items or explicit limits are listed",
        "no_when": "No limit of the work is stated",
    },
    "simple": {
        "question": "Is this a small mechanical change that needs no review by a second developer?",
        "yes_when": "A typo, a comment, a doc line, a version or configuration value: no logic changes",
        "no_when": "Any logic, test design, public behaviour or refactoring is involved",
    },
}

LINK = "[What a decided design has](https://github.com/kulapard/aiohttp-mcp/blob/master/docs/agents/decided-design.md)."
UNDECIDED = f"""\
_Sandcastle (AI) returns this issue to triage: its design does not look decided._

{{points}}

{LINK} Settle each point in the body or in a comment of the repository owner, then replace `needs-triage` with \
`ready-for-agent`."""
# Stays in the text of the next check, which stops the issue until the questions are answered, and gives a short answer
# its context. Jev may miss an answer in the body, which comes before the questions
QUESTIONS_LEFT = f"""\
_Sandcastle (AI) returns this issue to triage: the implementer found decisions that are open._

{{points}}

{LINK} Answer in a comment of the repository owner. If you answer in the body, delete this comment. Then replace \
`needs-triage` with `ready-for-agent`."""
# Ends the comment about the answers of Jev. The host may post it as the owner, but it decides nothing, and Jev takes it
# for an open decision, also after the maintainer has settled the points in the body
VERDICT = "\n\n<!-- sandcastle-not-ready -->"


def label_names(issue: dict[str, Any]) -> set[str]:
    return {label["name"] for label in issue["labels"]["nodes"]}


def named_blockers(body: str) -> list[int]:
    """The issues that a ``Blocked by`` line of the body names."""
    return [int(number) for names in BLOCKED_BY.findall(body) for number in re.findall(r"\d+", names)]


def is_candidate(issue: dict[str, Any]) -> bool:
    """Whether the issue is triaged, has no pull request, and has no open blocker."""
    names = label_names(issue)
    return (
        names >= NEEDED
        and not names & UNTRIAGED
        and not issue["closedByPullRequestsReferences"]["totalCount"]
        and all(blocker["state"] == "CLOSED" for blocker in issue["blockedBy"]["nodes"])
        and not any(is_open(number) for number in named_blockers(issue["body"]))
    )


def order(issue: dict[str, Any]) -> tuple[bool, int, int]:
    """Bugs first, then by priority, then the oldest."""
    names = label_names(issue)
    priority = next((rank for rank, name in enumerate(PRIORITIES) if name in names), len(PRIORITIES))
    return "bug" not in names, priority, int(issue["number"])


def undecided(answers: dict[str, float]) -> list[str]:
    """What is missing in the design, by the answers of Jev. Empty if the design is decided."""
    points = []
    if answers["open_decision"] >= 0.3:
        points.append(f"A design decision looks open ({answers['open_decision']:.2f}, has to be below 0.3)")
    if answers["behaviour"] < 0.5:
        points.append(f"The resulting behaviour is not concrete ({answers['behaviour']:.2f}, has to be 0.5 or more)")
    if answers["acceptance"] < 0.7:
        points.append(
            "There are no acceptance criteria that a test or a command can check "
            f"({answers['acceptance']:.2f}, has to be 0.7 or more)"
        )
    if answers["api_touched"] > 0.3 and answers["api_given"] < 0.7:
        points.append(
            "The public API changes, and its names and signatures are not given as decided "
            f"({answers['api_given']:.2f}, has to be 0.7 or more)"
        )
    return points


def needs_review(answers: dict[str, float]) -> bool:
    """Whether the change is verified even if it is not large. A small mechanical one goes without."""
    return answers["simple"] < 0.7


def output(*command: str) -> str:
    return subprocess.run(command, check=True, stdout=subprocess.PIPE, encoding="utf-8").stdout


def api(path: str) -> Any:
    return json.loads(output("gh", "api", f"repos/{{owner}}/{{repo}}/{path}"))


def is_open(number: int) -> bool:
    """Whether the issue or pull request is open."""
    return bool(api(f"issues/{number}")["state"] == "open")


def labelled_issues() -> list[dict[str, Any]]:
    """The open issues labelled ``Sandcastle``."""
    variables = ("-F", "owner={owner}", "-F", "repo={repo}", "-f", f"query={ISSUES}")
    pages = json.loads(output("gh", "api", "graphql", "--paginate", "--slurp", *variables))
    return [issue for page in pages for issue in page["data"]["repository"]["issues"]["nodes"]]


def text_of(number: int) -> dict[str, Any]:
    """The text of the issue, as Jev and the implementer get it."""
    issue = api(f"issues/{number}")
    pages = json.loads(
        output("gh", "api", "--paginate", "--slurp", f"repos/{{owner}}/{{repo}}/issues/{number}/comments?per_page=100")
    )
    return {
        "issue": {"title": issue["title"], "body": issue["body"] or ""},
        "comments": [
            {"author": comment["user"]["login"], "date": comment["created_at"], "body": comment["body"]}
            for page in pages
            for comment in page
            if comment["author_association"] == "OWNER" and not comment["body"].endswith(VERDICT)
        ],
    }


def ask(text: dict[str, Any]) -> dict[str, float]:
    """The probability of a yes to each question about the text."""
    questions = {name: {"type": "noul", "instructions": question} for name, question in QUESTIONS.items()}
    request = urllib.request.Request(
        API,
        json.dumps({"model": MODEL, "state": text, "questions": questions}).encode(),
        {"Authorization": f"Bearer {os.environ['TYPESAFE_API_KEY']}", "Content-Type": "application/json"},
    )
    try:
        # Without a timeout, a connection that hangs would hang the whole run
        with urllib.request.urlopen(request, timeout=60) as response:
            answers = json.load(response)["answers"]
    except urllib.error.HTTPError as error:
        raise RuntimeError(f"TypeSafe answered {error.code}: {error.read().decode(errors='replace')}") from error
    return {name: float(answers[name]["noul"]) for name in QUESTIONS}


def hand_back(number: int, comment: str) -> None:
    """Tell the maintainer what is missing, and return the issue to triage. ``Sandcastle`` stays on it."""
    # The comment first: if the second call fails, the issue is not left in triage without a reason
    output("gh", "issue", "comment", str(number), "--body", comment)
    output("gh", "issue", "edit", str(number), "--remove-label", "ready-for-agent", "--add-label", "needs-triage")


def next_issue() -> dict[str, Any] | None:
    """The first candidate whose design is decided. The candidates before it are handed back."""
    for issue in sorted(labelled_issues(), key=order):
        if not is_candidate(issue):
            continue
        number = issue["number"]
        text = text_of(number)
        answers = ask(text)
        points = undecided(answers)
        sys.stderr.write(f"#{number}: {'back to triage' if points else 'ready'} {json.dumps(answers)}\n")
        if not points:
            return {"number": number, "text": text, "review": needs_review(answers)}
        found = "\n".join(f"- {point}" for point in points)
        hand_back(number, UNDECIDED.format(points=found) + VERDICT)
    return None


def check(number: int) -> dict[str, Any]:
    """The answers and the decision on one issue, whatever its state and labels."""
    answers = ask(text_of(number))
    points = undecided(answers)
    return {
        "number": number,
        "answers": answers,
        "ready": not points,
        "undecided": points,
        "review": needs_review(answers),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Find the issue Sandcastle starts on")
    parser.add_argument("--check", type=int, metavar="N", help="print the decision on issue N, change nothing")
    parser.add_argument("--hand-back", type=int, metavar="N", help="return issue N to triage with --questions")
    parser.add_argument("--questions", help="the open decisions the implementer found, in Markdown")
    args = parser.parse_args()
    if args.hand_back is not None:
        if not args.questions:
            parser.error("--hand-back needs --questions")
        hand_back(args.hand_back, QUESTIONS_LEFT.format(points=args.questions))
        return
    result = next_issue() if args.check is None else check(args.check)
    sys.stdout.write(json.dumps(result) + "\n")


if __name__ == "__main__":
    main()
