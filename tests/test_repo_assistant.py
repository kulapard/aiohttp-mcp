"""``scripts/repo_assistant.py``: what the Claude sessions of the Repo Assistant read, and what they may cause."""

from typing import Any

import pytest
import repo_assistant  # scripts/ is on the path: pythonpath in [tool.pytest.ini_options]

OWNER = "owner"
RUN_URL = "https://github.com/kulapard/aiohttp-mcp/actions/runs/1"


def comment(login: str, body: str) -> dict[str, Any]:
    return {"author": {"login": login}, "body": body}


def issue(number: int, *labels: str, author: str = OWNER, **fields: Any) -> dict[str, Any]:
    return {
        "number": number,
        "title": f"Title {number}",
        "body": f"Body {number}",
        "state": "OPEN",
        "author": {"login": author, "is_bot": False},
        "labels": [{"name": label} for label in labels],
        "comments": [],
    } | fields


def pr(number: int, **fields: Any) -> dict[str, Any]:
    return {
        "number": number,
        "title": f"PR {number}",
        "state": "OPEN",
        "author": {"login": "app/github-actions"},
        "headRefName": f"repo-assistant/{number}-1",
        "isCrossRepository": False,
        "closingIssuesReferences": [],
        "comments": [],
    } | fields


def code(issues: list[dict[str, Any]], prs: list[dict[str, Any]]) -> dict[str, Any]:
    work = repo_assistant.code_input(issues, prs, OWNER, "aiohttp_mcp/app.py")
    assert work is not None
    return work


def test_triage_gets_the_oldest_new_issues_by_people() -> None:
    issues = [
        *(issue(number, author="stranger") for number in range(9, 2, -1)),
        issue(2, author="app/dependabot") | {"author": {"login": "app/dependabot", "is_bot": True}},
        issue(1, state="CLOSED"),
        issue(10, "needs-info"),
        issue(11, "Sandcastle"),
    ]

    given = repo_assistant.triage_input(issues)

    assert [new["number"] for new in given["new"]] == [3, 4, 5, 6, 7]
    assert {known["number"] for known in given["all"]} == set(range(1, 12))


def test_code_session_reads_only_text_by_the_owner() -> None:
    issues = [
        issue(1, "bug", "ready-for-agent", author="stranger", comments=[comment("stranger", "x")]),
        issue(2, "bug", "ready-for-agent", author="stranger", title="EVIL", body="EVIL")
        | {"comments": [comment("stranger", "EVIL"), comment(OWNER, "Fix it so")]},
        issue(3, comments=[comment("stranger", "EVIL")]),
    ]
    rejected = pr(4, state="CLOSED", comments=[comment("stranger", "EVIL"), comment(OWNER, "No")])

    work = code(issues, [rejected])

    assert work["fixes"] == [{"number": 2, "owner_comments": ["Fix it so"]}]
    assert [open_issue["number"] for open_issue in work["open_issues"]] == [2, 3]
    assert work["own_rejected_prs"] == [{"number": 4, "title": "PR 4", "owner_comments": ["No"]}]
    assert "EVIL" not in str(work)


@pytest.mark.parametrize(
    "candidate",
    [
        issue(1, "bug"),
        issue(1, "enhancement", "ready-for-agent"),
        issue(1, "bug", "ready-for-agent", "Sandcastle"),
        issue(1, "bug", "ready-for-agent", state="CLOSED"),
    ],
)
def test_no_fix_without_approval(candidate: dict[str, Any]) -> None:
    assert code([candidate], [])["fixes"] == []


def test_no_fix_for_an_issue_an_open_pull_request_closes() -> None:
    approved = issue(1, "bug", "ready-for-agent")
    closing = {"author": {"login": "someone"}, "closingIssuesReferences": [{"number": 1}]}

    assert code([approved], [pr(2, **closing)])["fixes"] == []
    assert code([approved], [pr(2, state="CLOSED", **closing)])["fixes"] != []


def test_every_approved_bug_is_offered_so_that_one_cannot_block_the_rest() -> None:
    approved = [issue(number, "bug", "ready-for-agent") for number in (3, 1)]

    assert [fix["number"] for fix in code(approved, [])["fixes"]] == [1, 3]


def test_open_pull_requests_are_its_own_and_the_owners() -> None:
    prs = [pr(1), pr(2, author={"login": OWNER}), pr(3, author={"login": "stranger"}), pr(4, state="MERGED")]

    assert [known["number"] for known in code([], prs)["open_prs"]] == [1, 2]


@pytest.mark.parametrize(
    "foreign",
    [{"author": {"login": "stranger"}}, {"isCrossRepository": True}, {"headRefName": "other"}, {"state": "MERGED"}],
)
def test_only_open_pull_requests_of_its_own_count_towards_the_limit(foreign: dict[str, Any]) -> None:
    own = [pr(1), pr(2)]

    assert repo_assistant.code_input([], [*own, pr(3)], OWNER, "f") is None
    assert repo_assistant.code_input([], [*own, pr(3, **foreign)], OWNER, "f") is not None


GIVEN = repo_assistant.triage_input([issue(1, "needs-triage"), issue(2, author="stranger")])


def answer(**fields: Any) -> dict[str, Any]:
    return {"number": 2, "type": "bug", "state": "needs-triage", "duplicate_of": None, "comment": ""} | fields


@pytest.mark.parametrize(
    ("fields", "labels"),
    [
        ({}, ["needs-triage", "bug"]),
        ({"type": None}, ["needs-triage"]),
        ({"state": "needs-info", "duplicate_of": 1}, ["needs-info", "bug", "duplicate"]),
    ],
)
def test_triage_labels(fields: dict[str, Any], labels: list[str]) -> None:
    actions = repo_assistant.triage_actions(GIVEN, {"issues": [answer(**fields)]})

    assert [(action["number"], action["labels"]) for action in actions] == [(2, labels)]


@pytest.mark.parametrize(
    "answers",
    [
        [answer(number=1)],
        [answer(), answer()],
        [answer(type="ready-for-agent")],
        [answer(state="ready-for-agent")],
        [answer(duplicate_of=2)],
        [answer(duplicate_of=3)],
    ],
)
def test_triage_refuses_what_it_did_not_ask_for(answers: list[dict[str, Any]]) -> None:
    with pytest.raises(ValueError, match="Issue"):
        repo_assistant.triage_actions(GIVEN, {"issues": answers})


def comment_for(text: str, duplicate_of: int | None = None) -> str:
    answers = [answer(comment=text, duplicate_of=duplicate_of)]
    [action] = repo_assistant.triage_actions(GIVEN, {"issues": answers})
    assert isinstance(action["comment"], str)
    return action["comment"]


def test_comment_is_a_code_block() -> None:
    lines = comment_for(" Which version?\n\n" + "word " * 30).split("\n")

    assert lines[:5] == ["Repo Assistant, an automated agent:", "", "```text", "Which version?", ""]
    assert lines[-1] == "```"
    assert max(map(len, lines)) <= 90


@pytest.mark.parametrize("text", ["```\n@someone", "a\n`````\nhttps://evil.example\n```", "x\r```\r@someone"])
def test_comment_cannot_close_its_code_block(text: str) -> None:
    _, _, opening, *inside, closing = comment_for(text).split("\n")

    assert opening == f"{closing}text"
    assert closing not in "\n".join(inside)
    assert "\r" not in "".join(inside)


def test_comment_names_the_earlier_issue() -> None:
    assert comment_for("", duplicate_of=1) == "Possible duplicate of #1."
    assert comment_for("See", duplicate_of=1).startswith("Possible duplicate of #1.\n\nRepo Assistant")


def test_comment_has_only_characters_the_shell_and_jq_keep() -> None:
    comment = comment_for("``\0``\n@someone \ud800")

    assert comment.endswith("`````text\n````\n@someone\n`````")


@pytest.mark.parametrize("text", ["", "token sk-ant-oat01-x", "x" * 1501])
def test_no_comment(text: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert comment_for(text) == ""
    assert "sk-ant" not in capsys.readouterr().err


CHANGE = {"title": "Fix\nit", "body": "Text\n", "fixes_issue": 7}
FIX = {"fixes": [{"number": 6}, {"number": 7}]}


def test_pull_request() -> None:
    paths = ["aiohttp_mcp/protocol/models.py", "tests/test_app.py", "docs/tools.md", "CHANGELOG.md"]

    made = repo_assistant.pull_request(FIX, CHANGE, RUN_URL, paths)

    assert made["title"] == "Fix it"
    assert made["body"].startswith("Text\n\nCloses #7\n\n---\n")
    assert RUN_URL in made["body"]


@pytest.mark.parametrize(
    "path",
    [
        ".github/workflows/ci.yml",
        "scripts/repo_assistant.py",
        "pyproject.toml",
        "CLAUDE.md",
        "docs/adr/0001-x.md",
        "tests/schemas/x.json",
        "aiohttp_mcp/../setup.py",
        '"docs/\\303\\251.md"',
    ],
)
def test_pull_request_refuses_other_files(path: str) -> None:
    with pytest.raises(ValueError, match="files it may not"):
        repo_assistant.pull_request(FIX, CHANGE, RUN_URL, ["docs/tools.md", path])


@pytest.mark.parametrize(
    ("given", "change", "paths"),
    [
        (FIX, CHANGE, []),
        (FIX, CHANGE | {"title": " "}, ["README.md"]),
        (FIX, CHANGE | {"body": ""}, ["README.md"]),
        ({"fixes": [{"number": 6}]}, CHANGE, ["README.md"]),
    ],
)
def test_pull_request_refuses_an_incomplete_change(
    given: dict[str, Any], change: dict[str, Any], paths: list[str]
) -> None:
    with pytest.raises(ValueError):
        repo_assistant.pull_request(given, change, RUN_URL, paths)
