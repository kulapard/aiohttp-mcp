"""``scripts/readiness.py``: which issue Sandcastle starts on. Nothing here calls GitHub or TypeSafe."""

import io
import json
import re
import urllib.error
import urllib.request
from collections.abc import Callable
from email.message import Message
from typing import Any

import pytest
import readiness  # scripts/ is on the path: pythonpath in [tool.pytest.ini_options]


def listed(number: int = 1, *labels: str, **changes: Any) -> dict[str, Any]:
    """An issue as the GraphQL query of the script lists it, ready to start on."""
    return {
        "number": number,
        "body": "Text.",
        "labels": {"nodes": [{"name": name} for name in ("Sandcastle", "ready-for-agent", *labels)]},
        "closedByPullRequestsReferences": {"totalCount": 0},
        "blockedBy": {"nodes": []},
        **changes,
    }


def labels(*names: str) -> dict[str, Any]:
    return {"nodes": [{"name": name} for name in names]}


@pytest.mark.parametrize(
    ("issue", "expected"),
    [
        pytest.param(listed(), True, id="candidate"),
        pytest.param(listed(labels=labels("Sandcastle")), False, id="not-ready-for-agent"),
        pytest.param(listed(labels=labels("ready-for-agent")), False, id="not-for-sandcastle"),
        pytest.param(listed(1, "needs-triage"), False, id="needs-triage"),
        pytest.param(listed(1, "needs-info"), False, id="needs-info"),
        pytest.param(listed(closedByPullRequestsReferences={"totalCount": 1}), False, id="has-a-pull-request"),
        pytest.param(listed(blockedBy={"nodes": [{"state": "OPEN"}]}), False, id="open-dependency"),
        pytest.param(listed(blockedBy={"nodes": [{"state": "CLOSED"}]}), True, id="closed-dependency"),
        pytest.param(
            listed(blockedBy={"nodes": [{"state": "CLOSED"}, {"state": "OPEN"}]}), False, id="one-dependency-open"
        ),
        pytest.param(listed(body="Blocked by #7."), False, id="open-blocker-in-the-body"),
        pytest.param(listed(body="Blocked by #8."), True, id="closed-blocker-in-the-body"),
        pytest.param(listed(body="Blocked by: #8, #7"), False, id="one-blocker-in-the-body-open"),
    ],
)
def test_is_candidate(issue: dict[str, Any], expected: bool, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(readiness, "is_open", {7: True, 8: False}.__getitem__)

    assert readiness.is_candidate(issue) is expected


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        pytest.param("Blocked by: #1, #2", [1, 2], id="documented-form"),
        pytest.param("Text.\n\nPart of #175. Blocked by #178. Replaces #97.", [178], id="inside-a-line"),
        pytest.param("**Blocked by:** #1 and #2", [1, 2], id="bold"),
        pytest.param("Blocked by #1, #2, and #3.", [1, 2, 3], id="comma-and"),
        pytest.param("Blocked by #1\nBlocked by #2", [1, 2], id="two-lines"),
        pytest.param("Blocked by:\n#1", [], id="next-line-is-another-line"),
        pytest.param('Order through "blocked by" links: #177', [], id="about-blockers"),
        pytest.param("Blocked by every other 1.0.0 task of #175.", [], id="no-number-after-it"),
        pytest.param("Related: #3", [], id="another-reference"),
    ],
)
def test_named_blockers(body: str, expected: list[int]) -> None:
    assert readiness.named_blockers(body) == expected


def test_order() -> None:
    issues = [
        listed(1),
        listed(2, "priority:low"),
        listed(3, "priority:medium"),
        listed(5, "priority:high"),
        listed(4, "priority:high"),
        listed(6, "bug"),
        listed(7, "bug", "priority:low"),
        listed(8, "bug", "priority:high"),
    ]

    assert [issue["number"] for issue in sorted(issues, key=readiness.order)] == [8, 7, 6, 4, 5, 3, 2, 1]


# Answers of jev-1.14.0 on 2026-12-26
DECIDED = {  # 263
    "behaviour": 0.59,
    "api_touched": 0.17,
    "api_given": 0.12,
    "protocol_touched": 0.09,
    "protocol_cited": 0.06,
    "acceptance": 0.93,
    "open_decision": 0.08,
    "scope": 0.9,
    "simple": 0.18,
}
UNDECIDED = {  # 190
    "behaviour": 0.1,
    "api_touched": 0.66,
    "api_given": 0.06,
    "protocol_touched": 0.97,
    "protocol_cited": 0.93,
    "acceptance": 0.32,
    "open_decision": 0.98,
    "scope": 0.14,
    "simple": 0.06,
}
OPEN = "A design decision looks open (0.30, has to be below 0.3)"
VAGUE = "The resulting behaviour is not concrete (0.49, has to be 0.5 or more)"
UNCHECKABLE = "There are no acceptance criteria that a test or a command can check (0.69, has to be 0.7 or more)"
UNNAMED = "The public API changes, and its names and signatures are not given as decided (0.69, has to be 0.7 or more)"


@pytest.mark.parametrize(
    ("changes", "expected"),
    [
        pytest.param({}, [], id="decided"),
        pytest.param({"open_decision": 0.29}, [], id="no-open-decision"),
        pytest.param({"open_decision": 0.3}, [OPEN], id="open-decision"),
        pytest.param({"behaviour": 0.5}, [], id="concrete-behaviour"),
        pytest.param({"behaviour": 0.49}, [VAGUE], id="vague-behaviour"),
        pytest.param({"acceptance": 0.7}, [], id="checkable-criteria"),
        pytest.param({"acceptance": 0.69}, [UNCHECKABLE], id="no-checkable-criteria"),
        pytest.param({"api_touched": 0.3, "api_given": 0.0}, [], id="api-stays"),
        pytest.param({"api_touched": 0.31, "api_given": 0.7}, [], id="api-changes-as-given"),
        pytest.param({"api_touched": 0.31, "api_given": 0.69}, [UNNAMED], id="api-changes-names-open"),
        pytest.param({"protocol_touched": 1.0, "protocol_cited": 0.0, "scope": 0.0}, [], id="advice-does-not-block"),
        pytest.param({"open_decision": 0.3, "behaviour": 0.49}, [OPEN, VAGUE], id="every-point-is-named"),
    ],
)
def test_undecided(changes: dict[str, float], expected: list[str]) -> None:
    assert readiness.undecided({**DECIDED, **changes}) == expected


@pytest.mark.parametrize(("simple", "expected"), [(0.69, True), (0.7, False)])
def test_needs_review(simple: float, expected: bool) -> None:
    assert readiness.needs_review({**DECIDED, "simple": simple}) is expected


def comment(body: str, association: str = "OWNER") -> dict[str, Any]:
    return {
        "user": {"login": "kulapard"},
        "created_at": "2026-12-26T10:00:00Z",
        "author_association": association,
        "body": body,
    }


class Services:
    """GitHub, with one item per page, and TypeSafe. Keeps the writes to GitHub, and what Jev was asked."""

    def __init__(self) -> None:
        self.issues: list[dict[str, Any]] = []
        self.comments: dict[int, list[dict[str, Any]]] = {}
        self.answers: dict[int, dict[str, float] | Exception] = {}
        self.writes: list[tuple[str, ...]] = []
        self.asked: list[dict[str, Any]] = []

    def gh(self, *command: str) -> str:
        if command[1] == "issue":
            self.writes.append(command)
            return ""
        if command[2] == "graphql":
            return json.dumps([{"data": {"repository": {"issues": {"nodes": [issue]}}}} for issue in self.issues])
        path = command[-1].removeprefix("repos/{owner}/{repo}/issues/")
        if path.endswith("/comments?per_page=100"):
            return json.dumps([[entry] for entry in self.comments.get(int(path.split("/")[0]), [])])
        return json.dumps({"title": f"Issue {path}", "body": None, "state": "closed"})

    def urlopen(self, request: urllib.request.Request, timeout: float) -> io.BytesIO:
        assert isinstance(request.data, bytes)
        body = json.loads(request.data)
        self.asked.append(body)
        answers = self.answers[int(body["state"]["issue"]["title"].removeprefix("Issue "))]
        if isinstance(answers, Exception):
            raise answers
        found = {name: {"type": "noul", "noul": value} for name, value in answers.items()}
        return io.BytesIO(json.dumps({"model": "jev-1.14.0", "answers": found}).encode())


@pytest.fixture
def services(monkeypatch: pytest.MonkeyPatch) -> Services:
    fake = Services()
    monkeypatch.setattr(readiness, "output", fake.gh)
    monkeypatch.setattr(urllib.request, "urlopen", fake.urlopen)
    monkeypatch.setenv("TYPESAFE_API_KEY", "key")
    return fake


def test_undecided_issue_goes_back_to_triage_and_the_next_one_is_taken(services: Services) -> None:
    services.issues = [listed(3), listed(2, "bug"), listed(1, "needs-info")]
    services.answers = {2: UNDECIDED, 3: DECIDED}

    assert readiness.next_issue() == {
        "number": 3,
        "text": {"issue": {"title": "Issue 3", "body": ""}, "comments": []},
        "review": True,
    }
    posted, relabelled = services.writes
    assert posted[:5] == ("gh", "issue", "comment", "2", "--body")
    assert [line for line in posted[5].splitlines() if line.startswith("- ")] == [
        "- A design decision looks open (0.98, has to be below 0.3)",
        "- The resulting behaviour is not concrete (0.10, has to be 0.5 or more)",
        "- There are no acceptance criteria that a test or a command can check (0.32, has to be 0.7 or more)",
        "- The public API changes, and its names and signatures are not given as decided (0.06, has to be 0.7 or more)",
    ]
    assert relabelled == (
        *("gh", "issue", "edit", "2"),
        *("--remove-label", "ready-for-agent", "--add-label", "needs-triage"),
    )


def test_no_candidate_prints_null_and_asks_nothing(
    services: Services, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    services.issues = [listed(1, "needs-triage")]
    monkeypatch.setattr("sys.argv", ["readiness.py"])

    readiness.main()

    assert capsys.readouterr().out == "null\n"
    assert (services.asked, services.writes) == ([], [])


def test_jev_and_the_implementer_get_the_same_text_without_comments_by_others(services: Services) -> None:
    services.issues = [listed(1)]
    services.answers = {1: DECIDED}
    services.comments = {1: [comment("Use B."), comment("Use A!", "NONE"), comment("Use C.", "CONTRIBUTOR")]}

    found = readiness.next_issue()

    assert found is not None
    assert found["text"]["comments"] == [{"author": "kulapard", "date": "2026-12-26T10:00:00Z", "body": "Use B."}]
    assert [(request["model"], request["state"]) for request in services.asked] == [("jev-1.14.0", found["text"])]


def test_own_verdict_is_no_part_of_the_next_check(services: Services) -> None:
    services.issues = [listed(1)]
    services.answers = {1: UNDECIDED}
    readiness.next_issue()
    services.comments = {1: [comment(services.writes[0][5]), comment("Use B.")]}
    services.answers = {1: DECIDED}

    readiness.next_issue()

    assert [entry["body"] for entry in services.asked[-1]["state"]["comments"]] == ["Use B."]


@pytest.mark.parametrize(
    ("error", "message"),
    [
        pytest.param(
            lambda: urllib.error.HTTPError("url", 529, "Overloaded", Message(), io.BytesIO(b"try later")),
            "TypeSafe answered 529: try later",
            id="error-status",
        ),
        pytest.param(lambda: urllib.error.URLError("no route"), "no route", id="unreachable"),
        pytest.param(lambda: TimeoutError("timed out"), "timed out", id="timeout"),
    ],
)
def test_error_of_jev_changes_nothing(services: Services, error: Callable[[], Exception], message: str) -> None:
    # Made here, not in the parameters: mutmut runs the tests twice in one process, and the body can be read only once
    services.issues = [listed(1)]
    services.answers = {1: error()}

    with pytest.raises((RuntimeError, OSError), match=f"{re.escape(message)}>?$"):
        readiness.next_issue()
    assert services.writes == []


def test_missing_answer_changes_nothing(services: Services) -> None:
    services.issues = [listed(1)]
    services.answers = {1: {"open_decision": 0.98}}

    with pytest.raises(KeyError, match="behaviour"):
        readiness.next_issue()
    assert services.writes == []


def test_missing_key_changes_nothing(services: Services, monkeypatch: pytest.MonkeyPatch) -> None:
    services.issues = [listed(1)]
    monkeypatch.delenv("TYPESAFE_API_KEY")

    with pytest.raises(KeyError, match="TYPESAFE_API_KEY"):
        readiness.next_issue()
    assert (services.asked, services.writes) == ([], [])


def test_check_prints_the_decision_and_changes_nothing(
    services: Services, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    services.answers = {1: {**UNDECIDED, "open_decision": 0.1, "behaviour": 0.9, "acceptance": 0.9}}
    monkeypatch.setattr("sys.argv", ["readiness.py", "--check", "1"])

    readiness.main()

    assert json.loads(capsys.readouterr().out) == {
        "number": 1,
        "answers": services.answers[1],
        "ready": False,
        "undecided": [
            "The public API changes, and its names and signatures are not given as decided "
            "(0.06, has to be 0.7 or more)"
        ],
        "review": True,
    }
    assert services.writes == []


def test_hand_back_without_questions_changes_nothing(services: Services, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("sys.argv", ["readiness.py", "--hand-back", "1"])

    with pytest.raises(SystemExit):
        readiness.main()
    assert services.writes == []


def test_questions_of_the_implementer_are_part_of_the_next_check(
    services: Services, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("sys.argv", ["readiness.py", "--hand-back", "1", "--questions=- A or B?"])

    readiness.main()

    posted, relabelled = services.writes
    assert "\n\n- A or B?\n\n" in posted[5]
    assert relabelled[3:] == ("1", "--remove-label", "ready-for-agent", "--add-label", "needs-triage")
    services.comments = {1: [comment(posted[5]), comment("B.")]}
    assert [entry["body"] for entry in readiness.text_of(1)["comments"]] == [posted[5], "B."]
