from typing import Any

import pytest
from ci_doctor import issue

URL = "https://github.com/o/r/actions/runs/1"


def result(**changes: Any) -> dict[str, Any]:
    return {"open_issue": True, "reason": "", "title": "A test fails", "body": "Why"} | changes


def test_issue() -> None:
    assert issue(result(), URL) == {
        "title": "[ci] A test fails",
        "body": f"Why\n\n---\nOpened by the [CI Doctor]({URL}), an automated agent.",
    }


def test_title_is_one_line_with_one_prefix() -> None:
    assert issue(result(title="[ci] A test\nfails"), URL)["title"] == "[ci] A test fails"


def test_no_issue_gives_only_the_reason() -> None:
    assert issue(result(open_issue=False, reason="Duplicate\nof #1"), URL) == {"reason": "Duplicate of #1"}


@pytest.mark.parametrize("text", ["@someone", "ask @someone", "(@org/team)", "**@someone**"])
def test_mentions_notify_nobody(text: str) -> None:
    opened = issue(result(title=text, body=text), URL)
    assert "@\u200b" in opened["title"]
    assert opened["body"].startswith(text.replace("@", "@\u200b"))


@pytest.mark.parametrize("text", ["actions/checkout@v7", "a@example.com"])
def test_other_at_signs_stay(text: str) -> None:
    assert issue(result(body=text), URL)["body"].startswith(text)


def test_control_characters_are_dropped() -> None:
    assert issue(result(body="a\x00\x1b[31mb\n\tc"), URL)["body"].startswith("a[31mb\n\tc")


@pytest.mark.parametrize(
    "changes",
    [{"title": " "}, {"body": "\n"}, {"body": "sk-ant-oat01-x"}, {"open_issue": False, "reason": "sk-ant-oat01-x"}],
)
def test_unfit_result_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match=r"no title or no body|token"):
        issue(result(**changes), URL)
