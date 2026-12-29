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


@pytest.mark.parametrize(
    "text", ["@someone", "ask @someone", "(@org/team)", "**@someone**", "_@someone_", ".@someone", "@&#115;omeone"]
)
def test_mentions_notify_nobody(text: str) -> None:
    opened = issue(result(title=text, body=text), URL)
    assert "@\u200b" in opened["title"]
    assert opened["body"].startswith(text.replace("@", "@\u200b"))


@pytest.mark.parametrize("reference", ["&#64;", "&#0064;", "&#x40;", "&#X40;", "&commat;"])
def test_encoded_mentions_notify_nobody(reference: str) -> None:
    assert issue(result(body=f"ask {reference}someone"), URL)["body"].startswith("ask @\u200bsomeone")


@pytest.mark.parametrize(
    "text", ["a &lt; b &amp;&amp; c", "a risk anticipated in 2026", "actions/checkout@v7", "a@example.com"]
)
def test_other_text_stays(text: str) -> None:
    assert issue(result(body=text), URL)["body"].startswith(text)


def test_control_characters_are_dropped() -> None:
    assert issue(result(body="a\x00\x1b[31mb\n\tc"), URL)["body"].startswith("a[31mb\n\tc")


@pytest.mark.parametrize(
    "token",
    [
        "sk-ant-x",
        "sk-ant-oat01-x",
        "sk-\u200bant-oat01-x",
        "sk&#45;ant-oat01-x",
        r"sk\-ant\-oat01-x",
        r"sk&#45;ant\-oat01-x",
        "sk-<b></b>ant-**api03**-x",
        "```\nExpected <sk-\u200bant-oat01-x>\n```",
        "sk-\u200bant-x",
    ],
)
@pytest.mark.parametrize("field", ["title", "body", "reason"])
def test_token_is_refused(field: str, token: str) -> None:
    with pytest.raises(ValueError, match="token"):
        issue(result(**{field: token}, open_issue=field != "reason"), URL)


@pytest.mark.parametrize("changes", [{"title": " "}, {"body": "\n"}])
def test_unfit_result_is_refused(changes: dict[str, Any]) -> None:
    with pytest.raises(ValueError, match="no title or no body"):
        issue(result(**changes), URL)
