"""``scripts/revision.py``: which pull request of Sandcastle has to be revised. Nothing here calls GitHub."""

from typing import Any

import pytest
import revision  # scripts/ is on the path: pythonpath in [tool.pytest.ini_options]

HEAD = "1693d18"
MODEL = "LLM profile: `gpt-6.3-astra` · Model: `openai/gpt-6.3-astra`"
CHANGES = f"Two findings.\n\n🔄 CHANGES REQUESTED\n\n{MODEL}\n"
APPROVED = f"Clean.\n\n✅ APPROVED\n\n{MODEL}\n"


def review(review_id: int, body: str | None = CHANGES, **changes: Any) -> dict[str, Any]:
    return {
        "id": review_id,
        "user": {"login": "korok-crew[bot]"},
        "commit_id": HEAD,
        "state": "COMMENTED",
        "submitted_at": f"2026-12-26T10:00:0{review_id}Z",
        "body": body,
        **changes,
    }


@pytest.mark.parametrize(
    ("body", "expected"),
    [
        pytest.param(CHANGES, "🔄 CHANGES REQUESTED", id="before-the-model-line"),
        pytest.param("🔄 CHANGES REQUESTED", "🔄 CHANGES REQUESTED", id="no-model-line"),
        pytest.param(APPROVED, "✅ APPROVED", id="approved"),
        pytest.param("🔄 CHANGES REQUESTED\n\nMore text.", None, id="not-at-the-end"),
        pytest.param("Not 🔄 CHANGES REQUESTED", None, id="part-of-a-line"),
        pytest.param("", None, id="empty"),
        pytest.param(None, None, id="null"),
    ],
)
def test_verdict(body: str | None, expected: str | None) -> None:
    assert revision.verdict(body) == expected


@pytest.mark.parametrize(
    ("reviews", "expected"),
    [
        pytest.param([review(1)], 1, id="changes-requested"),
        pytest.param([review(1), review(2, "")], 1, id="reply-in-a-thread-is-no-verdict"),
        pytest.param([review(1), review(2, APPROVED, state="APPROVED")], None, id="approved-later"),
        pytest.param([review(2), review(1, APPROVED)], 2, id="latest-by-time-not-by-place"),
        pytest.param([review(1, commit_id="0ld")], None, id="earlier-head"),
        pytest.param([review(1, user={"login": "someone"})], None, id="another-author"),
        pytest.param([review(1, user=None)], None, id="deleted-author"),
        pytest.param([review(1, state="DISMISSED")], None, id="dismissed"),
        pytest.param([], None, id="no-review"),
    ],
)
def test_requesting_review(reviews: list[dict[str, Any]], expected: int | None) -> None:
    assert revision.requesting_review(reviews, HEAD) == expected


@pytest.mark.parametrize(
    ("login", "head", "expected"),
    [
        pytest.param("kulapard", HEAD, True, id="answered"),
        pytest.param("someone", HEAD, False, id="marker-of-another-user"),
        pytest.param("kulapard", "0ld", False, id="earlier-head"),
    ],
)
def test_answered(login: str, head: str, expected: bool) -> None:
    comments = [{"user": {"login": login}, "body": f"No change.\n\n<!-- sandcastle-answer: {head} -->"}]

    assert revision.answered(comments, "kulapard", HEAD) is expected


@pytest.mark.parametrize(
    ("ref", "source", "expected"),
    [
        pytest.param("sandcastle/sequential-reviewer/1", {"full_name": "kulapard/aiohttp-mcp"}, True, id="own"),
        pytest.param("kulapard/sandcastle", {"full_name": "kulapard/aiohttp-mcp"}, False, id="another-branch"),
        pytest.param("sandcastle/sequential-reviewer/1", {"full_name": "someone/aiohttp-mcp"}, False, id="fork"),
        pytest.param("sandcastle/sequential-reviewer/1", None, False, id="deleted-fork"),
    ],
)
def test_is_own(ref: str, source: dict[str, str] | None, expected: bool) -> None:
    pull = {"head": {"ref": ref, "repo": source}, "base": {"repo": {"full_name": "kulapard/aiohttp-mcp"}}}

    assert revision.is_own(pull) is expected
