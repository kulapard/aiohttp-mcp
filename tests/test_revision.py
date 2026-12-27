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
        "user": {"id": revision.REVIEWER, "login": "any-name[bot]"},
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
        pytest.param([review(1, user={"id": 1, "login": "korok-reviewer[bot]"})], None, id="another-author"),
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
    ("ref", "source", "draft", "expected"),
    [
        pytest.param("sandcastle/sequential-reviewer/1", "kulapard/aiohttp-mcp", False, True, id="own"),
        pytest.param("sandcastle/sequential-reviewer/1", "kulapard/aiohttp-mcp", True, False, id="draft"),
        pytest.param("kulapard/sandcastle", "kulapard/aiohttp-mcp", False, False, id="another-branch"),
        pytest.param("sandcastle/sequential-reviewer/1", "someone/aiohttp-mcp", False, False, id="fork"),
        pytest.param("sandcastle/sequential-reviewer/1", None, False, False, id="deleted-fork"),
    ],
)
def test_is_candidate(ref: str, source: str | None, draft: bool, expected: bool) -> None:
    pull = {
        "head": {"ref": ref, "repo": source and {"full_name": source}},
        "base": {"repo": {"full_name": "kulapard/aiohttp-mcp"}},
        "draft": draft,
    }

    assert revision.is_candidate(pull) is expected
