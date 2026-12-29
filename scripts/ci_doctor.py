"""Checks what Claude returned in ``.github/workflows/ci-doctor.yml``, before a job that may write opens the issue.

The logs Claude read may hold text by anyone, for example the output of a dependency.

Usage, from the workflow, with the standard library only::

    ci_doctor.py RESULT RUN_URL  # prints the title and body of the issue, or the reason for none
"""

import html
import json
import re
import sys
from pathlib import Path
from typing import Any

# GitHub makes no mention after a letter or digit: `actions/checkout@v7` and email addresses stay as they are
_MENTION = re.compile(r"(?<![A-Za-z0-9])@")
_REFERENCE = re.compile(r"&#?\w+;")
# A Claude token without its punctuation. Only its known kinds: "risk anticipated" holds "skant" too
_TOKEN = re.compile(r"skant(oat|api|ort|sid|admin)\d\d")
_SILENT_AT = "@\N{ZERO WIDTH SPACE}"


def _text(text: str) -> str:
    """``text`` without control characters, and with mentions that notify nobody."""
    text = "".join(char for char in text if char.isprintable() or char in "\n\t").strip()
    text = _MENTION.sub(_SILENT_AT, text)
    return _REFERENCE.sub(lambda match: _SILENT_AT if html.unescape(match[0]) == "@" else match[0], text)


def _has_token(text: str) -> bool:
    """Whether ``text`` holds a Claude token, however Markdown, HTML or stray characters split it."""
    decoded = html.unescape(text)
    # GitHub drops <...> as a tag in prose, and shows it in a code block
    forms = (decoded, re.sub(r"<[^>]*>", "", decoded))
    return "sk-ant-" in text or any(_TOKEN.search(re.sub(r"[^A-Za-z0-9]", "", form)) for form in forms)


def issue(result: dict[str, Any], run_url: str) -> dict[str, str]:
    """The ``title`` and ``body`` to open, or only the ``reason`` for no issue; ``ValueError`` for an unfit one."""
    reason, title = (" ".join(_text(result[key]).split()) for key in ("reason", "title"))
    body = _text(result["body"])
    if any(map(_has_token, (result["reason"], result["title"], result["body"], reason, title, body))):
        raise ValueError("The result holds a token")
    if not result["open_issue"]:
        return {"reason": reason}
    if not title or not body:
        raise ValueError("The issue has no title or no body")
    footer = f"\n\n---\nOpened by the [CI Doctor]({run_url}), an automated agent."
    return {"title": f"[ci] {title.removeprefix('[ci] ')}", "body": body + footer}


if __name__ == "__main__":
    sys.stdout.write(json.dumps(issue(json.loads(Path(sys.argv[1]).read_text()), sys.argv[2])))
