"""Checks what Claude returned in ``.github/workflows/ci-doctor.yml``, before a job that may write opens the issue.

The logs Claude read may hold text by anyone, for example the output of a dependency.

Usage, from the workflow, with the standard library only::

    ci_doctor.py RESULT RUN_URL  # prints the title and body of the issue, or the reason for none
"""

import json
import re
import sys
from pathlib import Path
from typing import Any

# Not the @ of `actions/checkout@v7` or of an email address
_MENTION = re.compile(r"(?<![\w/.-])@(?=\w)")


def _text(text: str) -> str:
    """``text`` without control characters, and with mentions that notify nobody."""
    text = "".join(char for char in text if char.isprintable() or char in "\n\t").strip()
    return _MENTION.sub("@\N{ZERO WIDTH SPACE}", text)


def issue(result: dict[str, Any], run_url: str) -> dict[str, str]:
    """The ``title`` and ``body`` to open, or only the ``reason`` for no issue; ``ValueError`` for an unfit one."""
    if "sk-ant-" in json.dumps(result):
        raise ValueError("The result holds a token")
    if not result["open_issue"]:
        return {"reason": " ".join(_text(result["reason"]).split())}
    title, body = " ".join(_text(result["title"]).split()), _text(result["body"])
    if not title or not body:
        raise ValueError("The issue has no title or no body")
    footer = f"\n\n---\nOpened by the [CI Doctor]({run_url}), an automated agent."
    return {"title": f"[ci] {title.removeprefix('[ci] ')}", "body": body + footer}


if __name__ == "__main__":
    sys.stdout.write(json.dumps(issue(json.loads(Path(sys.argv[1]).read_text()), sys.argv[2])))
