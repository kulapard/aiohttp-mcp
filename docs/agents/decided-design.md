# Decided design

What an issue needs before an agent can start on it. Check it in triage before you set `ready-for-agent`: `make sandcastle` asks the same of each issue labelled `Sandcastle`, and returns one that fails to `needs-triage`.

- **No design decision is open.** Each question in the text has an answer further down: in the body, or in a comment. A proposal is not an answer. If the implementer may choose, say so: "No design decision is open. The implementer chooses the details."
- **The resulting behaviour is concrete.** Two developers would build the same visible result.
- **The acceptance criteria can be checked** by a test or a command.
- **The names and signatures are given**, if the public API changes, and how an application calls them.

Two more points help the implementer, and do not stop an issue:

- the section of the MCP specification, if the protocol behaviour changes;
- what does not belong to the work.

## Who decides

The text of an issue is its title, its body and the comments of the repository owner. Sandcastle leaves out comments by others, and the agents do not act on them: put a decision made elsewhere into the body or into a comment of the owner.

## The check of Sandcastle

`scripts/readiness.py` has the questions and the thresholds. `uv run scripts/readiness.py --check <number>` prints the answers and the decision on one issue and changes nothing. It needs `TYPESAFE_API_KEY`.

It can be wrong. If it stops an issue that is decided, add a comment that settles the named point, then replace `needs-triage` with `ready-for-agent`.

An implementer that finds an open decision returns the issue in the same way, with its questions. Answer them in a comment: they stay in the text, and an answer in the body can be missed. If you answer in the body, delete the comment with the questions.
