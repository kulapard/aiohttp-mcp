# Review guide for the automated PR reviewer

The OpenHands `pr-reviewer` reads this file before it reviews a pull request. Its own prompt decides how the review is published and which verdict ends it; this file decides what to look for.

Review as `docs/agents/review-brief.md` says under **Three axes** and **Decisions already made**. The rest of the brief is for workers that a coordinator dispatches: skip its read-only rule, `worker_done` and the report format. Read the brief from the same revision as this file.

In the review:

- Keep the findings of the axes apart, under `## Design`, `## Spec` and `## Standards`, and do not rank them against each other: a change can pass one axis and fail another. Leave out an axis without findings.
- A Spec finding quotes the line of the issue or of the MCP specification that the change misses, contradicts or goes beyond. If the pull request has no issue, say so and check it against its description.
- The written standards are `CLAUDE.md` and `.sandcastle/CODING_STANDARDS.md`. A Standards finding names the rule and its file, or gives the failing scenario of the bug.
- A code smell that breaks no documented rule is not a finding.
