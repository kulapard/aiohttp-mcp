# Review brief

Template for the spec of a worker that reviews a PR. Fill in `#ISSUE` and `#PR`, paste the review rules of the maintainer's own instructions under **Standards**, and send everything below the line. For a re-review, add the previous report and the commits since. State the coordinator's own rulings as rulings, open to challenge.

---

# #ISSUE: independent review of PR #PR

Review https://github.com/kulapard/aiohttp-mcp/pull/PR, which should close https://github.com/kulapard/aiohttp-mcp/issues/ISSUE. You run in the author's workspace, on the PR's branch. Review `git diff origin/master...HEAD` at the head SHA.

Read-only: your deliverable is the report you send with `worker_done`; leave the code, the branch and GitHub as they are. Run experiments in new directories under your scratchpad, without `git stash` or `rm`.

## Three axes

1. **Design**, first: which requirement forces the most complex part of this change, what is that requirement's source, and what gets simpler without it? If the source is missing or is a `probe` (an example an agent made up), or a simpler design removes a whole class of cases, report that before any finding inside the mechanism.
2. **Spec:** does the change do everything the issue asks, and nothing outside it? Does each protocol behaviour match the MCP specification text (https://modelcontextprotocol.io/specification/2026-07-28 and https://modelcontextprotocol.io/specification/2025-11-25)? That text is the source of truth, over issues, PRs and the `mcp` SDK.
3. **Standards:** correctness bugs, missed edge cases, security holes, tests that do not test what they claim, uncovered changed lines, and the repo's `CLAUDE.md`.

## Decisions already made

Before raising a finding, look for a decision that settles it, and cite it: the issue and its parent map, `docs/adr/`, `GLOSSARY.md`, and earlier PRs and their review threads on the same files (`git log -- <path>`, `gh pr list --state all --search <topic>`, `gh pr view <n> --comments`). Only the maintainer, an ADR or a merged PR decides; an agent's or coordinator's ruling is open to challenge.

## Report

- The answer to the design question.
- Findings, most severe first. Each: severity (blocker / should-fix / nit), `file:line`, what is wrong, a failing scenario (input, state, wrong output), the rule or spec text it violates, and a suggested fix. A scenario you made up is marked `probe` and is not a blocker by itself, unless it hangs, loses data or breaks security.
- A very rare edge case goes in a separate list for the known-limits issue (#239).
- "No blocking findings", if there are none.
- What you did not check.
