# Worker brief

Template for the spec of a worker that implements an issue. Fill in `#ISSUE` and the **Requirements** table, add a **Parallel work** section when other workers touch the same files, and send the result as the worker's spec.

**Before dispatch, the author of the brief:**

- gives every required behaviour a source in the table. A row marked `probe` (an example an agent made up) is information, not an acceptance criterion;
- checks every conditional in the issue ("if parameters show the same bug, file an issue") and writes down the result;
- after a decision that changes the required outcome, or two failed reviews of one mechanism, derives the design again from the goal and takes it to the maintainer, instead of adding the old constraints to a new brief.

Everything below the line is the brief.

---

# #ISSUE: title

Issue: https://github.com/kulapard/aiohttp-mcp/issues/ISSUE. Deliverable: one PR that closes it, done as defined in step 8.

## Requirements

| Behaviour | Source (maintainer's decision, spec section, real case, or `probe`) |
|---|---|
| ... | ... |

## Where you work

- The workspace this worker was started in, on its own branch cut from `master`. Work and commit only there.
- Read and follow the repo's `CLAUDE.md`. Decisions: `docs/adr/`, the issue and its parent map. Terms: `GLOSSARY.md`.

## Rules you would otherwise miss

- Protocol facts come from the MCP specification text (https://modelcontextprotocol.io/specification/2026-07-28 and https://modelcontextprotocol.io/specification/2025-11-25), not from issues, PRs or the `mcp` SDK. Read the pages the issue cites, and quote the section when a test or doc depends on it.
- Leave `git stash` alone: every worktree of the repo shares it.
- Write each experiment to a new file or directory in your scratchpad (`out-2/`, `master-3/`) and leave the old ones: an `rm` anywhere in a command stops at a permission prompt that no one watches. Copy this rule into every subagent prompt.
- Before deciding behaviour, look for a decision already made: the issue, the ADRs, and earlier PRs and their review threads on the same files (`git log -- <path>`, `gh pr list --state all --search`). Only the maintainer, an ADR or a merged PR decides; challenge anything else with evidence.

## Stop and ask

Send the coordinator an `ask`, before building further, when the solution:

- depends on a library's private API or internals, or steers its behaviour through stack frames;
- gives different results on different supported Python or dependency versions;
- exists mainly to satisfy a `probe`, or a requirement whose source you cannot find;
- needs a choice the issue, the ADRs and the spec leave open.

Name the requirement that forces it and the simplest design without that requirement.

## Steps

1. Read the issue, the spec sections it cites and the code it names.
2. Build test-first with the `tdd` skill, one red-green slice at a time.
3. Run `uv run ty check` and the test files you touch as you go, `make lint` before every commit, and the full `uv run pytest --cov-report=term-missing` at the end. Cover every line you add or change.
4. Update the docs in the same branch, per the Documentation Policy in `CLAUDE.md`.
5. Commit in the style of `git log --oneline -15`.
6. Run the `code-review` skill over all commits since `master`; fix what it finds.
7. Push your branch and open a PR that is ready for review, its body following `.github/PULL_REQUEST_TEMPLATE.md` and containing `Closes #ISSUE` (`gh pr create --body` does not apply the template). The `pr` skill has examples of a good Summary.
8. Fix and push until the PR is done:
   - every check on the head SHA passes (`gh pr checks <pr> --watch`);
   - the Codecov comment for the head SHA says "All modified and coverable lines are covered by tests", and project coverage is not below base;
   - GitHub reports it mergeable. On a conflict, merge `origin/master` into your branch.
9. Send `worker_done` with the PR URL, head SHA, check results, the Codecov lines, what the review found and what you fixed, and anything skipped or unchecked.

An independent review follows ([`review-brief.md`](review-brief.md)). Fix each finding you agree with; reject one with evidence (spec text, ADR, merged PR, or a missing source for the requirement it rests on). Then repeat steps 8 and 9.

## Authorization

Allowed: commit and push to your own branch, open and update your PR, reply in its threads.
Everything else on GitHub needs the coordinator: merges, force-pushes, `master`, other issues and PRs, branch deletion, tags, releases.
