// Sequential Reviewer — implement-then-review loop
//
// This template drives a two-phase workflow per issue:
//   Phase 1 (Implement): A sonnet agent picks an open issue, works on it
//                        on a dedicated branch, commits the changes, and signals
//                        completion.
//   Phase 2 (Review):    A second sonnet agent reviews the branch diff and either
//                        approves it or makes corrections directly on the branch.
//
// Then the host pushes the branch and opens a pull request with "Closes #N", so
// that merging it closes the issue. The agents push nothing and close nothing.
//
// Both phases share a single sandbox created via createSandbox(), so the
// implementer and reviewer work on the same explicit branch.
//
// The outer loop repeats up to MAX_ITERATIONS times, processing one issue per
// iteration and stopping early once the backlog is exhausted (an implement
// phase that produces no commits). This is a middle-complexity option between
// the simple-loop (no review gate) and the parallel-planner (concurrent
// execution with a planning phase).
//
// Usage:
//   npx tsx .sandcastle/main.mts
// Or add to package.json:
//   "scripts": { "sandcastle": "npx tsx .sandcastle/main.mts" }

import { execFileSync } from "node:child_process";
import { statSync } from "node:fs";
import { resolve } from "node:path";
import * as sandcastle from "@ai-hero/sandcastle";
import { seatbelt } from "@ai-hero/sandcastle/sandboxes/seatbelt";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// Maximum number of implement→review cycles to run before stopping.
// Each cycle works on one issue. Raise this to process more issues per run.
const MAX_ITERATIONS = 10;

// Hooks run inside the sandbox before the agent starts each iteration.
// Installing dependencies here keeps the sandbox's dependencies fresh.
const hooks = {
  sandbox: { onSandboxReady: [{ command: "uv sync --all-extras" }] },
};

// Nothing to copy from the host: a virtualenv is not relocatable, and the hook
// above creates one in seconds.
const copyToWorktree: string[] = [];

// The worktrees are inside this checkout, whose files seatbelt() hides. uv
// (pyproject.toml) and ty and ruff (.git) also look in the parent directories,
// and fail on a file they may not read, so make these two readable. In a plain
// clone .git is a directory, which Sandcastle mounts itself.
const mounts = ["pyproject.toml", ".git"]
  .map((name) => resolve(name))
  .filter((path) => statSync(path).isFile())
  .map((path) => ({ hostPath: path, sandboxPath: path, readonly: true }));

// Runs a command on the host, with the host's own git and gh logins.
const host = (command: string, ...args: string[]) =>
  execFileSync(command, args, { encoding: "utf8", stdio: ["ignore", "pipe", "inherit"] }).trim();

// The number of issues the implementer would find, by the filter of
// implement-prompt.md, so that an empty backlog does not start an agent.
const countReadyIssues = () =>
  Number(
    host(
      "gh", "issue", "list", "--state", "open", "--label", "Sandcastle", "--limit", "100",
      "--json", "closedByPullRequestsReferences",
      "--jq", "map(select(.closedByPullRequestsReferences == [])) | length",
    ),
  );

// Pushes the branch and opens its pull request. The title and body are the
// implementer's commit message, which has to name the issue as "Closes #N".
function openPullRequest(branch: string, commit: string) {
  const title = host("git", "log", "-1", "--format=%s", commit).replace(/^RALPH:\s*/, "");
  const body = host("git", "log", "-1", "--format=%b", commit);
  if (!/^Closes #\d+$/m.test(body)) {
    throw new Error(`No "Closes #N" line in commit ${commit}: branch ${branch} is not pushed`);
  }
  host("git", "push", "origin", `refs/heads/${branch}:refs/heads/${branch}`);
  return host("gh", "pr", "create", "--base", "master", "--head", branch, "--title", title, "--body", body);
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

for (let iteration = 1; iteration <= MAX_ITERATIONS; iteration++) {
  console.log(`\n=== Iteration ${iteration}/${MAX_ITERATIONS} ===\n`);

  if (countReadyIssues() === 0) {
    console.log("No open issue labelled Sandcastle without a pull request. Stopping.");
    break;
  }

  // Generate a unique branch name for this iteration.
  const branch = `sandcastle/sequential-reviewer/${Date.now()}`;

  // Start from the current master, not from the branch checked out here: its own
  // commits would end up in the pull request.
  host("git", "fetch", "origin", "master");

  // Create a single sandbox that both the implementer and reviewer share.
  // This gives both agents a real, named branch that persists across phases.
  const sandbox = await sandcastle.createSandbox({
    branch,
    baseBranch: "origin/master",
    sandbox: seatbelt({ mounts }),
    hooks,
    copyToWorktree,
  });

  try {
    // -----------------------------------------------------------------------
    // Phase 1: Implement
    //
    // A sonnet agent picks the next open issue, writes the
    // implementation (using RGR: Red → Green → Repeat → Refactor), and
    // commits the result.
    //
    // The agent signals completion via <promise>COMPLETE</promise> when done.
    // -----------------------------------------------------------------------
    // One iteration so each outer pass implements a single issue on its own
    // branch, then hands it to the reviewer. A higher value lets the agent
    // drain the whole backlog onto this one branch in a single pass, which
    // defeats the per-issue review.
    const implement = await sandbox.run({
      name: "implementer",
      maxIterations: 1,
      agent: sandcastle.claudeCode("opus"),
      promptFile: "./.sandcastle/implement-prompt.md",
    });

    if (implement.commits.length === 0) {
      // No commits means the backlog is empty or every remaining issue is
      // blocked or has an open pull request — there is nothing left to implement or review, so stop.
      console.log("Implementation agent made no commits. Stopping.");
      break;
    }

    console.log(`\nImplementation complete on branch: ${branch}`);
    console.log(`Commits: ${implement.commits.length}`);

    // -----------------------------------------------------------------------
    // Phase 2: Review
    //
    // A second sonnet agent reviews the diff of the branch produced by
    // Phase 1. It uses the {{BRANCH}} prompt argument to inspect the right
    // branch, and either approves or makes corrections directly on the branch.
    // -----------------------------------------------------------------------
    await sandbox.run({
      name: "reviewer",
      maxIterations: 1,
      agent: sandcastle.claudeCode("opus"),
      promptFile: "./.sandcastle/review-prompt.md",
      promptArgs: {
        BRANCH: branch,
      },
    });

    console.log("\nReview complete.");

    console.log(`Pull request: ${openPullRequest(branch, implement.commits[0].sha)}`);
  } finally {
    await sandbox.close();
  }
}

console.log("\nAll done.");
