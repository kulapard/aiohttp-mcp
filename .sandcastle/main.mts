// Sequential Reviewer — revise, or implement then review
//
// Each iteration first looks for a pull request of Sandcastle whose automated
// review asks for changes (scripts/revision.py). If there is one:
//   Revise:              An agent fixes or rejects each finding of that review on
//                        the branch of the pull request. The host pushes its
//                        commit, without force, and posts its answer.
//
// Otherwise it takes a new issue, in two phases:
//   Phase 1 (Implement): A sonnet agent picks an open issue, works on it
//                        on a dedicated branch, commits the changes, and signals
//                        completion.
//   Phase 2 (Review):    A second sonnet agent reviews the branch diff and either
//                        approves it or makes corrections directly on the branch.
//
// Then the host pushes the branch and opens a pull request with "Closes #N", so
// that merging it closes the issue. The agents push nothing and close nothing.
//
// These two phases share a single sandbox created via createSandbox(), so the
// implementer and reviewer work on the same explicit branch.
//
// The outer loop repeats up to MAX_ITERATIONS times, processing one pull request
// or issue per iteration and stopping early once no pull request needs a
// revision and the backlog is exhausted (no ready issue, or an implement phase
// that produces no commits). This is a middle-complexity option between
// the simple-loop (no review gate) and the parallel-planner (concurrent
// execution with a planning phase).
//
// Usage:
//   make sandcastle

import { execFileSync } from "node:child_process";
import { statSync } from "node:fs";
import { resolve } from "node:path";
import * as sandcastle from "@ai-hero/sandcastle";
import { seatbelt } from "@ai-hero/sandcastle/sandboxes/seatbelt";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// Maximum number of cycles to run before stopping. Each cycle revises one pull
// request or works on one issue. Raise this to process more per run.
const MAX_ITERATIONS = 10;

// Hooks run inside the sandbox before the agent starts each iteration.
// Installing dependencies here keeps the sandbox's dependencies fresh.
//
// zsh, the shell of the agent's commands, writes heredocs and here-strings to
// $TMPPREFIX, /tmp/zsh by default, which seatbelt() denies. Only the sandbox
// knows its temp dir, so set it in the .zshenv of the sandbox's private home.
const hooks = {
  sandbox: {
    onSandboxReady: [
      { command: "uv sync --all-extras" },
      { command: "echo 'export TMPPREFIX=$TMPDIR/zsh' > ~/.zshenv" },
    ],
  },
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

type Revision = { number: number; branch: string; head: string; review: number };

// Lets an agent handle the review of a pull request, then pushes its commit and
// posts its answer.
async function revise({ number, branch, head, review }: Revision) {
  // createSandbox() takes an existing local branch as it is, so bring it to the
  // head of the pull request first. Without a "+", git creates or fast-forwards
  // the branch, and fails on one with commits of its own.
  const ref = `refs/heads/${branch}`;
  host("git", "fetch", "origin", "master", `${ref}:${ref}`);
  const local = host("git", "rev-parse", ref);
  if (local !== head) {
    throw new Error(`Branch ${branch} is at ${local}, not at ${head}, the reviewed head of #${number}`);
  }

  const sandbox = await sandcastle.createSandbox({
    branch,
    sandbox: seatbelt({ mounts }),
    hooks,
    copyToWorktree,
  });
  try {
    const { commits, stdout } = await sandbox.run({
      name: "reviser",
      maxIterations: 1,
      agent: sandcastle.claudeCode("opus"),
      promptFile: "./.sandcastle/revise-prompt.md",
      promptArgs: { NUMBER: number, REVIEW: review },
    });

    const reply = stdout.match(/.*<reply>(.*?)<\/reply>/s)?.[1].trim();
    if (!reply) {
      throw new Error(`The agent gave no answer to review ${review} of #${number}: nothing is pushed or posted`);
    }
    if (commits.length > 0) {
      // The new head makes the reviewer review again once CI is green.
      host("git", "push", "origin", `${ref}:${ref}`);
    }
    // scripts/revision.py looks for the marker: without a commit the head stays
    // the same, and must not be taken again.
    const note = `_Answer of the Sandcastle agent (AI) to review ${review}._`;
    const body = `${note}\n\n${reply}\n\n<!-- sandcastle-answer: ${head} -->`;
    console.log(`Commits: ${commits.length}`);
    console.log(`Answer: ${host("gh", "pr", "comment", String(number), "--body", body)}`);
  } finally {
    await sandbox.close();
  }
}

// ---------------------------------------------------------------------------
// Main loop
// ---------------------------------------------------------------------------

for (let iteration = 1; iteration <= MAX_ITERATIONS; iteration++) {
  console.log(`\n=== Iteration ${iteration}/${MAX_ITERATIONS} ===\n`);

  const revision: Revision | null = JSON.parse(host("uv", "run", "scripts/revision.py"));
  if (revision) {
    console.log(`Revising #${revision.number} after review ${revision.review}`);
    await revise(revision);
    continue;
  }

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
