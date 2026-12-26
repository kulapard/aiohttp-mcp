// Sequential Reviewer — revise, or pick an issue, implement and review it
//
// Each iteration first looks for a pull request of Sandcastle whose automated
// review asks for changes (scripts/revision.py). If there is one:
//   Revise:              An agent fixes or rejects each finding of that review on
//                        the branch of the pull request. The host pushes its
//                        commit, without force, and posts its answer.
//
// Otherwise the host picks a new issue (scripts/readiness.py): labelled Sandcastle
// and ready-for-agent, without a pull request or an open blocker, and with a
// design that is decided, as Jev, a model of TypeSafe, judges its text. An issue
// with an open decision goes back to triage, with a comment that names it. The
// issue then goes through two phases:
//   Phase 1 (Implement): An agent works on the issue on a dedicated branch and
//                        commits the changes. If it finds an open decision, it
//                        ends with its questions instead, and the host returns
//                        the issue to triage with them.
//   Phase 2 (Review):    A second agent reviews the branch diff and either
//                        approves it or makes corrections directly on the branch.
//                        Skipped for a small mechanical change, by Jev as well.
//
// Then the host pushes the branch and opens a pull request with "Closes #N", so
// that merging it closes the issue. The agents push nothing and close nothing.
//
// These two phases share a single sandbox created via createSandbox(), so the
// implementer and reviewer work on the same explicit branch.
//
// The outer loop repeats up to MAX_ITERATIONS times, processing one pull request
// or issue per iteration and stopping early once no pull request needs a
// revision and no issue is ready, or an implement phase produces neither commits
// nor questions. An error of GitHub or TypeSafe stops the run too. This is a
// middle-complexity option between the simple-loop (no review gate) and the
// parallel-planner (concurrent execution with a planning phase).
//
// TYPESAFE_API_KEY has to be in the environment of the host, or in the .env that
// the Makefile loads. The agents do not get it: seatbelt() passes them only the
// keys of .sandcastle/.env.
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

// What scripts/readiness.py prints: the issue to start on, the text Jev judged,
// and whether the change needs the review phase.
type Issue = { number: number; text: object; review: boolean };

// Pushes the branch and opens its pull request. The title and body are the
// implementer's commit message, which has to name the issue as "Closes #N".
function openPullRequest(branch: string, commit: string, issue: number) {
  const title = host("git", "log", "-1", "--format=%s", commit).replace(/^RALPH:\s*/, "");
  const body = host("git", "log", "-1", "--format=%b", commit);
  if (!body.split("\n").includes(`Closes #${issue}`)) {
    throw new Error(`No "Closes #${issue}" line in commit ${commit}: branch ${branch} is not pushed`);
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

  const issue: Issue | null = JSON.parse(host("uv", "run", "scripts/readiness.py"));
  if (!issue) {
    console.log("No issue is ready for Sandcastle. Stopping.");
    break;
  }
  console.log(`Implementing #${issue.number}`);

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
    // An agent writes the implementation of the issue (using RGR: Red →
    // Green → Repeat → Refactor), and commits the result.
    //
    // The agent signals completion via <promise>COMPLETE</promise> when done.
    // -----------------------------------------------------------------------
    const implement = await sandbox.run({
      name: "implementer",
      maxIterations: 1,
      agent: sandcastle.claudeCode("opus"),
      promptFile: "./.sandcastle/implement-prompt.md",
      promptArgs: { NUMBER: issue.number, ISSUE: JSON.stringify(issue.text, null, 2) },
    });

    // Questions win over commits: what is built on an open decision is not pushed.
    const questions = implement.stdout.match(/.*<questions>(.*?)<\/questions>/s)?.[1].trim();
    if (questions) {
      host("uv", "run", "scripts/readiness.py", "--hand-back", String(issue.number), `--questions=${questions}`);
      console.log(`The implementer found open decisions. #${issue.number} is back in triage.`);
      continue;
    }

    if (implement.commits.length === 0) {
      // The issue stays ready, so going on would start on it again.
      console.log("The implementer gave neither commits nor questions. Stopping.");
      break;
    }

    console.log(`\nImplementation complete on branch: ${branch}`);
    console.log(`Commits: ${implement.commits.length}`);

    // -----------------------------------------------------------------------
    // Phase 2: Review
    //
    // A second agent reviews the diff of the branch produced by
    // Phase 1. It uses the {{BRANCH}} prompt argument to inspect the right
    // branch, and either approves or makes corrections directly on the branch.
    // -----------------------------------------------------------------------
    if (issue.review) {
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
    } else {
      console.log("\nA small mechanical change: no review.");
    }

    console.log(`Pull request: ${openPullRequest(branch, implement.commits[0].sha, issue.number)}`);
  } finally {
    await sandbox.close();
  }
}

console.log("\nAll done.");
