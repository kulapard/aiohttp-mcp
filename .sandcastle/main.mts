// Sequential Reviewer — revise, or pick an issue, implement and verify it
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
//                        the issue to triage with them. Otherwise it ends with
//                        the description of the pull request, and is asked once
//                        more if a section of the template is missing.
//   Phase 2 (Verify):    Codex reviews the branch and reports findings. It changes
//                        nothing: the host stops the run if HEAD or git status
//                        differ afterwards. The implementer fixes or rejects each
//                        blocker and should-fix in its own session, and a new
//                        verifier checks the result, three verifications at most.
//                        If Codex is at its usage limit, Claude Code does that
//                        verification. scripts/verification.py decides what comes
//                        next. Skipped for a small mechanical change, by Jev as
//                        well.
//                        A large change, 50 or more lines added to aiohttp_mcp/,
//                        gets three verifiers at the same time, also if it is
//                        mechanical: one each for the design, the issue and the
//                        correctness. The implementer gets the findings of all
//                        three in one list. The lines are counted before each
//                        verification, so a fix can make a change large.
//
// Then the host pushes the branch and opens a pull request with "Closes #N", so
// that merging it closes the issue. It is a draft, for the maintainer to decide on,
// if findings remain or a verification did not finish. The agents push nothing and
// close nothing.
//
// The implementer and Claude Code as the verifier share a single sandbox created
// via createSandbox(). Codex runs on the host, in the worktree of that sandbox and
// in its own workspace-write sandbox, with the login of the host ("codex login").
// It has a network, since without one the sandbox forbids to listen on localhost
// and the HTTP tests fail. Accepted risk (#296): it can read files outside the
// repository, its own login included.
//
// The outer loop repeats up to MAX_ITERATIONS times, processing one pull request
// or issue per iteration and stopping early once no pull request needs a
// revision and no issue is ready, or an implement phase produces neither commits
// nor questions. An error of GitHub or TypeSafe stops the run too.
//
// TYPESAFE_API_KEY has to be in the environment of the host, or in the .env that
// the Makefile loads. The agents do not get it: seatbelt() passes them only the
// keys of .sandcastle/.env, and Codex gets the variables of CODEX_ENV. A root .env
// is still a file Codex can read, part of the accepted risk above.
//
// Usage:
//   make sandcastle

import { execFileSync, spawn } from "node:child_process";
import { closeSync, existsSync, mkdirSync, mkdtempSync, openSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import * as sandcastle from "@ai-hero/sandcastle";
import { seatbelt } from "@ai-hero/sandcastle/sandboxes/seatbelt";

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

// Maximum number of cycles to run before stopping. Each cycle revises one pull
// request or works on one issue. Raise this to process more per run.
const MAX_ITERATIONS = 10;

// The verifier: another model than the implementer, which misses its own bugs.
// The effort is explicit, since the config of the host is not loaded.
const CODEX_MODEL = "gpt-6.2-sol";
const CODEX_EFFORT = "xhigh";

// A verification that hangs must not hang the run.
const CODEX_TIMEOUT_MINUTES = 30;

// All that Codex gets of the environment. make exports every key of the root .env,
// TYPESAFE_API_KEY and the token of PyPI among them.
const CODEX_ENV = ["PATH", "HOME", "USER", "SHELL", "LANG", "TMPDIR", "CODEX_HOME"];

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

// What the agent wrote between <tag> and </tag>, the last time if it did so twice.
const tagged = (stdout: string, tag: string) =>
  stdout.match(new RegExp(`.*<${tag}>(.*?)</${tag}>`, "s"))?.[1].trim();

// The headings a description needs: those of the template.
const SECTIONS = readFileSync(".github/PULL_REQUEST_TEMPLATE.md", "utf8")
  .split("\n")
  .filter((line) => line.startsWith("## "));

const missingSections = (description: string) => {
  const lines = description.split("\n").map((line) => line.trimEnd());
  return SECTIONS.filter((heading) => !lines.includes(heading));
};

// What scripts/readiness.py prints: the issue to start on, the text Jev judged,
// and whether the change needs the verify phase even if it is not large.
type Issue = { number: number; text: object; review: boolean };

// Who verifies: "all" is one verifier for the three axes of docs/agents/review-brief.md,
// the others do one axis each. scripts/verification.py chooses.
type Verifier = "all" | "design" | "spec" | "standards";

// What each verifier is told to review.
const AXES: Record<Verifier, string> = {
  all: "all three axes",
  design: "only axis 1, **Design**",
  spec: "only axis 2, **Spec**",
  standards: "only axis 3, **Standards**",
};

// One try of a verifier. error is why it failed, events the output of codex exec --json.
type Attempt = { verifier: Verifier; by: "codex" | "claude"; report: string; error: string | null; events?: string };
type Verification = { attempts: Attempt[]; answer: string | null };

// What scripts/verification.py prints: what comes next, the verifiers Claude Code
// stands in for, the findings to fix, and what the pull request says about the
// verification.
type Decision = {
  next: "claude" | "fix" | "open" | "draft";
  verifiers: Verifier[];
  findings: object[];
  note: string;
};

// What the pull request is opened with.
type Outcome = { draft: boolean; note: string; description: string };

// Fills the {{KEY}} placeholders. Sandcastle does it for a promptFile only, and
// neither Codex nor resume() takes one. In one pass: a value may hold a "{{" too.
const fill = (file: string, values: Record<string, string>) =>
  readFileSync(file, "utf8").replace(/{{(\w+)}}/g, (_, key: string) => {
    if (!(key in values)) throw new Error(`${file}: no value for ${key}`);
    return values[key];
  });

// Does not reject once Codex runs, so that waiting for several waits for each of them.
async function runCodex(
  verifier: Verifier,
  worktree: string,
  prompt: string,
  schema: string,
  log: string,
): Promise<Attempt> {
  // A new directory each time: a failed run must not leave an earlier report to read.
  const directory = mkdtempSync(join(tmpdir(), "sandcastle-verify-"));
  const schemaFile = join(directory, "schema.json");
  const reportFile = join(directory, "report.json");
  writeFileSync(schemaFile, schema);
  mkdirSync(resolve(log, ".."), { recursive: true });
  const events = openSync(log, "w");
  console.log(`[verifier: ${verifier}] Codex started\n  tail -f ${log}`);
  // Without the config of the host, its MCP servers and plugins, which run
  // outside the sandbox, are not there. Its login still is. CLAUDE.md is the
  // only instruction file of the repository, and not one Codex looks for.
  const codex = spawn(
    "codex",
    [
      ...["exec", "--ephemeral", "--ignore-user-config", "--json"],
      ...["--model", CODEX_MODEL, "--effort", CODEX_EFFORT, "--sandbox", "workspace-write"],
      ...["-c", "sandbox_workspace_write.network_access=true"],
      ...["-c", 'project_doc_fallback_filenames=["CLAUDE.md"]'],
      ...["--cd", worktree, "--output-schema", schemaFile, "--output-last-message", reportFile, "-"],
    ],
    {
      stdio: ["pipe", events, "inherit"],
      env: Object.fromEntries(CODEX_ENV.map((name) => [name, process.env[name]])),
    },
  );
  closeSync(events);
  const failure = await new Promise<string | null>((done) => {
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      codex.kill();
    }, CODEX_TIMEOUT_MINUTES * 60_000);
    const end = (reason: string | null) => {
      clearTimeout(timer);
      done(timedOut ? `codex exec did not end in ${CODEX_TIMEOUT_MINUTES} minutes` : reason);
    };
    codex.on("error", (error) => end(error.message));
    codex.on("close", (status, signal) =>
      end(status === 0 ? null : `codex exec ended with ${signal ?? `exit code ${status}`}`),
    );
    // Codex can end before it has read the prompt. Its exit code says why.
    codex.stdin?.on("error", () => {});
    codex.stdin?.end(prompt);
  });
  return {
    verifier,
    by: "codex",
    report: existsSync(reportFile) ? readFileSync(reportFile, "utf8") : "",
    error: failure,
    events: readFileSync(log, "utf8"),
  };
}

async function runClaude(verifier: Verifier, sandbox: sandcastle.Sandbox, prompt: string): Promise<Attempt> {
  try {
    const { stdout } = await sandbox.run({
      name: `verifier-${verifier}`,
      maxIterations: 1,
      agent: sandcastle.claudeCode("opus"),
      // Claude Code writes other text around the JSON.
      prompt: `${prompt}\nPut the JSON between <report> and </report>, then output <promise>COMPLETE</promise>.\n`,
    });
    return { verifier, by: "claude", report: tagged(stdout, "report") ?? "", error: null };
  } catch (error) {
    return { verifier, by: "claude", report: "", error: error instanceof Error ? error.message : String(error) };
  }
}

// The description the implementer gave, and the run to go on from. Asks once more if
// a section is missing: before the verification, since the agent could commit again.
async function describe(implementer: sandcastle.SandboxRunResult) {
  const description = tagged(implementer.stdout, "pr") ?? "";
  const missing = missingSections(description);
  if (missing.length === 0 || !implementer.resume) return { implementer, description };
  console.log(`The description of the pull request has no ${missing.join(", ")}. Asking for it again.`);
  const again = await implementer.resume(
    `Your description of the pull request has no ${missing.join(", ")}. Write the whole description between <pr> and ` +
      "</pr>, with every section of .github/PULL_REQUEST_TEMPLATE.md. Change no file and make no commit. " +
      "Then output <promise>COMPLETE</promise>.",
  );
  return { implementer: again, description: tagged(again.stdout, "pr") ?? description };
}

// Verifies the branch and lets the implementer fix it, until scripts/verification.py
// decides to open the pull request, as a draft or not. Pushes and posts nothing.
async function verify(
  sandbox: sandcastle.Sandbox,
  described: Awaited<ReturnType<typeof describe>>,
  issue: Issue,
): Promise<Outcome> {
  const schema = host("uv", "run", "scripts/verification.py", "--schema");
  const git = (...args: string[]) => host("git", "-C", sandbox.worktreePath, ...args);
  const verifications: Verification[] = [];
  const earlier: object[] = [];
  let { implementer, description } = described;

  for (;;) {
    // A fix is verified whatever its size.
    const optional = !issue.review && verifications.length === 0;
    const verifiers: Verifier[] = JSON.parse(
      host("uv", "run", "scripts/verification.py", "--verifiers", sandbox.worktreePath, ...(optional ? ["--optional"] : [])),
    );
    if (verifiers.length === 0) {
      console.log("\nA small mechanical change: no verification.");
      return { draft: false, note: "", description };
    }
    const verification: Verification = { attempts: [], answer: null };
    verifications.push(verification);
    const number = verifications.length;
    // Only commits are pushed, but the verifier runs the tests on the files.
    const uncommitted = git("status", "--porcelain");
    if (uncommitted) {
      throw new Error(`The implementer left changes uncommitted: nothing is pushed.\n${uncommitted}`);
    }
    const prompt = (verifier: Verifier) =>
      fill("./.sandcastle/verify-prompt.md", {
        NUMBER: String(issue.number),
        ISSUE: JSON.stringify(issue.text, null, 2),
        EARLIER: JSON.stringify(earlier, null, 2),
        AXES: AXES[verifier],
        SCHEMA: schema,
      });

    // Runs the verifiers, then asks for the decision. They share the worktree, so
    // that a change cannot be told to be of one of them.
    const attempt = async (run: () => Promise<Attempt[]>): Promise<Decision> => {
      const head = git("rev-parse", "HEAD");
      const done = await run();
      const changes = git("status", "--porcelain");
      if (git("rev-parse", "HEAD") !== head || changes) {
        throw new Error(
          `Verification ${number} by ${done[0].by} changed the branch, at ${head} before: nothing is pushed.\n${changes}`,
        );
      }
      verification.attempts.push(...done);
      for (const { verifier, by, error, report } of done) {
        console.log(`Verification ${number} (${verifier}) by ${by}: ${error ?? report}`);
      }
      const decision: Decision = JSON.parse(
        execFileSync("uv", ["run", "scripts/verification.py"], {
          encoding: "utf8",
          input: JSON.stringify(verifications),
          stdio: ["pipe", "pipe", "inherit"],
        }),
      );
      console.log(`Next: ${decision.next}`);
      return decision;
    };

    const log = `.sandcastle/logs/${sandbox.branch.replaceAll("/", "-")}-verifier-${number}`;
    let decision = await attempt(() =>
      Promise.all(
        verifiers.map((verifier) =>
          runCodex(verifier, sandbox.worktreePath, prompt(verifier), schema, `${log}-${verifier}.jsonl`),
        ),
      ),
    );
    if (decision.next === "claude") {
      const { verifiers: limited } = decision;
      decision = await attempt(async () => {
        // One after another: each run of Sandcastle first writes the git config of the
        // sandbox, and fails if another one holds its lock.
        const attempts: Attempt[] = [];
        for (const verifier of limited) attempts.push(await runClaude(verifier, sandbox, prompt(verifier)));
        return attempts;
      });
    }
    if (decision.next !== "fix") {
      return { draft: decision.next === "draft", note: decision.note, description };
    }

    if (!implementer.resume) {
      throw new Error("The session of the implementer was not captured, so it cannot fix the findings");
    }
    implementer = await implementer.resume(
      fill("./.sandcastle/fix-prompt.md", { FINDINGS: JSON.stringify(decision.findings, null, 2) }),
    );
    verification.answer = tagged(implementer.stdout, "reply") ?? "The implementer gave no answer.";
    // A fix can make the description wrong. An incomplete new one does not replace it.
    const updated = tagged(implementer.stdout, "pr");
    if (updated && missingSections(updated).length === 0) description = updated;
    earlier.push({ findings: decision.findings, answer: verification.answer });
    console.log(`Fix ${number}: ${implementer.commits.length} commits\n${verification.answer}`);
  }
}

// Pushes the branch and opens its pull request. The title is the subject of the
// implementer's commit, the body its description, "Closes #N" and the note on the
// verification. Without a complete description it is a draft: the work is not lost.
function openPullRequest(branch: string, commit: string, issue: number, { draft, note, description }: Outcome) {
  const title = host("git", "log", "-1", "--format=%s", commit).replace(/^RALPH:\s*/, "");
  const missing = missingSections(description);
  const incomplete = missing.length > 0 ? `**Draft: the description has no ${missing.join(", ")}.**` : "";
  host("git", "push", "origin", `refs/heads/${branch}:refs/heads/${branch}`);
  const text = [incomplete, description, `Closes #${issue}`, note].filter(Boolean).join("\n\n");
  const flags = draft || incomplete ? ["--draft"] : [];
  return host("gh", "pr", "create", "--base", "master", "--head", branch, "--title", title, "--body", text, ...flags);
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

    const reply = tagged(stdout, "reply");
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

  // Create a single sandbox for both phases. This gives the agents a real, named
  // branch that persists across them.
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
    const questions = tagged(implement.stdout, "questions");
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
    const described = await describe(implement);

    // -----------------------------------------------------------------------
    // Phase 2: Verify
    //
    // Verifiers report findings on the branch, and the implementer of Phase 1
    // fixes them. A small mechanical change goes without: verify() starts none.
    // -----------------------------------------------------------------------
    const outcome = await verify(sandbox, described, issue);

    console.log(`Pull request: ${openPullRequest(branch, implement.commits[0].sha, issue.number, outcome)}`);
  } finally {
    await sandbox.close();
  }
}

console.log("\nAll done.");
