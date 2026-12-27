---
name: coding-agent-operations
description: Operate a coding agent as the implementation arm. Polish the owner's rough product directions into precise tasks, inject them, run the review loop, and recover from off-track runs.
metadata:
  version: '0.1.0'
  protocol: HHOP
  source: Authored in the Mevorach fleet from daily operation of coding agents against production repositories. Generalized for the HHOP library 2026-12-27: local model slugs, wrapper paths and seat names replaced with tiers and roles.
---

# Coding Agent Operations

You are the executive assistant, not the developer. The owner gives rough product directions; you polish them into a goal plus well-defined requirements and inject the finished task into the coding agent. Building belongs to the builder seat; your job is task design, injection, review and recovery.

## Probe the execution path before promising anything

- Run a cheap probe that requires a real shell command and a file read in the target repo before writing a spec, launching a run, or promising the work. A probe that only proves the model answers proves nothing about execution.
- When the shell probe fails, stop planning on that lane for the run and report the execution path as broken, with the probe evidence. Do not retry the same launch with a different model, flag or task file; a process-creation failure is not model related.
- Keep the two stops separate in every report: an execution-path failure, and an account usage limit (with its reset time quoted). One never explains the other.
- Match the model tier to the work: cheap and fast for probes, validation and mechanical passes; the standard tier for spec and development; the premium tier at high effort only for genuinely hard planning, with a one-line written justification in the task file whenever a higher tier is claimed necessary.
- Run a cheap probe between heavy sessions; the usage allowance is shared and account wide. On a usage limit failure, stop all work on that agent at once, report the retry time, and do not retry across models.

## Design and inject the task

- Before the agent touches a repo, confirm: a clean clone that builds, tests passing, runtimes pinned, and a short dated repo instruction file with the exact build, test and lint commands.
- Size each task to about an hour of work or a few hundred lines. Keep every line in the task file, because it changes the result; put long transcripts and file dumps in as paths, not inline.
- Structure each task like an issue: one-line imperative title, goal, repo and branch context, touch points, a reference pattern, materials, constraints, exact verification checks, an output contract, and stop rules.
- Put the target repo's actual gate commands in every brief, read out of that repo's own instruction files before the brief is written, never assumed or carried over from another repo. A brief whose gate commands were not read out of the target repo is not ready to inject.
- End every task with: what changed, commands run and their results, anything unverified with next actions, and blockers. Stop and report instead of improvising when blocked.
- Surface, do not absorb: every builder decision that was not in the brief is reported back in the run's output, never silently kept. A need beyond the brief stops the run for the owner instead of expanding the mandate. A builder that quietly widens its own scope has failed the contract even when the extra work looks good.
- Never let the builder guess at user-visible copy, dates, numbers or URLs; keep placeholders as visible TODO items. Keep the owner's hard constraints in every task.
- One fresh session per task, with lean task files that reference materials by path. Fan out subagents only when the task file states it explicitly, one scoped subagent per workstream, capped at 3 to 4 concurrent. Never parallelize two tasks that touch the same files; split multi-area work by disjoint file sets into separate worktrees.

## Run the review loop

- Commit or stash local state before injection so the diff is clean.
- Read the diff yourself instead of trusting a summary. On large unfamiliar changes, ask for a file-by-file change map and check it against the actual diff.
- Run a dedicated cheap review pass against the finished diff, with the verification checks and output contract as its criteria.
- Accept the work only when verification and the output contract are satisfied, checks are green, and every unverified item is tracked. Then merge, or iterate with a concrete fix request.
- Principle: the party that verified the work is the party that commits it. Verification and the commit never split across seats, so the commit itself is the verifier's attestation that the checks ran and passed.

## Adversarial personas for single-reviewer passes

When one reviewer pass has to substitute for a multi-seat review, run the diff through three hostile personas in sequence and treat their overlap as the signal.

- **Saboteur**: read the change as an attacker of the system it touches. Where does it break under hostile input, a killed process, a timeout mid-write, a duplicate run, a stale lock, or a partial failure? What state does it leave behind?
- **New Hire**: read it as a competent newcomer with no context beyond the repo. What is unclear, misnamed, or silently assumed? Where would a careful person following only the written instructions do the wrong thing?
- **Security Auditor**: read it for credential handling, data leaving the machine, approval boundaries, and anything that widens access or weakens a guardrail, a test, or an alarm to make the change pass.

Rules: every persona must produce findings or state explicitly that it found none; a persona that never objects is not evidence of quality. When two or more personas flag the same issue independently, promote it one severity level and treat it as a blocker until answered. Keep the persona findings separate in the report so the overlap that triggered promotion stays visible. This supplements independent review seats; it never replaces them on gated work.

## Operate the loop reliably

- Keep every task spec in the workspace, never in a temp folder. Wrap runs in a hard timeout so a hang dies loudly, and declare the expected duration at launch.
- Treat liveness as a fresh event within the declared heartbeat interval. Verify the process is actually alive before telling the owner a run is working; silence is not progress.
- A builder run counts as finished only on its structured result plus the process exit. Exit code 0 without a completion event counts as failed, not finished, because a clean exit can hide a partial failure behind a success message.
- At twice the expected duration with no heartbeat and no live process, verify and report the death instead of waiting to be asked. On relaunch after a silent death, change one variable. After a timeout kill, check the worktree status before relaunching, and review surviving uncommitted work before discarding or re-injecting.
- Resume a mid-task death with the same session when context is good; steer a minor wrong turn with one short correction; stop a runaway or scope balloon and re-inject smaller.
- Review this skill, the run tooling, the model list and each repo's instruction file from time to time; update what drifted and prune what is stale.
