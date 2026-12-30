# The dispatch rule

When you send a job to another agent, the dispatch itself tells it what to do, how to act, how to report back, and with what SLA. A capable agent with an incomplete dispatch is not a worker; it is a worker waiting. Model strength does not substitute for instructions: an agent that was never told what to do with its results will sit on them, and the silence will look like progress until the deadline proves otherwise.

A dispatch missing any of the four parts below is the dispatcher's failure, not the agent's. Do not dispatch first and clarify later.

## The four parts

**1. What.** The task and its exact scope. The exact candidate and inputs: revision or SHA, files, links, data. The definition of done, stated so the agent can tell whether it is finished without asking. What is explicitly out of scope.

**2. How to act.** The agent's role and its boundaries. State which of these it is: builder, verifier, reviewer, or approver, and name the other seats where they matter. State the gates that bind it and what it must never do: never weaken a test or guardrail to pass, never retry around a denial, never merge, release, spend, send, or contact anyone without the named approver, never approve its own work. State what it may decide alone and what it must escalate.

**3. How to report back.** Both layers, every time: the instant channel (the chat thread where the job was assigned) and the durable record (the issue, pull request, or task ledger named in the dispatch). Same content in both; the instant post links the record. Every job ends with a report, including incomplete, failed, and blocked jobs. Silence is not a result.

A report contains:

- The exact candidate and base tested or produced.
- What ran or was done, with evidence: commands and exit codes, or the equivalent for non-code work. No summary without evidence.
- A verdict per item and one overall verdict: pass, fail, or blocked.
- Evidence links: logs, screenshots a reviewer actually looked at, traces, artifacts.
- Defects filed where they will be acted on, each with reproduction, expected versus actual, and the exact failing assertion. A defect mentioned only in chat is not filed.
- The named next owner: who acts next, and on what. A report without a named next owner is unfinished.

Routing follows the verdict. Pass goes to the named approver, tagged, with the evidence link; a pass is not an approval. Fail files the defect and tags the fix owner; never sit on a failure waiting to be asked. Blocked states the exact blocker, what would unblock it, and who can unblock it, then stops.

**4. SLA.** The dispatch states the clock, and both sides keep it:

- Start receipt in the assignment thread within 15 minutes: started, candidate, first step, ETA. No receipt means not started.
- Checkpoint at one hour, or at the interval the dispatch states: what is done, what remains, new ETA.
- Blocked reported within 15 minutes of hitting the blocker, not at the deadline.
- Final report immediately on completion, pass, fail, or blocked. Results are never held for a better moment or a complete set.

Silence past an SLA point means not started or not done, and the dispatcher treats it that way: at the breach, not at the deadline, the dispatcher checks in, reassigns, or escalates. Waiting quietly until the deadline and then discovering silence is a dispatch failure.

## Dispatcher duties

The dispatcher owns the completeness of the dispatch, the SLA clock, and the closure. Before dispatching, verify the access chain the job needs: accounts, permissions, inputs, and the route its report will travel. A gap surfaces once, before work begins, with the complete fix. While the job runs, watch the SLA points, not the deadline. When the report lands, route it by its verdict the same day; a report nobody acts on teaches agents that reporting does not matter.

## Dispatch template

Copy, fill every field, delete nothing. A field that does not apply says so explicitly.

```text
JOB: <one-line task>
WHAT: <scope> | Candidate/inputs: <exact SHA, files, links> | Done when: <definition of done> | Out of scope: <...>
ROLE: <builder | verifier | reviewer | approver> | May decide alone: <...> | Must escalate: <...>
NEVER: weaken a test to pass; retry around a denial; merge/release/spend/send without <named approver>; approve own work. <add job-specific nevers>
REPORT: instant layer <channel/thread> AND record <issue/PR/ledger link>, same content, instant post links the record.
REPORT CONTAINS: candidate + base; commands + exit codes or equivalent evidence; verdict per item and overall (pass/fail/blocked); evidence links; defects filed with reproduction; named next owner.
ROUTING: pass -> tag <approver> "ready for review" + evidence link. Fail -> file defect, tag <fix owner>. Blocked -> exact blocker, unblock path, who can unblock, then stop.
SLA: start receipt within 15 min (started, candidate, first step, ETA); checkpoint at <1 hour / interval>; blocked within 15 min of hitting it; final report immediately on completion. Silence past an SLA point = not started / not done; dispatcher reassigns or escalates at the breach.
DEADLINE: <date/time, timezone> | Dispatcher: <name, where to reach them>
```

## Worked example

A verification job was dispatched to a strong cloud agent with the task, the candidate, and the checks named, but no report-back route and no SLA. The agent completed setup, produced findings, and waited; the deadline passed in silence, and the missing parts, report back and SLA, were the entire defect. Rewritten under this rule, the same dispatch adds two lines: "Report to the assignment thread and the linked issue, exit codes and verdict included, defects filed, next owner named" and "Start receipt in 15 minutes, blocked in 15 minutes, final report on completion; silence past those points means not started and the job is reassigned." Nothing else about the job needed to change.
