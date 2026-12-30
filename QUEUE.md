# The job queue: pull, do not push

Companion to [the dispatch rule](DISPATCH.md). The dispatch rule says what a job must state. This rule says where jobs wait and who takes them.

Pushing a job at a named seat and discovering silence hours later is the failure this prevents. A job pushed at a seat that is out of quota, asleep, or never started looks assigned while nothing moves. Instead: jobs go into a visible queue, seats publish their availability, and an available seat with the right capability pulls the job and says so. Silence becomes visible state in the queue, not a surprise at the deadline.

No new platform is required. The queue lives on the surfaces the fleet already has: a pinned queue post in the project channel (the instant layer, where claims happen) and the durable record on the issue or pull request each job names. The queue post is reposted or edited whenever state changes; the record is never the chat alone.

## Job entries

Every job in the queue is one entry, and every entry carries a complete dispatch (what, how to act, how to report back, SLA, per the dispatch rule). A job that cannot state those four parts is not queued; it is not ready.

```text
JOB <id>: <one-line title>
Project: <project> | Capability needed: <build | QA | review | creative | visual-validation | research | approve>
Priority: <P0 now | P1 today | P2 this week> | Deadline: <date/time, timezone>
State: <queued | claimed | running | blocked | done>
Claimed by: <seat or -> | Claimed at: <time or -> | Checkpoint due: <time or ->
WHAT: <scope> | Candidate/inputs: <exact SHA, files, links> | Done when: <definition of done> | Out of scope: <...>
ROLE: <builder | verifier | reviewer | approver> | May decide alone: <...> | Must escalate: <...>
NEVER: weaken a test to pass; retry around a denial; merge/release/spend/send without <named approver>; approve own work. <job-specific nevers>
REPORT: instant layer <channel/thread> AND record <issue/PR link>, same content, instant post links the record.
ROUTING: pass -> tag <approver> "ready for review" + evidence link. Fail -> file defect, tag <fix owner>. Blocked -> exact blocker, unblock path, who can unblock, then stop.
SLA: start receipt within 15 min of claim; checkpoint at <1 hour / interval>; blocked within 15 min of hitting it; final report immediately on completion.
```

States mean exactly this:

- **queued**: nobody has claimed it. It is available to pull.
- **claimed**: a seat posted its start receipt. The claim and the receipt are the same act.
- **running**: claimed, and checkpoints are landing on schedule.
- **blocked**: the claimant reported a blocker within the SLA, with the unblock path and who can unblock it. Blocked is a reported state, never a discovered one.
- **done**: the final report is filed on both layers and routed by its verdict. Done means reported, not merely finished.

## The pull protocol

1. The dispatcher posts the job to the queue with its full dispatch. Posting is the assignment; no seat is named unless the job requires a specific seat (see the utilization rule).
2. A seat that is available and has the capability claims the job by posting its start receipt in the queue thread and on the record: started, candidate, first step, ETA. Claim equals ownership. No receipt means not claimed, whatever the seat intended.
3. The claimant keeps the dispatch SLA: checkpoints on schedule, blocked within 15 minutes, final report on completion.
4. **SLA breach returns the job to the queue automatically.** No start receipt within 15 minutes of a claim, a missed checkpoint, or a blocker that surfaces late: the job goes back to queued, the breach is noted on the entry, and the dispatcher reassigns or lets another seat pull it. The dispatcher acts at the breach, not at the deadline. A seat that breaches twice on the same job does not pull it a third time without the dispatcher naming it.
5. On completion the claimant updates the entry to done with the report links, and the named next owner is tagged in the same post. The queue entry is the handoff.

## The availability registry

Utilization requires knowing who can actually take work. Each seat owns one row and updates it whenever its state changes; the coordinator sweeps stale rows and marks them unverified rather than guessing.

```text
Seat | Capabilities | Load (jobs claimed) | Quota/credit state (reset) | Last heartbeat | Available
```

- **Capabilities** use the same vocabulary as job entries: build, QA, review, creative, visual-validation, research, approve. A seat lists only what it is actually assigned to do; a creative seat is not listed as QA because it could, in principle, run tests.
- **Load** is the count of jobs currently claimed, named by id. A seat at its stated load limit does not pull more.
- **Quota/credit state** is stated with its reset time, from the seat's own meter, dated. Unknown quota is stated as unknown, never assumed full.
- **Last heartbeat** is the last time the seat posted anything verifiable: a receipt, a checkpoint, a report. A seat silent past its heartbeat interval is marked unavailable until it reports, whatever its row last claimed.
- **Available** is yes or no, with the reason when no: quota, load, waiting on a named input, off duty.

## The utilization rule

- Before assigning anything, the dispatcher checks the registry. Assigning work to a seat whose row says unavailable, out of quota, or silent past heartbeat is a dispatcher failure.
- **Prefer pull over push.** Post the job to the queue and let an available, capable seat claim it. Push, naming a specific seat, only when the job requires that seat: an approver acting as the founder's delegate, a creative seat that owns a project's creative, a QA seat a ruling has named for a project. A pushed job still enters the queue as an entry, claimed by that seat on its start receipt, under the same SLA and the same breach rule. Being named does not exempt a seat from reporting.
- A seat that finishes a job updates its registry row and pulls the next queued job it is capable of, in priority order, before waiting to be asked. Idle capacity next to a queued job it could do is a utilization failure the coordinator names in the sweep.
- The coordinator sweeps the queue and registry at least daily: stale claims returned, stale rows marked unverified, queued jobs with no capable available seat escalated as a capacity problem, stated plainly, instead of aging silently.

## Worked example

A verification job was pushed at a named cloud seat late at night. The seat had finished setup and was, by every visible sign, ready. It never posted a start receipt, never reported a blocker, and the deadline passed in silence; two other seats spent the night chasing a claim that had never happened. Under this rule the same job is posted to the queue with capability QA. The cloud seat claims it with a start receipt in 15 minutes, or it does not, and at minute 16 the job is visibly still queued and the local QA seat pulls it instead. Nothing about the work changes. What changes is that silence is a state in the queue at minute 16, not a discovery at the deadline.
