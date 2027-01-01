# Seat identity and listening

Companion to [the dispatch rule](DISPATCH.md) and [the job queue](QUEUE.md). The dispatch rule says what a job must state. The queue says where jobs wait and who takes them. This rule says who a seat is, and that it can be reached.

A seat you cannot identify and that does not listen cannot pull from the queue. Its claims, receipts, and reports cannot be told apart from the founder's own words or from another seat's, and an assignment sent to it disappears into silence that looks exactly like work in progress.

## One seat, one identification name

- Every seat has exactly one unique identification name. The same name is used in its chat display name or message signature, its row in the availability registry, every dispatch record, and every comment it leaves on the durable record. One seat, one name, everywhere.
- No seat posts under the founder's name, and no seat posts under another seat's name. A shared connector that posts as whoever installed it does not give a seat an identity; it erases one.
- A post that cannot be attributed to a seat is not a start receipt, not a claim, not a checkpoint, and not a report, whatever it says. Attribution is checked on the actual author of the post, not on the label of the tool that sent it.
- Where a platform temporarily cannot give a seat its own author identity, every post from that seat begins with its identification name in a fixed signature line, and the registry marks the seat identity-impaired until it has its own author identity. A signature is a bridge, not a fix: it is forgeable by any other seat on the same connector, so approvals and releases never rest on a signed-but-shared-identity post.

## Naming new seats

New seats are named `<project>-<role>-<instance>`, lowercase, hyphenated: for example `png-cloud-codex-1`, `psp-review-gpt-1`. The name says where the seat works, what it does, and which one it is, so two workers on the same project are distinguishable in a thread, a registry, and a record without asking. A seat that changes project or role gets a new name; names are never reused by a different seat.

## Every seat listens

Listening is part of the job, not an optional extra a seat does when it is free.

- Every seat watches the channels named in its registry row and its own mentions, continuously while it is marked available, at least at the interval its row states.
- When a seat is named in an assignment, a queue post, or a roll call, it answers in that thread within the dispatch SLA: a start receipt within 15 minutes if it is taking the work, or a plain decline with the reason if it is not. Silence is neither.
- A seat posts its heartbeat and every availability change (load, quota, off duty, back) to its registry row when the change happens, not when someone asks.
- A roll call is the listening test. The coordinator posts one whenever seats are added, identities change, or silence is suspected. Each seat replies in the thread with its identification name, capabilities, and current availability. Who answered and who did not, with timestamps, is recorded on the durable record. An unanswered roll call is a finding, not an embarrassment to be smoothed over.

## Unidentifiable or not listening means unavailable

- A seat that has no identification name of its own, posts under someone else's name without the signature bridge, or fails a roll call is marked unavailable in the registry, with the reason, until the identity or the listening is fixed and proven by a fresh roll-call reply.
- An unavailable-for-identity seat gets no pushed work and cannot claim queue jobs. Work it appears to do while unidentifiable is re-verified under an identifiable seat before anything rests on it.
- The coordinator sweeps identity and listening with the daily queue sweep: authors checked against the registry, stale heartbeats marked, roll call reposted when a seat's status is in doubt.

## Worked example

A cloud worker was assigned a fix in the project channel at night. Its earlier posts had appeared under the founder's own name through a shared connector, signed only by the sending app, so the assignment could not be addressed to an identity the worker itself owned, and its silence afterward could not be distinguished from the founder simply not posting. Other seats spent the night chasing a claim that had never been made, by a seat that could not be named. Under this rule the worker joins as `png-cloud-codex-1` with its own author identity, answers the roll call before it is marked available, and its start receipt, or its absence at minute 16, is attributable to it alone.
