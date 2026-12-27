---
name: shared-quota-budgeting
description: Budget shared connector and free tier quota across scheduled watches, bulk operations and project work, so background polling never starves the work the owner asked for.
metadata:
  version: '0.1.0'
  protocol: HHOP
  source: Authored in the Mevorach fleet from shared free-tier incidents (an account-wide KV write cap breached by background jobs, starving project work). Generalized for the HHOP library 2026-12-27.
---

# Shared Quota Budgeting

## Count the shared budget before you spend it

- Treat connector request units and free tier caps as one shared budget across every scheduled watch, bulk operation and project task that draws on the same account.
- Count what a planned watch or bulk operation will spend per run and per day before you create it or run it, using the unit costs in the connector doc for that service.
- Reserve headroom for the project work the owner actually asked for, and size background polling to fit inside what remains rather than the whole budget.
- Prefer the cheapest read that answers the question, such as a narrow search with a small result limit or metadata before full bodies, and combine overlapping searches into one.
- Never re-read, re-upload or re-write unchanged material to be safe, because that spend is real even when the content does not change.

## Size recurring watches to their value

- Set a recurring watch cadence from how fast its answer can change and what a missed day costs, not from how often checking feels diligent.
- State the estimated daily spend and the cadence tradeoff in the watch itself, so the next worker sees the budget before raising the frequency.
- When several watches share one budget, add their daily spends together and cut the lowest value cadence first when the total threatens project work.
- Surface a quota tradeoff to the owner once as one clear decision naming the watch, its spend and the work it is starving, instead of reporting repeated blocked retries.

## Stop cleanly when the cap hits

- Stop connector work for the attempt when a result reports the request budget is exhausted, and report partial progress with what remains undone.
- Do not sleep and retry, delegate a replacement run or schedule extra work to work around an exhausted budget, because each retry spends against the same cap.
- Record the spend, the remaining budget and when it resets in the run log or tracker where the next worker will see it before starting.
- Flag a quota exhaustion that blocks owner-asked work in the same run, naming which work is affected and which background spend caused it.

## Keep serving inside free tier caps (worked example: Cloudflare)

- Count reads, writes, deletes and lists against the remaining account wide budget before any bulk operation, and prefer a delta operation over a full re-upload, full sync or full validation sweep.
- Serve static assets from static storage or cache, not from a metered read on every request, and reject a design whose ordinary traffic can exhaust the daily cap.
- Treat a 50 percent usage alert as a stop and review signal, and pause crawlers, QA cycles and monitors when usage climbs toward the cap.
- Verify recovery on the live visitor URLs after a quota reset or serving path change, and confirm the changed path makes zero or near zero metered reads for static assets.

## Budget every cap dimension, not only the daily one

- List each cap that can stop a run separately before building or changing a scheduled publisher or bulk job. Per invocation operation ceilings, per day account caps and plan quotas are different limits, and clearing one says nothing about the others.
- Check the provider documentation for a per invocation or per request operation limit even when the daily budget looks ample. A ceiling that applies on paid plans too is not fixed by paying, so never present an upgrade as the remedy until the binding cap is identified.
- Write the operation count as a function of inventory size, counting every full scan. A job that verifies the whole set and then publishes the whole set spends about twice the inventory size per run, so it breaks on growth alone with no code change.
- Test or replay the job at the current inventory size and at a projected larger size before calling it healthy. A pass with little headroom under a per invocation ceiling is a scheduled failure, so flag the headroom and the inventory size that exhausts it.
- Prefer one bulk read carried through the run, delta operations, or chunked runs with a saved checkpoint over repeated full scans. Verify the fix by operation counts before and after, not only by a successful run.
- Log the operation count, inventory size and exception text on every run. A failure with logging off leaves the cause to be reconstructed from receipts, and a rising count toward a ceiling is the warning to act on before the run throws.

## Alternatives for better results

- Split a large sweep across quota days with a saved checkpoint, instead of forcing it into one day and breaching the cap.
- Cache or bundle repeated reads into one envelope read when a task needs several related records, instead of one read per record.
