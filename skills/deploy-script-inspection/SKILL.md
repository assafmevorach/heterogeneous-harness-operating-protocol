---
name: deploy-script-inspection
description: Inspect an unfamiliar deploy, publish, upload or release script by reading its source before any invocation, because a help or dry run probe can execute the production action itself.
metadata:
  version: '0.1.0'
  protocol: HHOP
  source: Authored in the Mevorach fleet from production incidents (a deploy script that deployed on any invocation; a homepage login shipped untested end to end). Generalized for the HHOP library 2026-12-27.
---

# Deploy Script Inspection

## Read the source before any invocation

- Treat every unfamiliar deploy, publish, upload, release or sync script as executing its real action on any invocation until its source proves otherwise. A help flag, a version flag and an assumed dry run flag are invocations, not inspections.
- Read the script's source before running it, and find its argument handling, its entry point and every side effect on the path that runs by default. Name what a bare invocation and a help flag each do, from the code, before either is tried.
- Check what the script reads as its payload, such as a working tree, a build folder or a named artifact, and whether that payload is the approved candidate or whatever happens to be local. An approved candidate name in the plan does not constrain a script that uploads the local tree.
- Look for a real dry run, plan or check mode in the source and confirm it returns before any network write. A flag the script does not parse is not a dry run, however standard its name looks.

## Census the payload against the approved set

- List every file that differs from the last deployed state before invoking, and compare that list with the exact set the approval covers. The approved set is a list of named files, never a folder, a tree or a job name.
- Abort the deploy when any changed file sits outside the approved set, including on a scheduled or data only run. An extra file that looks finished, or that the owner may approve later, is still unapproved, and noting the extra upload in a log while proceeding is a gate violation, not a report.
- Put the census in the job or script as a hard check that stops the run and names the extra files, rather than leaving it as an instruction a worker must remember. Carry the expected file list and the abort rule into every delegated deploy brief.
- Compare the uploaded file list and count with the approved set after invoking. Extra files reaching production are disclosed in the same turn with what they changed, and no later approval retroactively makes the upload gated.

## Invoke only the approved action

- Run the script only with the exact arguments, payload and target the approval covers, once the source read shows those arguments produce that action and nothing wider.
- Capture the current production state before invoking, such as the live version, hash or deployment identifier, so a wrong upload can be rolled back to verified prior bytes rather than to a guess.
- Verify the result by reading production back and comparing it with the approved candidate, not by trusting the script exit code or its own success line.
- Pass this rule into every delegated deploy brief. A worker told to deploy a named candidate must be told to read the deploy tool source first and never to probe it with a help flag.

## Recover from a probe that executed

- Stop the run at once when an inspection probe turns out to have executed, and do not continue into the approved sequence on the same authorization. The state the approval assumed no longer holds.
- Roll back to the captured prior production state and verify the rollback by read back, then report what was uploaded, what production ran in between, whether anything else was triggered, and what the read back now proves.
- Ask for re-confirmation before restarting the approved action, and record the script behavior where the next deploy lane will read it before invoking that script again.

## Alternatives for better results

- Prefer a deploy route that takes the candidate as an explicit argument and prints a plan naming the payload hash and target before writing. When the only route uploads a local tree implicitly, pin and hash that tree first and treat the hash as the candidate.
- Add argument handling and a genuine dry run to a script that executes on any invocation, as its own reviewed change, instead of relying on every future operator remembering the trap.
