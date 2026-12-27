# HHOP Skill Library

Reusable skills for HHOP participants, kept in this repository so any
organization running the protocol can adopt them at a pinned revision.

## How skills get here

- A skill enters the library only with the human owner's approval.
- Provenance is recorded in the skill itself: source, author, license
  and the date of extraction or authorship.
- Extraction over wholesale adoption: outside skills are mined for what
  fits, paraphrased, and adapted, never installed or vendored as-is.
  Local overrides and rejected rules are recorded in the skill, so the
  next adopter sees the judgment, not just the rules.
- Fleet-authored skills are generalized before they enter: local paths,
  seat names, account details and tool wiring stay with the adopting
  organization. The lessons travel; the wiring does not.
- A skill in this library is guidance, not authority. The protocol in
  the root SKILL.md and the owner's approvals still govern.

## Skills

| Skill | Purpose |
| --- | --- |
| [deslop-design-gates](deslop-design-gates/SKILL.md) | Remove AI slop from user interfaces: hard fails, text, less-UI, layout, behaviour and consistency checks, plus a delete-more process rule. Extracted from deslop-ui by Grant Evans (MIT). |
| [design-gates](design-gates/SKILL.md) | The pre-ship gate checklist for new pages: pre-emit critique, hard fails, reflex checks with recorded waivers, finish pass, fresh-eyes review. Extracted from Hallmark (MIT) with the deslop checks folded in. |
| [coding-agent-operations](coding-agent-operations/SKILL.md) | Run a coding agent as the implementation arm: probe before promising, task design and injection, the review loop, adversarial single-reviewer personas, and liveness discipline. Fleet-authored. |
| [deploy-script-inspection](deploy-script-inspection/SKILL.md) | Read a deploy script's source before any invocation, census the payload against the approved set, and recover when a probe executes. Fleet-authored. |
| [shared-quota-budgeting](shared-quota-budgeting/SKILL.md) | Budget shared connector and free-tier quota across watches, bulk operations and project work, across every cap dimension. Fleet-authored. |
| [recipient-identity-verification](recipient-identity-verification/SKILL.md) | Verify a contact channel belongs to the intended recipient before sending, and audit every address line of the send packet. Fleet-authored. |
| [safety-flag-reporting](safety-flag-reporting/SKILL.md) | Report a runtime safety flag on fetched content in one recognizable line with one owner action, or stay silent when it clears on re-read. Fleet-authored. |
| [irreversible-financial-moves](irreversible-financial-moves/SKILL.md) | Establish classification, basis and the governing rule before an irreversible financial move; keep inquiry separate from authorization. Fleet-authored. |
