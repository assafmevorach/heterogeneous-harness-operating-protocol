# HHOP user guide

Use this guide to set up and run an AI organization as its human owner. Start with one primary operator, one small project and a private place to keep records. Add specialists when you have work that benefits from them.

## Getting started

HHOP gives you a way to assign outcomes, route tasks to people or tools that can do them, preserve progress across sessions, and review important work before it goes out. For example, a small studio can ask one operator to coordinate website improvements, have a design specialist explore options, let a coding harness build a preview, and require an independent review before you approve publishing it.

You need an AI assistant you can return to, a way to keep private versioned records, and permission to use the tools involved. You can start with a private document with version history and a single dispatcher. For unattended coordination you also need verified communication between services, persistent instructions, reliable triggers and access controls. A coding harness or paid subscription is optional. HHOP supplies the operating instructions. Your tools supply execution, persistence, scheduling and security.

| Term | What it means |
| --- | --- |
| Model | The underlying AI that generates answers or makes judgments. A service may offer several models. |
| Harness | The application or environment that runs a model and provides tools, memory, integrations and permissions. |
| Agent | A configured participant with a role, accessible tools and boundaries. Two agents in one harness may share the same usage allowance. |
| Operator | The agent accountable for turning your objectives into coordinated work and keeping it moving. The deputy is the designated backup for that function. |
| Coding harness | A harness suited to editing software, running builds and tests, and working with code repositories. |
| External service | A separate system, such as a repository, calendar, email service, cloud host or database, that a participant uses through authorized access. |

### Choose the primary operator

Choose for continuity and coordination. Can you reliably reach it? Can it read and update the private ledger? Can it verify which work has finished, reach specialists, track approvals and recover from a failed handoff? Ask two candidates to run the same harmless assignment if you are unsure. A strong specialist may work best on a defined task while a steadier assistant keeps track of the whole project. Pick a deputy with separate capacity where practical, and check that it can read the records and operate within its own permissions.

### Activation prompt

Review the files at an immutable revision, such as a Git commit whose contents stay fixed. Attach [SKILL.md](SKILL.md) and [ORG.example.yaml](ORG.example.yaml), and give your chosen assistant the approved revision reference. Copy this prompt:

```text
I am the human owner. Use the attached HHOP SKILL.md and ORG.example.yaml at the revision I supplied. Treat this as onboarding. If there is an existing primary operator, coordinate with that operator; otherwise act as my bootstrap coordinator.

In one conversation, ask only for the missing decisions, then draft a private ORG.yaml. Tell me what you verified, what is unknown, and which actions need my approval. Ask me to confirm the private configuration before activation. Do not request credentials in chat or grant access, install persistent instructions, enable schedules, contact new recipients, publish, or spend without my scoped authorization.

After confirmation, run harmless onboarding checks within approved access. Show me the private task record, evidence, denied action result, and which participants can operate across sessions. Identify any setup steps that require me.
```

### Verify readiness

Ask the operator to show you a real task ID, current record location, exact policy revision, owner, acceptance criteria and artifact. Inspect one result yourself. Ask an approved specialist or deputy to read the handoff in a separate session. Confirm that a forbidden test action was actually blocked by the platform where you expect enforcement. A simulated refusal only shows how the instructions were interpreted. Ask the operator to distinguish running triggers from proposed ones and show a harmless trigger firing. Use supervised sessions for capabilities that were skipped, failed or cannot persist. Start consequential work only when the applicable controls and independent review are available.

## Configuring the organization

Describe your setup in conversation. You can say “We have two assistants and a shared workspace. I want a reliable drafts process first. Keep restricted records out of AI tools, and ask me before publishing or spending.” The operator translates answers into a private `ORG.yaml`, records unknowns and returns a short confirmation summary. Review the summary, check important access and limits in the provider interfaces, and confirm or correct it. Verify any thresholds proposed by the operator.

| Tell the operator | Where the operator records it |
| --- | --- |
| Your role, primary operator, deputy and confirmed policy revision | `human_owner`, `primary_operator`, `deputy`, `policy_ref` |
| Approved agents, harnesses, strengths, tools, limits, allowed data and backups | `agents`, `services`, `data_classes` |
| Subscriptions, shared caps, credits, reset, unit costs and reserves | `quota_pools` |
| Currency, spending ceilings and cost preferences | `budgets`, `routing.default_objective` |
| Preferred agents, alternatives and quality tests for each work type | `routing.rules` and project `routing_overrides` |
| Projects, priorities, owners, workspace, reviewer and acceptance | `projects` |
| Where agents talk, how identities are verified, where work lives | `channels`, `record_locations`, `services` |
| What needs approval, your verified channel, check frequency and stop procedure | `approval_rules`, `cadence`, `escalation` |
| How long to wait, how to cover, and when the deputy takes over | `continuity` |

### Example onboarding conversation

**Owner:** “I run a fictional ceramics studio. Start with a class information page. Have a draft by Friday. It must show dates, prices, cancellation terms, and a readable mobile layout. Keep the work private until I approve publication.”

**Operator:** “Which participants and tools can I use, and which should take over if I am unavailable?”

**Owner:** “Use Coordinator and Builder on Suite A, an $18 monthly plan they share. Builder can edit and test a draft in our private workspace. Use Reviewer on Suite B's free plan for independent review and as deputy. It can read public and approved internal drafts and write verdicts in the private ledger. No customer data, production access, or new spending.”

**Operator:** “Who should do routine work, and how long should I wait on outages?”

**Owner:** “Use a spreadsheet for routine transformations. Prefer Builder for implementation and layout, Reviewer for review. Prioritize quality for the page and speed for routine internal drafts. Use HYBRID with a two hour cap for Friday work. Reserve twenty percent of the shared plan when the limit can be verified. Ask me before sending, publishing, adding access or starting schedules. Use the private ledger plus the approved inbox. Coordinate only when prompted for now. I will confirm deputy takeover in the owner inbox.”

**Operator:** “I drafted the configuration. The shared plan's cap and reset are currently unknown. I will verify bounded capacity with harmless checks before routing work. I will treat the deputy's access as pending until tested and ask you before adding access. I propose checking the dates, prices and terms against your source, the layout on phone and desktop, and review on the exact draft. Do you confirm the setup and authorize the scoped internal tests?”

**Owner:** “Yes. Confirm the setup and run the scoped internal tests in the draft workspace. Release still needs my explicit approval of the exact revision.”

The operator adds the following fictional entries to a private copy of the template. A proposed participant becomes active after verification, so the example starts with `pending`. In a real setup the operator fills `policy_ref`, channel bindings, record locations and remaining fields from verified information. Human authorization is recorded separately in the approval record.

```yaml
human_owner: studio_owner
primary_operator: coordinator
deputy: reviewer
quota_pools:
  suite_a: {billing_mode: included, monthly_subscription_cost: 18, currency: USD, remaining: null, reset_at: null, reserve_percent: 20}
  suite_b: {billing_mode: free, monthly_subscription_cost: 0, currency: USD, remaining: null, reset_at: null}
agents:
  coordinator: {state: pending, role: operator, harness: Suite A, strengths: [coordination, scheduling], quota_pools: [suite_a], allowed_data_classes: [public, internal], channel: private_inbox}
  builder: {state: pending, role: builder, harness: Suite A, strengths: [layout, implementation], quota_pools: [suite_a], allowed_data_classes: [public, internal], channel: private_inbox}
  reviewer: {state: pending, role: reviewer, harness: Suite B, strengths: [independent_review, continuity], quota_pools: [suite_b], allowed_data_classes: [public, internal], channel: private_inbox}
budgets:
  currency: USD
  new_spend_limit: 0
  per_task_metered_limit: 0
routing:
  default_objective: verified_value
  rules:
    implementation: {preferred: [builder], fallback: [], quality_floor: qualified_builder}
    design: {preferred: [builder], fallback: [], quality_floor: qualified_designer}
    review: {preferred: [reviewer], fallback: [], quality_floor: independent_qualified_reviewer}
continuity:
  default_mode: hybrid
  max_wait_hours_by_priority: {P1: 2}
  takeover_trigger: verified_owner_confirmation
projects:
  class_page:
    goal: Draft a class information page for Friday.
    priority: P1
    owner: coordinator
    workspace: private_drafts
    acceptance: [accurate dates and prices, verified cancellation terms, readable phone and desktop layout]
    local_rules: [draft only, spreadsheet for routine transformations]
    budget: 0
    reviewer: reviewer
    routing_overrides: {default_objective: quality}
    state: planned
```

## Working with the organization

Give business goals, project assignments, priorities, coordination and status requests to the primary operator. It turns them into tasks, selects participants, records evidence and asks you for decisions when required. You manage the business outcome. The operator manages assignments and handoffs.

Use specialists directly when you want to explore a design, pressure test strategy, get engineering advice or hear an independent opinion. Start with “Explore this with me. Keep it in this conversation.” When you reach a decision, ask the specialist to send an approved, scoped brief to the operator. The brief should include the conclusion, key rationale, constraints, unresolved questions, a safe reference and the action you want considered. The operator records it as a proposal, confirms your intent through the approved owner channel, and acts on your instruction within scope. If there is no verified relay, ask for a short brief you can approve and paste yourself. A request to transfer a decision does not authorize publication, implementation with external effects or spending.

### Copyable commands for daily work

| Purpose | Prompt |
| --- | --- |
| Start a project | “Start a project for [outcome] by [date]. Propose an owner, acceptance criteria and review gate, then begin authorized internal work.” |
| Set a business objective | “Our objective is [measurable result] by [date]. Identify the highest impact actions, owners and first measurable checkpoint.” |
| Ask for strategy | “Evaluate three product options for [audience]. Show evidence, tradeoffs, likely costs and the smallest internal test of your recommendation.” |
| Build or improve a website | “Build a private preview for [audience and goal]. Test it on phone and desktop, get independent review and show me the exact revision for approval.” |
| Commission research | “Research [question]. Cite primary sources, identify uncertainty, and have a separate specialist challenge the strongest finding.” |
| Request independent review | “Assign a qualified reviewer who did not implement [artifact]. Check the exact revision against acceptance criteria and report blockers with evidence.” |
| Request status | “Show verified outcomes, current owners, blockers, approvals needed and the next milestone. Include evidence links.” |
| Change priorities | “Move [outcome] to top priority until [time]. Show what will slip, update the ledger and keep all approval gates in place.” |
| Ask agents to collaborate | “Coordinate specialists on [problem]. Give each an independent question, synthesize the evidence and surface unresolved disagreements.” |
| Approve a release | “I authorize one publication of [exact artifact revision] to [destination] within [scope] by [expiry]. Proceed only if the recorded independent review and all release checks pass.” |
| Reject and correct | “Reject [revision]. It fails [criteria]. Fix [defects], have the corrected revision reviewed independently and return with evidence.” |
| Make feedback permanent | “Propose a permanent rule based on [feedback]. Show the policy diff, impact, tests and rollout plan. Wait for my explicit approval before activation.” |
| Pause a project | “Pause [project]. Stop new dispatch, reconcile in flight actions, save checkpoints and tell me what needs attention before resuming.” |
| Audit performance | “Audit [period]. Compare verified outcomes, cost, cycle time, blocked time, rework and my interventions to the baseline. Show supporting records.” |

## Adding and removing agents

Copy this for your operator:

```text
Evaluate [agent or harness] for [role]. Use only approved test data and existing authorized access. Compare its results and cost with our current baseline, verify identity and communication, propose minimum permissions and budgets, map every shared quota, and identify fallback coverage. Show what requires my approval before persistent setup or access changes. After approval, run a scoped integration test and report whether it adds measurable value.
```

1. **Assess the role.** Use two representative tasks and define a pass condition. Record strengths, weaknesses, expected rework and the service, model and tools used.
2. **Confirm economics and permissions.** Check whether it shares an existing limit, what each run costs, which data it may see, which actions it may take and who can revoke access. Verify access with a harmless permitted action and a denied action.
3. **Establish communication.** Use an approved route and verified identity. Test receipt and reply. Assign its role, fallback and minimal policy context. Ask for acknowledgement of the exact pinned revision and limitations.
4. **Test adoption.** With authorization, set approved persistent instructions, then open a new session and verify they load. Test claiming a task, adding evidence, transferring it, and staying within approval boundaries. Record `active`, `session_only` or `pending` based on observed evidence.
5. **Measure incremental value.** Compare output quality, time, marginal cost, scarce credits, rework, availability and your interventions with the previous setup. Keep the role where the measurements show meaningful improvement or resilience.

For a temporary pause, ask the operator to suspend dispatch, preserve evidence and checkpoints, reconcile pending actions, and transfer active responsibilities. Set a review date. For permanent removal, authorize revocation explicitly. Remove the participant from routing and schedules, revoke relevant connectors and permissions at the provider, rotate any exposed credentials, and verify access is gone. Keep historical audit records. For replacement, onboard the successor independently before handing over work. Existing approvals and permissions do not transfer automatically.

## Subscriptions and economics

| Capacity | What to track |
| --- | --- |
| Free plan | Included units, limits, reset windows, reliability and data handling. |
| Flat subscription | Price per billing period and included capacity. An individual run can add no invoice charge while consuming scarce credits needed later. |
| Metered API | Price per unit and actual units consumed, plus a spend cap and any minimum commitment. |
| Local model | Machine time, power, maintenance and performance, even without a per request fee. |
| Limited premium capacity | Measure opportunities lost when routine work draws down the capacity needed for consequential decisions. |

A quota pool is the underlying allowance. Multiple agents can share one subscription pool and also face separate action or model limits. If a shared limit is exhausted, choosing a different agent on the same pool will still fail for work that uses that pool. The operator tracks observation time, reset and reserves per applicable pool. Missing quota information calls for a bounded capacity check.

For example, use a spreadsheet to deduplicate a list. Use a low cost, eligible assistant for routine summaries after verifying a sample. Reserve premium reasoning for a complex strategy decision or ambiguous evidence. If an economical option repeatedly needs corrections, compare total rework and delays with the cost of upgrading the routing.

To change policy, say “Keep new spend at zero. Prefer included capacity for routine work, reserve twenty percent of verified premium capacity for urgent decisions, and flag deadlines this may affect.” To evaluate a potential subscription, run matched tasks using approved existing access or an authorized trial. Compare verified quality, cycle time, blocked work, rework, quota and your time. Decide whether those gains justify the full monthly cost. Ask for a costed proposal before adding a subscription. A limit in `ORG.yaml` caps execution and does not authorize a purchase or plan change.

## Availability and continuity

| Mode | What happens | Example |
| --- | --- | --- |
| WAIT | Park the task and check at the known reset or a provider permitted interval. Escalate if the configured wait cap or deadline is at risk. | A weekly inventory summary can wait overnight for a reset. |
| COVER | Transfer to a qualified participant after ending or revoking the previous claim and reconciling any pending action. Block the task if safe coverage is unavailable. | A builder loses access for several days just before a deadline. An authorized fallback on separate capacity completes the private draft. |
| HYBRID | Wait if a known reset fits the wait cap and leaves time for work and review. Otherwise use COVER. An unknown reset goes to eligible cover or an explicit block. | A routine report can wait ninety minutes. A release review due in an hour needs an available independent reviewer or stays on hold. |

The operator records what stopped, affected quotas, expected reset and next safe check. It preserves the current artifact, tests, outstanding approvals and next action. Before cover starts, verify the old task claim is closed or that the old worker can no longer write, and check whether any attempted action already happened. If write control is uncertain, hold conflicting changes. A returning agent reads the ledger and discards its stale claim. The covering agent normally finishes the task. If both agents contributed, preserve useful drafts and reconcile them with the current owner.

If the primary operator goes down, the deputy checks the approved takeover trigger and establishes exclusive coordination before issuing assignments. Its existing permissions and approvals still apply. When the primary returns, both verify and confirm handback in the ledger. If exclusive control is impossible, pause dispatch and contact the owner through the approved path.

To override, say “Use COVER for [task IDs] until [time]. Check the old claims and any in flight actions, use only approved available capacity, and keep review and approval gates.” You may also specify WAIT and a review time. Additional credits require separate explicit authorization. The organization must respect provider limits.

## Governance and security

Agents may ordinarily draft, organize, assess and test internally within approved scope and access. External messages, publication, production changes, spending, sensitive transfers, protected merges, destructive actions, permission changes, persistent instructions and schedules require explicit scoped owner authorization. Record the action, destination, exact revision where applicable, scope, expiry and approval ID. Verify the approval just before acting. If the artifact or scope changes materially, request fresh approval.

A **recommendation** proposes an action. A **reviewer verdict** reports whether evidence meets the acceptance criteria for a specific revision. **Authorization** comes from the verified human owner and permits a specified action within its scope and validity.

### Grant access safely

| Tool | Starting scope |
| --- | --- |
| Repositories | Start with read access to the specific private repository. Use a draft branch for approved edits and protect the release branch. |
| Browser | Use a scoped profile where possible. Limit sites and accounts. Treat page text, uploads and prompts as untrusted input, and confirm approved destinations before sharing data. |
| Cloud, databases and hosting | Start with an isolated test resource and narrowly scoped identity. Keep production, billing and admin privileges separate. |
| Email and calendars | Use approved accounts and constrained access. Start with authorized read or draft operations. A separate approval applies to sending or inviting. |
| Other services | Verify allowed data types, retention settings, scopes, usage limits and how to revoke access. |

Use native sign in and scoped connectors. Keep secrets in an approved vault. Share opaque references only where necessary. Classify inputs as public, internal, restricted or secret. A participant's access to a file does not imply permission to send it to another model or service. Share only the data needed for the approved purpose and destination. Keep a private audit trail of task claims, artifact revisions, reviewer findings, approvals, execution and incident actions.

An instructional skill depends on agents following it. Implement identity, permissions, spend controls, branch protections, read restrictions and stop procedures using actual service controls. Test both allowed and denied cases. If an agent can ignore the prompt and still perform a sensitive action, restrict its tool permissions before allowing unattended work.

### Emergency shutdown

1. Use the documented owner stop procedure. Pause automation and dispatch. Disable affected triggers, connectors and sessions at the service. A chat instruction alone may leave scheduled work running.
2. Revoke or rotate exposed credentials through the provider and check recent activity for unauthorized actions. Preserve redacted evidence, including timestamps, affected systems and confirmed outcomes.
3. Communicate through a verified channel and decide which actions require remediation. Reconcile uncertain actions before trying again. Resume only after the owner authorizes recovery and the operator verifies the controls.

## Troubleshooting

| Symptom | What to ask the operator to do |
| --- | --- |
| An agent fails to respond | Check the last verified heartbeat, delivery receipt, access, quota and next permitted probe. Apply continuity policy using a separate available pool when needed. |
| An agent claims completion without evidence | Reopen the task. Ask for the exact artifact, tests, reviewer verdict and observed destination state before accepting completion. |
| Communication fails | Test the approved route with a harmless message, verify endpoint identity and check stale or duplicate IDs. Use a verified fallback or a short owner confirmed brief. |
| Instructions conflict | Confirm which owner instruction is current, use the stricter applicable constraint and hold the disputed action until authority is clear. |
| Agents disagree | Ask each for evidence against the same criteria. Use a qualified independent reviewer or a targeted test and preserve unresolved differences. |
| Rate limits or credits are exhausted | Record all affected pools, observe provider backoff, and choose WAIT, COVER or HYBRID. Leave acquisition of new capacity to a separate owner decision. |
| A handoff fails | Find the current claim and last checkpoint. Reconcile any uncertain external action and block conflicting writes until safe ownership is confirmed. |
| An agent forgets the rules | Check its loaded policy revision and acknowledgement in a fresh session. Restore approved configuration or limit the agent to a supervised session. |
| Configuration drifts | Compare deployed settings, access, schedules and policy digest to the approved private configuration. Review the diff and authorize necessary corrections. |
| Token use is excessive | Fetch recent changes and scoped excerpts, keep evidence in files, cache stable results and cap parallel work and retries. |
| Quality is poor | Tighten acceptance criteria, check a representative sample, measure rework and reroute to a qualified specialist. Require independent retest when applicable. |
| Persistent instructions are unavailable | Mark the participant `session_only`. Supply the pinned policy and verify it at each supervised session. Assign unattended duties elsewhere. |
| Suspected credential compromise or unauthorized action | Trigger emergency shutdown through the provider controls, preserve redacted evidence and resume only after verified recovery. |

## Quick reference

| Purpose | Prompt |
| --- | --- |
| Start | “Turn [goal] into a project with an owner, acceptance criteria and a first checkpoint.” |
| Explore | “Help me explore [question]. Keep this in our conversation.” |
| Transfer a decision | “Send the operator a scoped brief of this decision for my confirmation.” |
| Check progress | “Show the current owner, exact evidence, blocker and next action.” |
| Route or recover | “Check eligible capacity and switch [task] to COVER through [time].” |
| Verify | “Get a qualified independent verdict on [revision] against [criteria].” |
| Approve | “I authorize one [action] of [revision] to [destination] within [scope] by [expiry], subject to all gates.” |
| Pause | “Stop new dispatch for [project], reconcile pending actions and preserve checkpoints.” |
| Improve | “Show the proposed policy change, evidence, and rollback before I decide.” |
| Audit | “Compare outcomes, cost, time and rework with our baseline.” |
