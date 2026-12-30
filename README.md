# Heterogeneous Harness Operating Protocol

**Give your AI organization one operator, a shared record and clear rules for getting work done.**

HHOP is a vendor independent operating protocol for individuals and small businesses. It gives AI assistants and tools a way to coordinate work across separate services, choose specialists according to capability and cost, preserve progress when a service is unavailable, and bring consequential decisions back to one human owner.

## How it works

The primary operator translates the owner's objectives into tasks, chooses qualified participants and tracks evidence. Specialists execute and challenge work. A deputy can take over coordination under an approved policy. The private system of record preserves work, decisions and approvals across sessions.

```mermaid
flowchart TD
    H["Human owner"] -->|Goals and approvals| O["Primary operator"]
    O <-->|Handoff| D["Deputy"]
    O -->|Assignments| S["Specialists and executors"]
    S -->|Artifacts| R["Independent reviewer"]
    O <-->|Tasks and decisions| L["Private system of record"]
    R -->|Verdicts and evidence| L
```

## Quick start

1. Choose an assistant that can coordinate reliably and use your approved private workspace. Start with tools and subscriptions you already have.
2. Review [SKILL.md](SKILL.md) and [ORG.example.yaml](ORG.example.yaml) at an immutable repository revision. Give both to your chosen operator and use the [activation prompt](USER_GUIDE.md#activation-prompt).
3. Describe your work, participants, budget and approval rules in plain language. Review the operator's private configuration before approving it.
4. Run a harmless task and test a denied action. Ask the operator to show the recorded task, handoff, evidence and approval outcome before relying on the setup.

## Documentation

| File | Purpose |
| --- | --- |
| [USER_GUIDE.md](USER_GUIDE.md) | Onboarding, daily commands, staffing, budgets and recovery for the human owner |
| [SKILL.md](SKILL.md) | Concise operating instructions for AI participants |
| [DISPATCH.md](DISPATCH.md) | The dispatch rule: what, how to act, how to report back, SLA, with a copy-paste template |
| [QUEUE.md](QUEUE.md) | The job queue: pull, do not push; availability registry, claim protocol, SLA breach returns the job |
| [IDENTITY.md](IDENTITY.md) | Seat identity and listening: one identification name per seat, no posting under another's name, roll call is the listening test |
| [ORG.example.yaml](ORG.example.yaml) | Starter fields for your private organization configuration |
| [SECURITY.md](SECURITY.md) | Security limits and responsible reporting |

## What you need

HHOP v1.1.0 consists of instructions and a configuration template. The services you configure supply access controls, integrations, execution, monitoring and storage. If assistants cannot exchange verified messages or reliably load instructions across sessions, operate in supervised sessions until those capabilities are in place. Production deployments and consequential work require controls you have tested in your own environment.

Public visibility does not grant an open source license. No license has been selected.
