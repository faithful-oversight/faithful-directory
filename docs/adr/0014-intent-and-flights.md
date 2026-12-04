# 14. Intent and Flights as core concepts

- Status: accepted (Filip, 2026-11-22)
- Date: 2026-11-22

## Context

Four assistants produced concepts for the same prompt ([multi-model review](../design/multi-model-review.md)). Grok's concept introduced two ideas that the others lacked: policy as readable, versioned statements that the product checks the directory against ("intent"), and one staged-change pattern for every kind of change ("flight"). Filip accepted both on 2026-11-22 (decision F1).

## Decision

**Intent.** Policy is authored as numbered, versioned, plain-English intents (`INT-014`), each with an owner, a list of concrete effects, and the Cedar policies and directory checks it compiles to ([ADR 0005](0005-cedar-authorization.md)). Editing an intent creates a new version through review. The posture engine continuously compares live directory state with every intent; a disagreement is **drift**, shown on the intent and as a finding, with a proposed fix. Every authorization decision and event records the intent ID and version that allowed it.

**Flight.** Every change set (architecture section 5) executes as a flight with the stages Draft → Canary → Observe → Promoted, or Rolled back. Each flight has gates (health signals with limits), a watch window, and a stored way back. The same model covers directory edits, posture fixes, certificate renewals ([ADR 0011](0011-distribution-and-updates.md) section on certificates) and Faithful Directory's own releases. Low-risk single-object changes run as a one-step flight: execute, read back, record.

"Change set" remains the name of the data record; "flight" is its staged execution and the name used in the UI.

## Alternatives considered

| Option | Why not |
|---|---|
| Cedar policies edited directly | Accurate but unreadable for approvers, auditors and leadership; no place for owner, purpose and drift |
| Separate screens and engines for directory changes, updates and certificates | Three mental models and three rollback implementations |

## Consequences

- An intent compiler and a drift checker join the policy and posture engines; intents need a schema and tests that each one compiles to the expected Cedar.
- The change engine, staged posture fixes and the update supervisor share one flight state machine and gate framework.
- UI and API expose intents and flights as first-class objects ([end-state spec](../design/end-state-spec.md)).

## Open

- How much of an intent's sentence is free text versus generated from structured fields (likely: structured fields, generated sentence, editable wording reviewed with the policy).
- Gate library and default limits per change kind.
