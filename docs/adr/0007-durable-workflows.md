# 7. Durable workflows embedded on PostgreSQL

- Status: proposed (library choice open)
- Date: 2026-11-21

## Context

Workflows (joiner, mover, leaver, JIT elevation, access review campaigns, krbtgt two-phase rotation) must survive restarts, wait weeks for approvals or dates, and resume exactly where they stopped. Each run records the definition version it used ([architecture.md](../architecture/overview.md) section 8). The product must not require an extra cluster to run ([ADR 0004](0004-postgresql.md) keeps PostgreSQL as the only store).

## Decision

Run durable execution embedded in `faithful-directory server`, with state in PostgreSQL. Workflow definitions are versioned YAML. The same definitions can run on an external Temporal cluster for large deployments (optional backend).

The embedded engine library is not yet chosen. Evaluate in a spike:

1. DBOS Transact for Go. [UNVERIFIED] project status, maturity and license.
2. River job queue (PostgreSQL-backed) plus Faithful Directory's own workflow state machine. [UNVERIFIED] License (believed MPL-2.0; check, because MPL-2.0 is file-level copyleft and needs a decision for an Apache-2.0 product).

Spike criteria: survives crash and restart mid-step, timers of weeks, exactly-once effect through idempotency keys, behavior with multiple stateless nodes, license fit, operational footprint, and ability to run the same definitions on Temporal.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| Temporal (MIT) as the mandatory engine | Mature and capable, but it adds a cluster (server plus its own database) to run and secure. Kept as an optional external backend. |
| Hand-written scheduler with no workflow library | Most control and no dependency. Durable timers, retries and versioning are easy to get subtly wrong. Considered only as the state-machine part of option 2. |

## Consequences

- Small deployments need no extra service.
- Workflow definitions must stay engine-neutral so the Temporal backend is possible. This needs a thin internal interface between the definition runner and the engine, and conformance tests that run the same workflows on both. [architecture.md](../architecture/overview.md) section 8 promises this; the interface is real work.
- Whichever library is chosen becomes a long-lived dependency holding business state. Its schema upgrades interact with expand/contract migrations ([ADR 0004](0004-postgresql.md)).
- Workflow steps that change directories go through the change engine, not around it.

## Open

- Library choice (spike above). Accept this record only after the spike reports.
- Whether the Temporal backend is in 1.0 or deferred.
