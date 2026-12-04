# 4. PostgreSQL as the only database

- Status: proposed
- Date: 2026-11-21

## Context

Faithful Directory stores the identity graph snapshot, change sets, workflow state, findings, the audit ledger and configuration. The server is stateless and scales out; leader-only jobs need a coordination primitive ([architecture.md](../architecture/overview.md) sections 2 and 11.4). The product must run as a binary, container, Helm release and appliance.

## Decision

Use PostgreSQL as the only supported database, in every form of the product.

- Appliance and Helm: PostgreSQL is bundled (CloudNativePG on Kubernetes; bundled failover on the appliance).
- Binary and container: the customer supplies PostgreSQL, including managed services.
- Leader-only jobs use PostgreSQL advisory locks.
- Schema migrations use expand and contract: a release only adds compatible schema, and destructive steps run one release later. Version N-1 runs on version N's schema, so rollback never needs a schema rollback ([ADR 0011](0011-distribution-and-updates.md)).

The minimum supported PostgreSQL version is not yet chosen.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| SQLite | Easier single-node install. Two databases double the test matrix, and SQLite offers no high availability for the multi-node design. |
| MySQL / MariaDB | No advantage over PostgreSQL for this design. Recursive queries and advisory locks are used heavily, and PostgreSQL's are well suited. |

## Consequences

- One database dialect to test, secure and document.
- A small evaluation install still needs PostgreSQL. The container and appliance forms hide this by bundling it.
- Several other decisions lean on PostgreSQL: the graph ([ADR 0006](0006-graph-in-postgres.md)) and durable workflows ([ADR 0007](0007-durable-workflows.md)). Replacing PostgreSQL later would mean replacing those too.
- Expand/contract migrations constrain schema changes and add one-release delays to cleanups. Migration tests must cover N-1 binary on N schema.
- Backups (age-encrypted logical backups, scheduled restore tests) are built on PostgreSQL tooling.

## Open

- Minimum PostgreSQL version, and whether row-level security is used for audience separation.
