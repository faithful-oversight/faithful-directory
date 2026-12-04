# 6. Identity graph in PostgreSQL

- Status: proposed
- Date: 2026-11-21

## Context

Faithful Directory answers "who can reach X" and blast-radius questions over nested group membership, ACL-derived rights, delegation, AD CS enrollment rights and cloud role assignments ([architecture.md](../architecture/overview.md) section 3). These are reachability queries over a graph of up to the 1.0 sizing target of 250,000 identities (a target still to be validated by load tests).

## Decision

Store objects and relationships as node and edge tables in PostgreSQL ([ADR 0004](0004-postgresql.md)) and answer graph queries with recursive CTEs. Do not run a separate graph database.

- Edges carry type, source connector, last-seen time and confidence.
- Attribute history is stored as versions, so queries can run as of a past time.
- Query cost is bounded by depth limits and cycle detection in every recursive query.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| Neo4j | Purpose-built graph engine. Community edition is GPLv3 (license friction with an Apache-2.0 product), and it is one more component to install, secure, back up and update. |
| Apache AGE (PostgreSQL extension) | Keeps one database, adds openCypher. It is an extension that must be present in every PostgreSQL, including customers' managed services, which often cannot install it. [UNVERIFIED] current managed-service support. |

## Consequences

- One data store, one backup, one HA design.
- Deep or wide traversals can be slow in SQL. Indexes on edge tables, depth limits and materialized reachability for hot paths are the mitigations.
- Queries are SQL, so the team and contributors need no graph query language.
- Tier computation (membership reaching Domain Admins or DCs) is a graph query and is on a security-critical path; it needs tests against known graphs.

## Open

Revisit this decision if blast-radius queries exceed latency targets in load tests. Latency targets are not yet set; they must be defined before the load tests so the revisit condition is testable. A revisit would be a new record that supersedes this one.
