# 5. Cedar for authorization

- Status: proposed
- Date: 2026-11-21

## Context

Every request to Faithful Directory is `principal, action, resource, context`. Context includes ticket ID, verification proof, object tier, change size and time. Defaults must express rules such as: help desk cannot touch Tier 0 or Tier 1, bulk changes need a second approver, nobody approves their own request ([architecture.md](../architecture/overview.md) section 4). Policies must be analyzable and reviewable by security staff who are not programmers.

## Decision

Use Cedar as the policy language, through `cedar-go` (Apache-2.0). Ship the defaults as a policy pack. The change engine evaluates Cedar on every change set ([architecture.md](../architecture/overview.md) section 5). The server returns the permitted actions to the UI.

Attribute-based role rules for birthright access are expressed in Cedar or in a rule table that compiles to it.

## Alternatives considered

| Option | Why not chosen |
|---|---|
| OPA / Rego | More general. Harder to analyze, and policy authors find Rego hard to read and write. |
| Hand-written RBAC | Simple, but it cannot express attribute conditions such as tier, ticket and change size. |

## Consequences

- Policies are data in a readable language, versioned and exportable to Git (configuration as code).
- Faithful Directory depends on a Go implementation of a language whose reference implementation is Rust. Behavior differences would be security bugs.
- Policy authors need to learn Cedar. Faithful Directory should ship examples and a policy tester.
- The authz package is security-critical and has the higher coverage target in [ADR 0012](0012-go-engineering-baseline.md).
- Tier labels and verification proofs must be computed by trusted server code, never taken from client input, because policy decisions depend on them.

## Open

- [UNVERIFIED] `cedar-go` feature parity with the Rust Cedar implementation must be checked in a spike. The spike covers the language features Faithful Directory's default pack uses, policy validation against a schema, and differential testing of decisions against the Rust implementation on the same policies and requests.
- If the spike finds gaps that matter, options are to contribute upstream, restrict Faithful Directory policies to the supported subset, or reconsider this record.
