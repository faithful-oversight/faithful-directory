# Limitations

Faithful Directory is at Phase 0. This page lists what it cannot do yet, so nobody relies on it for more than it provides. Each Phase 1 gate below must be closed before the product manages a real directory.

## Status and testing

- Phase 0 is a foundation, not a product. Nothing is released or supported, and no version has been tagged.
- Every test uses synthetic data. Nothing has run against a real Active Directory, Entra ID or Okta tenant.
- The flight runner is tested with a seeded multi-runner fault model (`TestRunnerInvariantsUnderFaults`) and the audit ledger with fuzzing and crash-recovery tests. These test the code against a model of its stores, not against PostgreSQL or a real directory.
- Pull requests are tested on Linux. macOS is tested once per release. Portable Go tests run on Windows on pushes and manual runs, not on pull requests. The Windows agent (`fdir-agent`) does not exist yet.

## What Phase 0 does not do

- **It does not connect to any directory.** `internal/ldapx` builds and compares LDAP filters and distinguished names; it has no LDAP client.
- **It does not change anything.** Flights and intents model staged changes, rollback and drift, but no executor applies a change to a directory.
- **The server is a skeleton.** It serves `/healthz`, `/readyz` and `/version`. Every `/api/v1` path returns a placeholder. It has no web UI, sign-in or authorization (Cedar, ADR 0005, is a Phase 1 spike).
- **Stores are in memory or a local file.** The flight store is in memory. The audit ledger has an in-memory store and a single-file store. No PostgreSQL store exists yet.

## Phase 1 gates

These are known limits of the Phase 0 code. Each one blocks production use until it is closed.

| Gate | Limit today | Source |
|---|---|---|
| Durable audit sink | The binary does not yet write its own audit events to the ledger. Without a durable sink it refuses to start unless `audit.allow_non_durable` (or `--dev-allow-log-audit`) is set, and then it warns on stderr. | ChatGPT R6, `CHECKPOINT.md` |
| Fencing at the executor | Every runner write is fenced by owner token and epoch, but no executor exists to honor `FencingToken` when it writes to a directory. | ADR 0014 |
| Preconditions in the transaction | The in-memory flight store evaluates `Precondition` atomically under its lock. A durable store must evaluate it inside the same database transaction as the write. | ADR 0014 |
| Single writer on non-Unix platforms | On Unix, the single-file store takes an exclusive lock and refuses a file with loose permissions, another owner, a symlink or a second hard link. On other platforms it takes no inter-process lock, does not sync the directory, and applies none of those checks (`internal/audit/lock_other.go`, `lock_unix.go`), so the operator must guarantee a single writer. | Code review |
| One writer per ledger | The ledger keeps its sequence and chain tip in memory, so one ledger must have exactly one writer. The overview's several stateless server nodes need a design decision first: a single writer, one chain per node, or a conditional append in the database. | Grok G3a-02 |
| Trusted head required | `RequireTrustedHead` is off by default. The production entry point must require a trusted head stored off the host, or an attacker who can rewrite the ledger file can also rewrite its head. | Grok G3s-06 |
| Accent and digit folding | Comparisons of names that differ in non-ASCII characters fail closed with `ErrAmbiguousComparison`, because how a domain controller folds accents and digits has not been tested. Such names cannot be compared until a domain-controller test settles it. | ChatGPT R4-1, R5-6 |
| Deferred findings | R3-18 and R3-19 (Info) from security review round 3. | [Round 3 review](reviews/2026-11-24-security-review-round-3.md) |

## Audit and evidence

- The ledger is tamper-evident, not tamper-proof. An attacker who holds the signing key can rewrite history after the last checkpoint stored off the host (threat model T2).
- The OCSF output is partly conformant to OCSF 1.3.0. Fields without an OCSF home go under `unmapped.fd`, and the output marks its conformance as partial. See [audit events](architecture/audit-events.md).
- Retention and legal hold are calculated, not enforced. `internal/audit` works out when an event may be purged and whether a hold applies, but no purge or archive job and no legal-hold workflow exists.
- Every control identifier in `internal/audit/compliance_controls.go` is marked unverified (`Verified: false`) until a person checks it against the official framework text.
- The [compliance requirements matrix](compliance/audit-logging-requirements.md) maps audit logging to ten frameworks. It is a readiness aid, not an attestation, and Faithful Oversight is not a C3PAO or a PCI QSA.

## Out of scope

Faithful Directory is designed not to:

- Decide whether access is authorized on its own. Authorization comes from policy that the operator writes and approves.
- Hold Tier 0 rights in a default deployment (architecture section 10.1).
- Send directory data to a hosted AI model unless the operator turns that on (ADR 0013, which is still proposed).
