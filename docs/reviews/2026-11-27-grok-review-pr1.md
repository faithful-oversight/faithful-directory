# Grok review of PR #1: Claude's assessment

- **Review:** workspace `documents/product/faithful-directory/2026-11-27-grok-pr1-review.md`, merged as workspace PR #118. This is Grok's first independent pass, at head `666d5dbbffe882b0cd18564f4ee1a45c07a4ddf3`.
- **Grok's verdict:** not a hold. Grok found no Critical or High issues and four findings in total.
- **Assessment:** Claude checked each finding in the code at the same head and accepted all four. Grok's IDs use `G<round>`, so they cannot collide with ChatGPT's `R<round>` IDs.

## Findings

| Finding | Severity | Assessment | Disposition | Fix commit | Proving test |
|---|---|---|---|---|---|
| FD-PR1-G1-01: the running server treats a log line as a durable audit record | Medium | **Agree.** `cmd/faithful-directory/run.go` wires `server.LogAuditSink`. Its `Record` always returns nil, so the `Serve` startup gate that relies on the durability contract can never fire. | Fixed: `DurableAuditSink` and `IsDurable` make durability explicit, and `LogAuditSink` reports that it is not durable. `server.New` refuses a non-durable sink unless `audit.allow_non_durable` (or `--dev-allow-log-audit`) is set. When it is set, startup logs a warning and `/readyz` reports `"audit":"non_durable"`. Wiring the real ledger into the binary stays Phase 1. | 83367fa | `TestNonDurableSinksRefusedWithoutOverride`, `TestLogAuditSinkAcceptedWithOverrideAndWarns`, `TestDurableSinkStartsNormally`, `TestRunRefusesLogAuditWithoutOverride`, `TestCheckConfigReportsAuditDurability` |
| FD-PR1-G1-02: two documents state opposite rules for the same failure | Medium | **Agree.** `audit-ledger.md` section 8, threat item 7, the `Append` comment and the package doc said "the caller must not perform the action". The flight runner, `audit-events.md` and `internal/flight/doc.go` let a safety action proceed when the sink fails. | Fixed: all four places now state one rule. Forward work fails closed. A safety action (rollback or hold) still proceeds and returns the ledger error beside its result. | fd3cc78 | Documentation; the flight invariant test already checks the behavior |
| FD-PR1-G1-03: the phase 0 plan says the logging "meets" ten frameworks | Low | **Agree.** The scope line records Filip's goal of 2026-11-22. It now keeps that goal and states plainly what phase 0 delivers: sealed-ledger primitives, draft mappings and retention calculations. Runtime assurance stays **[UNVERIFIED]**. | Fixed | fd3cc78 | Documentation |
| FD-PR1-G1-04: the LDAP comparison a caller would reach for first is the unsafe one | Low | **Agree** (plausible; no production caller yet). `DN.Equal` and `DN.Canonical` return no error, so they drop the ambiguity result. Only the `*Strict` methods fail closed. | Fixed: `Equal`, `IsDescendantOf` and `IsSelfOrDescendantOf` now return `(bool, error)` and fail closed. The lossy forms are renamed `*Loose` and `CanonicalLoose`, for display only, and the `*Strict` names are removed. | 83367fa | `TestEqualIsFailClosedAndLooseIsNot` |

## Notes

- `--check-config` reports that the audit sink is not durable and warns that `run` will refuse to start, but it still exits 0. That keeps the shipped example configuration valid. Making it fail as well is a one-line change if Filip wants it.
- **Caller-visible changes:**
  - In `ldapx`, `Equal`, `IsDescendantOf` and `IsSelfOrDescendantOf` now return `(bool, error)`.
  - `faithful-directory run` refuses to start without the development override until the ledger is wired in.
