# Changelog

All notable changes to this project are recorded in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Planning documents imported from the workspace planning folder: architecture overview, threat model, delivery roadmap, architecture decision records 0001 to 0014, and the end-state design.
- Audit event schema (`fd.audit.v1`).
- Pipeline for pull requests and `main`, committed but gated behind the `FD_CI_ENABLED` repository variable.
- Audit ledger: hash-chained, tamper-evident event storage.
- Safe LDAP filter and distinguished name (DN) handling.
- Flights and intents, the staged-change and drift model.
- Server skeleton.
- Compliance requirements matrix for audit logging across ten frameworks, and audit schema revision 3.
- `fdirctl audit verify`, with OCSF, CEF and LEEF encoders for SIEM delivery.
- Shared correlation ID and traceparent rule (`internal/correlation`).
- Retention profiles for audit events.
- Repository policy and governance files: license, notice, contribution, security, conduct, support, agent rules, issue and pull request templates, and REUSE annotations.

### Security

- Fixed every finding from independent security review round 1 (see `docs/reviews/2026-11-22-security-review-round-1.md`): audit verification now fails by default on unsigned tails, the ledger hashes exactly the bytes it writes, secrets are blocked from audit events and logs, resumed flight promotions are re-authorized, concurrent flight runs are excluded by leases, drift covers forbid rules, DN comparison is canonical with strict fail-closed checks, secret files are opened without following symlinks, and `/version` no longer discloses build details.
- Fixed the findings from security review rounds 2 and 3 (see `docs/reviews/`). A hold no longer turns off automatic flight rollback. Log redaction runs before percent decoding, so encoded secrets stay hidden. Audit events now escape unsafe characters and redact secrets instead of being refused (audit schema principle 7), and `privacy.redactions` and `privacy.escapes` are checked against the content. Strict DN checks look only at the parts they compare. Executors receive a fencing token, and the tools-directory check runs under a clean `PATH`.

### Fixed

- Flight runners fence every write by their claim. A claim is a random token plus the lease epoch. Every runner-owned change goes through one path that checks the claim on every retry and at the commit. A stale claim can neither renew nor release a newer lease. The terminal promotion re-checks gate freshness at the commit. A transition whose event was published but never committed is retracted with the new `flight.transition.aborted` event.
- The flight store makes the final decision on every runner write (review finding FD-PR1-R5-01). `Store.Save` now takes a `Precondition`: the claim's token and epoch, plus an optional deadline. The store evaluates it atomically with the revision check, using the time at its own commit point. Before, the runner checked the claim and freshness and then called `Save`, so time spent inside `Save` (waiting on the store lock, a slow write) went unchecked. A promotion could commit on expired samples, or a rollback after its lease expired. A refused save writes nothing and returns `ErrLeaseLost` or `ErrNotEligible`, and the rollback marker or started promotion stays for the next run. Releasing a lease is fenced the same way. The `Precondition` documentation says how a durable store must evaluate it: inside the transaction, against its own authoritative clock, with an explicit skew margin.
- A flight transition's audit event no longer claims that the move happened before it was committed (review finding FD-PR1-R5-02). Each transition now has an attempt ID that is the same on every try. The event published before the commit is an attempt, which `flightaudit` maps to Pending. Success comes only from the new `flight.transition.completed` event, which is published after the commit from a pending marker saved in the same write. If its delivery fails, the next leased operation on the flight, by any runner, delivers it. An attempt that was not committed is always retracted with `flight.transition.aborted`, even when its own delivery failed or timed out and may still have been recorded. All three events carry the attempt ID as `correlation.request_id`. `TestRunnerInvariantsUnderFaults` now covers store delays before the lock, events sealed with no acknowledgement, and the per-attempt audit invariant.
- Flight safety holds under arbitrary failures. The rollback set only grows; the lease sets the budget for audit and metrics waits, which renew it; audit delivery reserves a slot before it starts (cap 32); every Resume branch reports the outcome from persisted state; and a failed save no longer extends the lease budget. `TestRunnerInvariantsUnderFaults` checks eight safety invariants under seeded random faults.
- The audit ledger delivers checkpoint callbacks strictly in sequence order. A checkpoint was queued after the ledger lock was released, so two concurrent writers could deliver checkpoint 2 before checkpoint 1.
- The OCSF export misclassified events (review finding FD-PR1-03, see `docs/reviews/2026-11-26-chatgpt-review-pr1.md`). Group Management create and delete were reversed, and nine activity numbers disagreed with OCSF 1.3.0: `user.disable` (now 5), `user.delete` (6), `user.password.reset` (4), `user.password.set` and `user.password.change` (3), `user.mfa.enroll` (10), `user.mfa.remove` (11), `group.create` (6) and `group.delete` (5). The export now adds every object OCSF 1.3.0 requires for the class (`user`, `group`, `privileges`, `service`, `app`, `api`, `src_endpoint`), emits only attributes the class defines, and puts Faithful Directory data with no OCSF field under `unmapped.fd` instead of a top-level `fd`. `group.member.add` and `group.member.remove` now require a group target. Records already sealed under the old mapping are not rewritten: they still verify, `ValidateSealed` still accepts them, and the export re-projects them from their action. Mapping tests now compare against a fixture extracted from the upstream schema (tag `1.3.0`), not against the catalog. See audit schema revision 7 and ADR 0009.

- OCSF Group Management export no longer puts the operator in `user` (review finding FD-PR1-R2-05). `user` is now only the member that was added or removed. A non-user member, a missing member or a missing group target keeps class 3006 and its correct activity, leaves the missing object out, and is marked `unmapped.fd_projection.ocsf_conformance: "partial"` with reasons. The operator is preserved under `unmapped.fd.actor` for classes with no OCSF actor attribute, in both profiles. The group-target rule for `group.member.*` now applies to new events only, so signed user-only membership records stay valid under `ValidateSealed`. The legacy sample gained two such records. See audit schema revision 7 and ADR 0009.

- OCSF `user` is now the subject of the event for Account Change, Authentication, Authorize Session and User Access Management, never just whoever acted. The actor stands in only for sign-in, sign-out, step-up, failed sign-in, break-glass and requesting access for oneself. For decisions, expiries, grants, reviews and session revocation without a user target, `user` is left out and the export is marked `unmapped.fd_projection.ocsf_conformance: "partial"` (reasons `subject_not_a_user`, `no_subject_user`, `no_privileges`). The per-action table is in audit schema revision 7, section 6.1.

### Changed

- Cleanup from the first full pipeline run: Windows-portable server tests (signal test moved to a Unix-only file), lint findings fixed across the core packages, REUSE annotations for `go.mod` and the Cedar golden files, Markdown code-fence languages, Vale wording and vocabulary fixes, and CI now also runs on pushes to `integration/**`.
- `scripts/check.sh` reports a stage that skipped its tool or network host as `SKIP`, never `PASS`.
- Audit schema revision 6 defines the `privacy.escapes` kinds. `secrets.trusted_dirs` allows symlinked secret and key files, as Kubernetes and certbot create them, inside trusted directories.
- `--check-config` now applies the same `secrets.trusted_dirs` policy as start-up, through one shared helper (`server.NewConfigCertReloader`). Before, it rejected a symlinked TLS key in a trusted Kubernetes or certbot mount that start-up accepted (review finding FD-PR1-04).
- End-state preview: a person without the Evidence workspace (employee, approver, help desk) now opens a scoped trace of their own request on the Requests page, with its correlation ID and steps. The trace link no longer points at a page their role cannot open.
