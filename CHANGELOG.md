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

### Changed

- Cleanup from the first full pipeline run: Windows-portable server tests (signal test moved to a Unix-only file), lint findings fixed across the core packages, REUSE annotations for `go.mod` and the Cedar golden files, Markdown code-fence languages, Vale wording and vocabulary fixes, and CI now also runs on pushes to `integration/**`.
- `scripts/check.sh` reports a stage that skipped its tool or network host as `SKIP`, never `PASS`.
