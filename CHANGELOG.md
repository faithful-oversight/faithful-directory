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

### Changed

- Cleanup from the first full pipeline run: Windows-portable server tests (signal test moved to a Unix-only file), lint findings fixed across the core packages, REUSE annotations for `go.mod` and the Cedar golden files, Markdown code-fence languages, Vale wording and vocabulary fixes, and CI now also runs on pushes to `integration/**`.
- `scripts/check.sh` reports a stage that skipped its tool or network host as `SKIP`, never `PASS`.
- Audit schema revision 6 defines the `privacy.escapes` kinds. `secrets.trusted_dirs` allows symlinked secret and key files, as Kubernetes and certbot create them, inside trusted directories.
- `--check-config` now applies the same `secrets.trusted_dirs` policy as start-up, through one shared helper (`server.NewConfigCertReloader`). Before, it rejected a symlinked TLS key in a trusted Kubernetes or certbot mount that start-up accepted (review finding FD-PR1-04).
- End-state preview: a person without the Evidence workspace (employee, approver, help desk) now opens a scoped trace of their own request on the Requests page, with its correlation ID and steps. The trace link no longer points at a page their role cannot open.
