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
- Repository policy and governance files: license, notice, contribution, security, conduct, support, agent rules, issue and pull request templates, and REUSE annotations.

### Changed

- Cleanup from the first full pipeline run: Windows-portable server tests (signal test moved to a Unix-only file), lint findings fixed across the core packages, REUSE annotations for `go.mod` and the Cedar golden files, Markdown code-fence languages, Vale wording and vocabulary fixes, and CI now also runs on pushes to `integration/**`.
