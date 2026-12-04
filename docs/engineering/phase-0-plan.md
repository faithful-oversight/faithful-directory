# Phase 0 plan and team contracts

- Status: started 2026-11-22. Phase 0 was merged into `integration/v1` on 2026-12-03 (PR #1). Progress is tracked in [CHECKPOINT.md](../../CHECKPOINT.md).
- Scope (Filip, 2026-11-22): start thorough code development in this private repository; build an extremely robust pull request and `main` pipeline that was committed switched off, because private Actions minutes were used up and the repository is not public (CI has been on since 2026-12-03); verbose audit logging designed to meet the baseline of the ten most common compliance frameworks (Filip's goal). **What phase 0 delivers toward that goal** is sealed-ledger primitives, draft control mappings and retention calculations (`internal/audit/compliance_controls.go`, where every control is marked unverified). Whether the controls are met at run time is **[UNVERIFIED]**. That needs four things: the ledger wired into the server independently of the log level, checkpoint anchors that leave the host, SIEM delivery with retry, and retention and legal hold that are enforced rather than calculated.

## Team

| Workstream | Owner | Model and effort | Output |
|---|---|---|---|
| Architecture, contracts, integration, final review dispositions | Main session | Highest-capability model | This plan, [audit-events.md](../architecture/audit-events.md), merges |
| Compliance research | Research agent | Mid-tier, medium effort | [audit-logging-requirements.md](../compliance/audit-logging-requirements.md) |
| Pipeline and checks | Pipeline agent | Mid-tier, high effort | `.github/`, `scripts/`, tool configs |
| Audit events and ledger | Audit agent | Mid-tier, high effort | `internal/audit`, `cmd/fdirctl` |
| Safe LDAP filters and DNs | LDAP agent | Mid-tier, medium effort | `internal/ldapx` |
| Flights and intents | Flight agent | Mid-tier, medium effort | `internal/flight`, `internal/intent` |
| Server skeleton | Server agent | Mid-tier, medium effort | `cmd/faithful-directory`, `internal/server`, `internal/config`, `internal/logging` |
| Docs and governance files | Docs agent | Low-cost tier | `docs/` migration, repository policy files |
| Independent security review | Review agent that wrote none of the code | Highest-capability model, high effort | Findings list; dispositions recorded in the PR |

## Contracts every workstream follows

- **Module:** `github.com/faithful-oversight/faithful-directory`, Go 1.24.
- **Standard library only in phase 0.** No third-party Go modules until an ADR adds one; this keeps the supply chain empty while the core is written. Test helpers are written in-repo.
- **Layout:** `cmd/<binary>/main.go` stays thin; logic lives in `internal/<package>`. No `pkg/` until there is a public API.
- **Headers:** every source file starts with
  `// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC` and `// SPDX-License-Identifier: Apache-2.0`.
- **Package docs:** each package has a `doc.go` explaining purpose, invariants and threat-relevant behavior.
- **Errors:** wrap with `%w`; sentinel errors exported where callers branch on them; no `panic` outside `main` init; no ignored errors.
- **Context:** functions that do I/O or may block take `context.Context` first.
- **Logging:** `log/slog` only, through `internal/logging`, which redacts secrets. Never log secrets, tokens, passwords, or full request bodies.
- **Audit:** every state-changing operation emits an `internal/audit` event as specified in [audit-events.md](../architecture/audit-events.md).
- **Tests:** table-driven, `t.Parallel()` where safe, run with `-race -shuffle=on`. Native Go fuzz tests for every parser and every function that handles untrusted input. Coverage: 90% statement coverage per package, 95% for `internal/audit`, `internal/ldapx`, `internal/logging` and the server's security middleware ([ADR 0012](../adr/0012-go-engineering-baseline.md)).
- **Determinism:** no wall-clock or randomness inside logic without an injectable clock or reader, so tests are reproducible.
- **Ownership:** each workstream edits only its own paths. Shared files (`go.mod`, root docs, `CHECKPOINT.md`) are edited by the main session.

## Pipeline principles

- Every check runs through `scripts/check.sh <stage>`, so a developer, an agent, and CI run the same thing.
- Workflows are committed but gated: every job runs only when the repository variable `FD_CI_ENABLED` is `true`. Skipped jobs use no runner minutes. The variable has been `true` since 2026-12-03. Filip can also turn off Actions for the repository in its settings until he is ready.
- Pull request pipeline: everything that can block a bad change. `main` pipeline: the same plus longer fuzzing, release-style build evidence and scheduled deep checks.
- Actions are limited to GitHub-owned actions, pinned to full commit SHAs; third-party tools are downloaded from their release pages and verified by checksum in `scripts/install_*.sh`.

## Pause and resume

Each workstream commits only through the main session, in small steps. Before a session ends, the main session pushes the branch and updates `CHECKPOINT.md` with what is done, what is next and anything half-done.
