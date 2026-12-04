# Faithful Directory: delivery roadmap and working method

- Status (2026-12-04): **Phase 0 is on `main` and the repository is public** (2026-12-04), and CI is on. Phases 1 to 8 are still planned, and their order is a proposal for Filip. Nothing is released, and `main` holds only the initial commit while development continues on `integration/v1`. See [limitations](limitations.md) for what Phase 0 does not do.
- Goal (Filip, 2026-11-21): a full, polished product from the start, covering AD plus Okta, Entra ID, and other sensible connectors.

"Polished from the start" is met by making each release complete for what it covers (docs, tests, threat model, signed release) rather than by shipping everything at once. Read-only capability comes first, because it is useful on day one and cannot damage a directory.

## Phases

| Phase | Release | Scope | Exit criteria |
|---|---|---|---|
| 0. Foundation | — | Repo `faithful-oversight/faithful-directory`; Go scaffold flavor (ADR 0012); CI, release and supply chain pipeline; docs site; spikes for ADR 0005 (Cedar), 0007 (workflow library) and 0011 (appliance OS) | All checks green; spike results recorded as accepted ADRs |
| 1. Read-only core | 0.1 | Server, embedded UI shell, OIDC sign-in, PostgreSQL, AD connector (read), identity explorer with effective access and blast radius, audit ledger, OCSF events to SIEM, and binary and container forms | Runs against a Samba AD test domain in CI and a real lab domain; ledger verifies offline |
| 2. Safe change engine | 0.2 | Change sets (plan, preview, policy, approve, execute, verify, undo); Cedar policy pack; help desk console (unlock, reset to verified channel, caller verification); self-service password and MFA enrollment; JIT elevation | Every write path has preview, policy and undo tests; help desk guardrail tests |
| 3. Cloud directories | 0.3 | Okta and Entra ID connectors; person-to-account correlation; leaver revocation across all three | Contract tests against recorded API responses plus live developer tenants |
| 4. Posture | 0.4 | Check packs, findings view, safe remediation with canary and rollback; merilo, mishpat and toledot as analyzers (ADR 0010) | Each check has a positive and negative test fixture; no check passes on missing data |
| 5. Lifecycle automation | 0.5 | Durable workflows; joiner, mover, leaver templates; HR sources; ITSM; access request catalog | Workflow survives forced restarts mid-run in tests |
| 6. Assurance | 0.6 | Evidence packs, access reviews (shaar), population reconciliation (pakad), auditor, and leadership views | Evidence packs reproduce byte for byte from the same data |
| 7. Platform | 0.7 | Helm chart, appliance images, TUF-based safe update with automatic rollback, ACME and AD CS certificates, HA, backup with restore tests, fdir-agent | Update rollback proven by a deliberately failing release in CI |
| 8. Hardening and 1.0 | 1.0 | Load tests at the sizing target, external-style review, accessibility audit, full docs | Public-readiness gate in `knowledge/14` passed |
| Optional | 1.x | AI assist (ADR 0013) | Passes gvul checks; prompt-injection test suite |

Platform pieces (signed releases, migrations that allow rollback, certificate handling for the web endpoint) start in phase 1 so they are not bolted on later; phase 7 completes them.

## Pause and resume (Filip's standing requirement)

Work must survive a daily or weekly usage limit at any point.

1. **Checkpoint file:** `CHECKPOINT.md` in the product repo (at the repository root: [CHECKPOINT.md](../CHECKPOINT.md)) records the current phase, the last finished task, the next task, open branches and PRs, and anything half-done.
2. **Small tasks:** each task is sized to finish, test and commit well inside one session (roughly one package or one feature slice). No task leaves the tree failing.
3. **Commit early:** work is committed to a `claude/<topic>` branch at every green step and pushed, so nothing lives only in a session.
4. **Resume rule:** a new session reads `CHECKPOINT.md`, fetches `main`, lists open PRs, then continues the "next task." This is added to the product repo's `AGENTS.md`.
5. **Near the limit:** stop at the next green commit, update `CHECKPOINT.md`, push. Never start a migration, release or rebase in the last part of a session.

## Model use (cost balance)

| Work | Who |
|---|---|
| Architecture, threat model, security-critical code (authorization, change engine, ledger, secrets, LDAP filter builder), review dispositions | Main session (highest-capability model) |
| Well-specified implementation tasks, tests, fixtures, docs from an outline | Lower-cost subagents, with the main session reviewing the diff |
| Mechanical work (lint fixes, link fixes, renames) | Lowest-cost subagents |
| Independent pre-PR review | A separate agent that did not write the code, then ChatGPT per AGENTS.md section 3b |

## Constraints known today

- CI has run since 2026-12-03 (`FD_CI_ENABLED` is `true`). The nightly run stays off (`FD_CI_NIGHTLY_ENABLED` unset) while the repository is private, to save Actions minutes. See the [pipeline guide](engineering/pipeline.md).
- A real AD lab is needed from phase 1 (the ephemeral lab idea is parked in the backlog); Samba AD in CI covers LDAP behavior but not everything Windows does. **[CONFIRM WITH FILIP]** what lab is available.
- Okta offers free developer orgs. Whether a free Entra ID developer tenant is still obtainable is **[UNVERIFIED]**.
