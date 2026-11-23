# Checkpoint

Read this first when resuming work. Update it before ending any session.

- Updated: 2026-11-22 (Claude, main session)
- Phase: **0 — foundation** ([plan](docs/engineering/phase-0-plan.md))
- Branch: `claude/phase-0-foundation` (PR to `main` when the workstreams below are integrated and reviewed)
- CI: workflows are committed but gated by the repository variable `FD_CI_ENABLED`; they do not run until Filip sets it to `true`.

## Workstreams

| Workstream | Paths | State |
|---|---|---|
| Contracts and audit schema | `docs/engineering/phase-0-plan.md`, `docs/architecture/audit-events.md`, `go.mod` | Done (draft) |
| Compliance research | `docs/compliance/` | In progress |
| Pipeline | `.github/`, `scripts/`, `tools/`, configs | In progress |
| Audit events and ledger | `internal/audit/`, `cmd/fdirctl/`, `docs/architecture/audit-ledger.md` | In progress |
| LDAP filter and DN safety | `internal/ldapx/` | In progress |
| Flights and intents | `internal/flight/`, `internal/intent/` | In progress |
| Server skeleton | `cmd/faithful-directory/`, `internal/server/`, `internal/config/`, `internal/logging/`, `internal/version/`, `configs/` | In progress |
| Docs and governance | `docs/` (imported planning docs), repository policy files | In progress |
| Independent security review | — | Not started (runs after integration) |

## Next

1. Integrate each workstream as it finishes: run `scripts/check.sh all` locally, commit per workstream.
2. Apply the compliance research's schema gaps to `audit-events.md` and `internal/audit`.
3. Independent review, dispositions, then open the pull request.

## Known limits of this environment

- The Go module proxy is not reachable from the agent sandbox, so phase 0 uses the standard library only and `govulncheck` runs in CI, not locally.
