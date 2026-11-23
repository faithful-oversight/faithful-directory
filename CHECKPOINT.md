# Checkpoint

Read this first when resuming work. Update it before ending any session.

- Updated: 2026-11-23 (Claude, main session)
- Phase: **0—foundation** ([plan](docs/engineering/phase-0-plan.md))
- Branch: `claude/phase-0-foundation`; pull request target **`integration/v1`** (created from `main` at `c0c074c`).
- CI: workflows are committed but gated by the repository variable `FD_CI_ENABLED`; they do not run until Filip sets it to `true`.

## Merge strategy (Filip, 2026-11-22)

Goal: the first merge to `main` is as close to a final, polished product as possible, after Claude–ChatGPT review rounds. No private Actions minutes are available until 2026-12-01.

1. Work lands in `integration/v1` through reviewable pull requests. While CI is off, the merge gate is a local `scripts/check.sh all` run whose stage summary and commit SHA are pasted into the PR, plus Claude–ChatGPT review.
2. Merge 1 is `integration/v1` → `main`, only after one full GitHub pipeline run is green.
3. Branch protection: require pull requests on `main` and `integration/v1`; do not require the "All checks passed" check until CI is enabled, because a skipped aggregate reads as passing.

## Done (committed and pushed)

Contracts and audit schema (revision 3); compliance requirements matrix (10 frameworks); docs and policy files; `internal/ldapx`; `internal/flight`; `internal/intent`; server skeleton (`internal/server`, `config`, `logging`, `version`); audit ledger (`internal/audit`, `cmd/fdirctl`, OCSF, CEF and LEEF encoders); gated pipeline; first cleanup round; shared `internal/correlation`.

## In progress: security review round 1 fixes

[Findings](docs/reviews/2026-11-22-security-review-round-1.md): all accepted. Fix owners:

| Findings | Paths |
|---|---|
| 1, 2, 4, 5, 7, 12, 13, 17, 18; retention profiles; minimal profile; shared correlation rule | `internal/audit`, `cmd/fdirctl` |
| 3, 6, 8; actor ID case | `internal/flight`, `internal/intent` |
| 9, 14, 15, 19 (`/version`, Host allow-list); shared correlation rule | server packages |
| 10 | `internal/ldapx` |
| 16, 19 (fdlint bypasses, tool cache, disabled-CI aggregate) | pipeline |

## Next

1. Commit each fix set; run `scripts/check.sh all`; fill in the dispositions table.
2. Security review round 2 by a fresh reviewer on the fixes.
3. Open the pull request `claude/phase-0-foundation` → `integration/v1` with the check summary; hand to ChatGPT.
4. Phase 1 (directory read core) per the [roadmap](docs/roadmap.md).

## Environment notes

- The Go module proxy is unreachable from the agent sandbox: standard library only; `govulncheck`, OSV, Trivy and Semgrep run in CI only.
- Pinned golangci-lint: `~/.local/share/faithful-directory/bin/golangci-lint` (2.15.0). Use `-fuzzminimizetime=0` when fuzzing here.
