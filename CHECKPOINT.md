# Checkpoint

Read this first when resuming work. Update it before ending any session.

- Updated: 2026-11-24 (Claude, main session)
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

## Review status

- Round 1: [findings](docs/reviews/2026-11-22-security-review-round-1.md); all accepted and fixed (commits through `4442c31`).
- Round 2: [findings](docs/reviews/2026-11-24-security-review-round-2.md) on the round-1 fixes: 8 complete, 11 partial, 18 new findings (4 High: N1 ledger open accepts a rewritten unsigned prefix; N2 and N3 flight lease and hold races; N4 secret scanner blocks routine operations). All accepted; fixes in progress by owner:

| Findings | Paths |
|---|---|
| N1, N4–N7, N13, N15, N16, N18, round-1 partials 1, 4, 5, 17, 18 | `internal/audit`, `cmd/fdirctl` |
| N2, N3, N10, N12, N14 (new `internal/flightaudit`), round-1 3 and 8 partials | `internal/flight`, `internal/intent` |
| N8, N11, `OPTIONS *`, hard links, server clock file | server packages |
| N9 (fullwidth DN values) | `internal/ldapx` |
| N17, disabled-CI message, fdlint additions | pipeline |

Then a round 3 review on the round-2 fixes before opening the pull request.

## Next

1. Commit each round-2 fix set; run `scripts/check.sh all`; fill in the dispositions table.
2. Security review round 3 by a fresh reviewer.
3. Open the pull request `claude/phase-0-foundation` → `integration/v1` with the check summary; hand to ChatGPT.
4. Phase 1 (directory read core) per the [roadmap](docs/roadmap.md).

## Environment notes

- The Go module proxy is unreachable from the agent sandbox: standard library only; `govulncheck`, OSV, Trivy and Semgrep run in CI only.
- Pinned golangci-lint: `~/.local/share/faithful-directory/bin/golangci-lint` (2.15.0). Use `-fuzzminimizetime=0` when fuzzing here.
