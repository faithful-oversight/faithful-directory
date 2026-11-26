# Checkpoint

Read this first when resuming work. Update it before ending any session.

- Updated: 2026-11-25 (Claude, main session)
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

- Round 1: [findings](docs/reviews/2026-11-22-security-review-round-1.md); all accepted and fixed.
- Round 2: [findings](docs/reviews/2026-11-24-security-review-round-2.md); all accepted and fixed (through `3d2ffd6`).
- Round 3: [findings](docs/reviews/2026-11-24-security-review-round-3.md) on `3d2ffd6`: no Critical, 2 High (R3-1 log redaction weakened by percent decoding; R3-2 a hold disarmed automatic rollback), several Medium availability issues. Root cause of the content findings settled by audit schema principle 7 (never refuse an event for its content; transform and record). All accepted and fixed except R3-18 and R3-19 (Info, deferred to Phase 1); see the dispositions table. A full local run after the fixes found one more audit redaction bug by fuzzing (nested markers on long AWS-key-like runs); fix in progress.

Convergence rule for further rounds: stop reviewing a component once a round finds nothing above Low there; the PR opens when a round finds no Critical or High anywhere.

## Next

1. Commit the `FuzzRedactString` fix; rerun `scripts/check.sh all` (expect only the network and govulncheck SKIPs).
2. Add `Signed-off-by` trailers to the round-3 fix commits (the `dco` stage requires them): `git rebase --signoff` on this branch, then push with lease.
3. Security review round 4, scoped to audit, flight, logging and ldapx (each had a finding above Low in round 3).
4. Open the pull request `claude/phase-0-foundation` → `integration/v1` with the check summary; hand to ChatGPT.
5. Phase 1 (directory read core) per the [roadmap](docs/roadmap.md).

## Environment notes

- The Go module proxy is unreachable from the agent sandbox: standard library only; `govulncheck`, OSV, Trivy and Semgrep run in CI only.
- Pinned golangci-lint: `~/.local/share/faithful-directory/bin/golangci-lint` (2.15.0). Use `-fuzzminimizetime=0` when fuzzing here.
