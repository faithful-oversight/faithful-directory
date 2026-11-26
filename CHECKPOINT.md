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
- Round 3: [findings](docs/reviews/2026-11-24-security-review-round-3.md) on `3d2ffd6`: no Critical, 2 High (R3-1 log redaction weakened by percent decoding; R3-2 a hold disarmed automatic rollback), several Medium availability issues. Root cause of the content findings settled by audit schema principle 7 (never refuse an event for its content; transform and record). All accepted and fixed except R3-18 and R3-19 (Info, deferred to Phase 1); see the dispositions table. A full local run after the fixes found one more audit redaction bug by fuzzing (nested markers on long AWS-key-like runs), fixed in `c44646f`.

Convergence rule for further rounds: stop reviewing a component once a round finds nothing above Low there; the PR opens when a round finds no Critical or High anywhere.

## Next

1. Round 4 ([findings](docs/reviews/2026-11-25-security-review-round-4.md)): 0 Critical, 1 High (R4-1, PLAUSIBLE, latent ldapx accent folding), 3 Medium (R4-2 and R4-3 audit, R4-4 logging), 6 Low, 4 Info. Flight converged. Fixes dispatched to the owners of ldapx, audit, logging and config, and flight (the flight items are Low and Info only).
2. Commit the round-4 fixes, fill in the dispositions table, and rerun `scripts/check.sh all`. Round 5 covers audit, logging and ldapx only.
3. **Sign-off trailers [CONFIRM WITH FILIP]:** commits `0fe8572`, `307022d`, `82254b2`, `39824de` and `b9109d9` lack `Signed-off-by`, so the `dco` stage fails. A re-signed copy of the branch is kept locally as `claude/phase-0-foundation-signed`. Publishing it needs a force push, which needs Filip's approval. The alternative is a squash merge into `integration/v1`.
4. Open the pull request `claude/phase-0-foundation` → `integration/v1` with the check summary; hand to ChatGPT.
5. Phase 1 (directory read core) per the [roadmap](docs/roadmap.md).

## Environment notes

- The Go module proxy is unreachable from the agent sandbox: standard library only; `govulncheck`, OSV, Trivy and Semgrep run in CI only.
- Pinned golangci-lint: `~/.local/share/faithful-directory/bin/golangci-lint` (2.15.0). Use `-fuzzminimizetime=0` when fuzzing here.
