# Checkpoint

Read this first when resuming work. Update it before ending any session.

- Updated: 2026-12-01 (Claude, main session)
- Phase: **0—foundation** ([plan](docs/engineering/phase-0-plan.md))
- Branch: `claude/phase-0-foundation`; pull request target **`integration/v1`** (created from `main` at `c0c074c`).
- CI: on since 2026-12-03 (`FD_CI_ENABLED` and `FD_CI_REQUIRED_CHECK` are `true`; `FD_CI_NIGHTLY_ENABLED` is unset while the repository is private). "All checks passed" is required on `main` and `integration/v1`.

## Merge strategy (Filip, 2026-11-22)

Goal: the first merge to `main` is as close to a final, polished product as possible, after Claude–ChatGPT review rounds. No private Actions minutes are available until 2026-12-01.

1. Work lands in `integration/v1` through reviewable pull requests. The merge gate is the required CI check plus the ChatGPT and Grok review waves; Filip decides when a pull request is ready.
2. Merge 1 is `integration/v1` → `main`, only after one full GitHub pipeline run is green.
3. Branch protection: pull requests are required on `main` and `integration/v1`, and since 2026-12-03 so is the "All checks passed" check (strict, GitHub Actions only), with `FD_CI_REQUIRED_CHECK` keeping it fail-closed.

## Done (committed and pushed)

Workspace PR #105 merged by Filip (2026-11-26). Contracts and audit schema (revision 3); compliance requirements matrix (10 frameworks); docs and policy files; `internal/ldapx`; `internal/flight`; `internal/intent`; server skeleton (`internal/server`, `config`, `logging`, `version`); audit ledger (`internal/audit`, `cmd/fdirctl`, OCSF, CEF and LEEF encoders); gated pipeline; first cleanup round; shared `internal/correlation`.

## Review status

- Round 1: [findings](docs/reviews/2026-11-22-security-review-round-1.md); all accepted and fixed.
- Round 2: [findings](docs/reviews/2026-11-24-security-review-round-2.md); all accepted and fixed (through `3d2ffd6`).
- Round 3: [findings](docs/reviews/2026-11-24-security-review-round-3.md) on `3d2ffd6`: no Critical, 2 High (R3-1 log redaction weakened by percent decoding; R3-2 a hold disarmed automatic rollback), several Medium availability issues. Root cause of the content findings settled by audit schema principle 7 (never refuse an event for its content; transform and record). All accepted and fixed except R3-18 and R3-19 (Info, deferred to Phase 1); see the dispositions table. A full local run after the fixes found one more audit redaction bug by fuzzing (nested markers on long AWS-key-like runs), fixed in `c44646f`.

Convergence rule for further rounds: stop reviewing a component once a round finds nothing above Low there; the PR opens when a round finds no Critical or High anywhere.

## Next

1. Rounds 1 to 5 are closed (no Critical or High in round 5; every finding is fixed, see the dispositions tables).
2. **PR #1 is open** (https://github.com/faithful-oversight/faithful-directory/pull/1): `claude/phase-0-foundation` → `integration/v1`. ChatGPT has reviewed it seven times and Grok four times (security, architecture, docs, frontend). Every finding is fixed or recorded as a Phase 1 gate; see the [final review dispositions](docs/reviews/2026-12-03-final-reviews-pr1.md). On 2026-12-03 Filip accepted ADRs 0002, 0009 and 0012, turned CI on (`FD_CI_ENABLED` and `FD_CI_REQUIRED_CHECK` true, nightly off) and made "All checks passed" a required check on `main` and `integration/v1`. The local check at `25056be` gave 34 PASS and 4 SKIP (network scanners, which run in CI); `dco` passes through `.github/dco-exceptions.txt`. Next: the first GitHub CI run on this head. If it is green, Filip squash-merges; then make the repository public (a gitleaks pass over the full history first) and turn on the merge queue. Phase 1 gates (listed in [limitations](docs/limitations.md)): wire the ledger into the binary as the durable audit sink; have executors honor `FencingToken`; have durable stores evaluate `Precondition` inside their transaction; settle the single-writer ledger design before several server nodes or a PostgreSQL store (G3a-02); and make the production entry point require an off-host trusted head (`RequireTrustedHead`, G3s-06).
3. **Sign-off trailers (decided by Filip, 2026-11-26): squash-merge.** Pull requests into `integration/v1` are squash-merged; the PR body ends with `Signed-off-by: Claude <noreply@anthropic.com>`, so the single squashed commit carries the trailer. History on this branch is not rewritten; the local `claude/phase-0-foundation-signed` copy can be deleted.
4. After PR #1: build org repos `faithful-oversight/repo-template` (template: license, AGENTS.md and CLAUDE.md, gated pipeline, lint configs) and `faithful-oversight/.github` (org-wide SECURITY, CONTRIBUTING, conduct, issue and PR templates) from this repository's files. Filip has a `fo-new-repo` phone script for per-repo settings.
5. Phase 1: run a domain-controller test of accent and digit folding (R4-1, R5-6) and the deferred R3-18 and R3-19, then the directory read core per the [roadmap](docs/roadmap.md).

## Usage-limit protocol (Filip, 2026-11-26)

Work continues across usage limits without Filip prompting:

- Every agent works on uncommitted files only, and the main session commits verified work promptly, so a stop at any moment loses at most the agent's in-progress edit. That edit is kept in the agent transcript.
- The main session keeps a scheduled check-in in this conversation (`send_later`). The check-in runs every 60 minutes while work is in flight. When a limit is hit, it runs at the stated reset time plus 5 minutes.
- Each check-in restarts any agent a limit stopped, using SendMessage (never a duplicate agent), commits finished work, continues the next step here, and schedules the next check-in.
- Scheduling stops once nothing remains except items waiting on Filip.

## Environment notes

- The Go module proxy is unreachable from the agent sandbox: standard library only; `govulncheck`, OSV, Trivy and Semgrep run in CI only.
- Pinned golangci-lint: `~/.local/share/faithful-directory/bin/golangci-lint` (2.15.0). Use `-fuzzminimizetime=0` when fuzzing here.
