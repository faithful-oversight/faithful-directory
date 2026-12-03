# 12. Go engineering baseline

- Status: proposed. Implemented in Phase 0 (pull request #1); acceptance is pending Filip's decision.
- Date: 2026-11-21

## Context

knowledge/14-open-source-standard.md (workspace repository) sets the engineering standard for every repository in the `faithful-oversight` organization. Its language-specific part is Python. Faithful Directory is Go ([ADR 0002](0002-go-server.md)) with a TypeScript UI ([ADR 0003](0003-web-ui.md)).

## Decision

Keep everything language-neutral identical to the standard:

- Apache-2.0, REUSE compliance, DCO sign-off on every commit.
- Docs tooling: Vale, codespell, PyMarkdown, lychee. Config and workflow linting: yamllint, actionlint, zizmor.
- Gitleaks across full history.
- Every action pinned to a full commit SHA; every workflow starts with `permissions: {}` and grants per job.
- One script, `scripts/check.sh`, runs the same stages locally and in CI. The single required check is the aggregate **All checks passed**.
- Conventional Commits titles; release preflight; CycloneDX SBOM; `SHA256SUMS`; immutable releases.

Replace the Python tooling with:

| Area | Tools |
|---|---|
| Format and lint | gofmt, goimports, `go vet`, golangci-lint (including staticcheck, gosec, errcheck) |
| Tests | `go test -race` with a coverage gate (below) |
| Fuzzing | Native Go fuzzing on all parsers; ClusterFuzzLite in CI, which also addresses the OpenSSF Scorecard Fuzzing deduction |
| Dependencies | govulncheck, OSV-Scanner, go-licenses with an allow list |
| Frontend | `tsc` strict, ESLint, Vitest, Playwright end-to-end with axe-core accessibility checks |
| Integration | Samba AD domain controller in a container; recorded Okta and Entra contract test suite |
| Release | GoReleaser (MIT), cosign keyless signing, SBOM from syft or cyclonedx-gomod, SLSA provenance |
| Reproducibility | `-trimpath`, fixed `SOURCE_DATE_EPOCH`; a second build must match `SHA256SUMS` |

**Coverage gate (proposal):** 90% statement coverage for the whole module and 95% for security-critical packages: authorization, change engine, ledger, LDAP filter builder, secrets. This is a proposal. Go reports statement coverage only, so it is not equal to the standard's 95% combined line and branch figure for Python repositories.

## Alternatives considered

- Apply the 95% line-and-branch gate unchanged: not measurable in Go.
- A single 95% gate for everything: slows work on UI glue and generated code for little security gain.
- Skip the Samba AD integration tests: unit tests with mocked LDAP miss real protocol behavior, so rejected.

## Consequences

- `tools/oss-scaffold` needs a Go template flavor (and a TypeScript frontend stage). The scaffold's Python-specific files, `check.sh` stages and `apply-settings.sh` pieces (such as the `pypi` environment) need Go equivalents.
- The Samba AD test is not a Microsoft AD test. Behavior differences go in the limitations doc. Okta and Entra contract tests are recordings and can go stale.
- Fuzzing and Samba tests add CI time; PR and scheduled jobs may be split.
- [UNVERIFIED] Tool versions, licenses (GoReleaser MIT, others) and ClusterFuzzLite's effect on Scorecard must be checked when the scaffold is built.

## Open

- Final coverage thresholds, after the first code exists.
- Supported Go version policy and CI matrix (Linux, Windows, macOS).
