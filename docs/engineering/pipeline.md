<!--
SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
SPDX-License-Identifier: Apache-2.0
-->

# The CI/CD pipeline

This page describes the checks that every change to Faithful Directory goes through, how to turn
them on, how to run them on your own machine, and how to add one.

The pipeline is committed and **switched off**. Private-repository Actions minutes are used up, and
the repository is not public yet, so every job in every workflow is gated by a repository variable
(`FD_CI_ENABLED`). Nothing runs, and nothing bills, until the owner sets it.

## Principles

1. **One script is the source of truth.** `scripts/check.sh <stage>` runs a check. CI jobs call it,
   and the `Makefile` wraps it. If it passes on your machine, it passes in CI, because it is the
   same code with the same pinned tools.
2. **CI never skips a check.** Locally, a missing tool prints `SKIPPED (tool unavailable): <tool>`
   and the run continues. In CI (`CI=true`), a missing tool, or an unreachable network host the
   stage needs, is a failure.
3. **Every tool is pinned and verified.** Versions live in `tools/versions.env`. Each tool is
   installed by `scripts/install_<tool>.sh` from its GitHub release, and the download must match a
   SHA-256 pinned in the repository and the SHA-256 in the release's own checksums file.
4. **Only GitHub-owned actions.** Workflows use `actions/*`, `github/codeql-action` and nothing else.
   Every action is pinned to a full 40-character commit SHA with the version in a comment. No
   third-party action ever receives the repository token.
5. **Least privilege.** Every workflow starts with `permissions: {}`. Each job asks for only what it
   needs. Every checkout uses `persist-credentials: false`. Untrusted values (titles, branch names)
   reach scripts through environment variables, never through `${{ }}` in a shell line.
6. **Fail late, report everything.** `check.sh` runs all the stages you ask for and prints a summary,
   so one run shows every problem.
7. **The checks are checked.** The pipeline's own scripts have tests (`scripts/check.sh pipeline-test`), and the
   workflows are verified by `actionlint`, `zizmor` and a custom policy checker.

## Overview

```text
 pull request / merge queue                    push to main               nightly (03:37 UTC)
 --------------------------                    -------------              -------------------
   hygiene   lint   test(-race, coverage)        the same jobs,            the same jobs, plus
   audit-catalog   fuzz(20s)                     plus test-windows         nightly-deep   (flake x3, Go 1.24,
   security-deps   security-code                                                          every link)
   config          docs                                                    nightly-fuzz   (10 min per target)
   package (build, reproducible, SBOM)                                     nightly-mutation (advisory)
   pr-checks (title, DCO, changelog, size)
   dependency-review (public repositories)
                     |
                     v
              "All checks passed"   <- the one required status check
              (scripts/check_needs.py: every expected job must have run and passed,
               except the skips that are legitimate for this event)

 separate workflows
 ------------------
   codeql.yml      public repository, or FD_CODEQL_PRIVATE=true     push, pull request, weekly
   scorecard.yml   public repository only                           weekly, and on main
   release.yml     manual, main only                                see "Releases"
```

```text
 release.yml (manual, main only)

   preflight --> checks (the whole of ci.yml) --> build --> sign --> github-draft
                 test-macos (once per release) ----^         (public only)
```

## Turning it on

1. In the repository, open Settings, Secrets and variables, Actions, Variables, and create the
   repository variable `FD_CI_ENABLED` with the value `true`.
2. Open a pull request. Every job in `ci.yml` runs.
3. Once "All checks passed" has run successfully, add it as a required status check in the branch
   protection rule (or ruleset) for `main`.

Do these in that order. To turn everything off again, delete the variable or set it to anything
other than `true`. Skipped jobs cost no minutes.

### Why the order matters, and the safety net

GitHub treats a job that is skipped (because its `if` is false) as a pass for a required status
check. If branch protection required "All checks passed" while `FD_CI_ENABLED` was off, every
pull request would show a green, skipped check and merge unchecked. A job cannot report a failure
if it never starts, so the safest workable design has two layers:

1. **Do not require the check until CI is enabled.** This is the default, and the rule above.
2. **Opt in to a failing check.** If the check is required before CI is on (for example, because
   the branch protection rule is set up first), also create the repository variable
   `FD_CI_REQUIRED_CHECK` with the value `true`. The aggregate job then starts even when
   `FD_CI_ENABLED` is off, runs for a few seconds, and fails with the message
   `CI disabled`. Nothing can merge through a pipeline that is off. It costs one short job per pull
   request, and only when you set this variable. With both variables unset, nothing runs at all.

Only the aggregate job may start while CI is off. `workflow-policy` evaluates every job's `if`
expression with `FD_CI_ENABLED` false and fails if any other job could still start (for example
`gate || something`), and it fails if the aggregate cannot start under `FD_CI_REQUIRED_CHECK`.
`check_needs.py` fails the aggregate whenever `FD_CI_ENABLED` is not `true`, whatever the other jobs
say, and its tests cover that.

Other switches (repository variables):

| Variable | Effect |
| --- | --- |
| `FD_CI_ENABLED` | Exactly `true` (lowercase, nothing else) enables every workflow. Any other value, including `TRUE`, `True`, `1` and `yes`, disables all of them, and the aggregate job (when it runs, see below) says which value it found. |
| `FD_CI_REQUIRED_CHECK` | `true` makes "All checks passed" start while CI is off, and fail with `CI disabled`. Set it only when branch protection requires the check before CI is on. |
| `FD_CODEQL_PRIVATE` | `true` runs CodeQL on a private repository (needs GitHub Code Security). |

### What it costs

Estimates for a private repository, in billed minutes. Windows minutes cost 2x and macOS minutes
cost 10x on private repositories, which is why Windows runs only on `main` and on the schedule, and
macOS runs only in a release.

| Run | Jobs | Rough Linux-equivalent minutes |
| --- | --- | --- |
| Pull request | 12 jobs in parallel, each about 2 to 10 minutes | 60 to 90 |
| Push to `main` or `integration/**` | the pull request jobs plus Windows | 90 to 130 |
| Nightly | the `main` jobs plus about 2 hours of fuzzing, flake detection, and mutation | 300 to 500 |
| Release | the full suite once, plus one macOS test, and the build | 200 to 250 |

The nightly schedule is the expensive part. If minutes are tight when you switch on, remove the
`schedule:` trigger from `ci.yml` first, or run the deep jobs by hand with "Run workflow" and the
`deep` input. Dependabot version updates also run as Actions workflows on private repositories and
use minutes. That is another reason to keep `FD_CI_ENABLED` off until minutes are available.

## Stages

Run `scripts/check.sh list` for the current list of stages and groups. "Blocking" means a failure
fails the aggregate check and so blocks the merge. Columns show where the stage runs: **PR** is pull requests and the merge
queue, **Main** is pushes to `main`, **Nightly** is the schedule, **Release** is `release.yml`
(which runs all of `ci.yml`).

| Group | Stage | Tool | Purpose | PR | Main | Nightly | Release | Blocking |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| hygiene | `fmt` | `gofmt`, `goimports` | Code is formatted | yes | yes | yes | yes | yes |
| hygiene | `imports` | `goimports` | Imports grouped, local prefix last | yes | yes | yes | yes | yes |
| hygiene | `mod` | `go mod` | `go mod tidy` makes no change, `go mod verify` passes | yes | yes | yes | yes | yes |
| hygiene | `vet` | `go vet` | Compiler-level suspicious constructs | yes | yes | yes | yes | yes |
| hygiene | `spdx` | `fdlint` | Every source file has an SPDX header | yes | yes | yes | yes | yes |
| hygiene | `reuse` | `reuse` | REUSE compliance (licenses and copyright for every file) | yes | yes | yes | yes | yes |
| hygiene | `fdlint` | `fdlint` (custom) | Project rules that no off-the-shelf linter has | yes | yes | yes | yes | yes |
| lint | `lint` | golangci-lint | Static analysis, 30+ linters, `.golangci.yml` | yes | yes | yes | yes | yes |
| test | `test` | `go test` | `-race -shuffle=on`, per-package coverage gate | yes | yes | yes | yes | yes |
| test | `test` (job `test-windows`) | `go test` | The suite on Windows | no | yes | yes | yes | yes |
| audit-catalog | `audit-catalog` | go test, custom | Audit catalog, compliance mapping, no-secrets tests must exist and pass | yes | yes | yes | yes | yes |
| fuzz | `fuzz` | `go test -fuzz` | Every `Fuzz*` target for 20 seconds | yes | yes | yes | yes | yes |
| security-deps | `govulncheck` | `govulncheck` | Known vulnerabilities in reachable code | yes | yes | yes | yes | yes |
| security-deps | `osv` | OSV-Scanner | Known vulnerabilities in every lock file | yes | yes | yes | yes | yes |
| security-deps | `trivy` | Trivy | Vulnerabilities, secrets, misconfiguration (HIGH and CRITICAL) | yes | yes | yes | yes | yes |
| security-deps | `licenses` | `fdlint` (custom) | Every dependency's license is on the allow-list | yes | yes | yes | yes | yes |
| security-code | `gitleaks` | Gitleaks | Secrets in the tree and in the history (known synthetic samples are listed by exact fingerprint in `.gitleaksignore`) | yes | yes | yes | yes | yes |
| security-code | `semgrep` | Semgrep | Go, secrets, and GitHub Actions rule packs | yes | yes | yes | yes | yes |
| config | `actionlint` | actionlint | Workflow syntax and expressions | yes | yes | yes | yes | yes |
| config | `zizmor` | zizmor | Workflow security (injection, permissions, pinning) | yes | yes | yes | yes | yes |
| config | `yamllint` | yamllint | YAML style and correctness | yes | yes | yes | yes | yes |
| config | `shellcheck` | `shellcheck` | Every shell script | yes | yes | yes | yes | yes |
| config | `dockerlint` | `hadolint` | Dockerfiles (no-op until there is one) | yes | yes | yes | yes | yes |
| config | `helm` | `kubeconform` | Rendered Kubernetes manifests (no-op until there are charts) | yes | yes | yes | yes | yes |
| config | `workflow-policy` | check_workflow_policy.py (custom) | Pinned SHAs, GitHub-owned actions only, `permissions`, gating, persisted credentials | yes | yes | yes | yes | yes |
| config | `pipeline-test` | `unittest` | Tests of the pipeline scripts | yes | yes | yes | yes | yes |
| docs | `markdown` | PyMarkdown | Markdown structure | yes | yes | yes | yes | yes |
| docs | `codespell` | codespell | Spelling | yes | yes | yes | yes | yes |
| docs | `vale` | Vale | Prose style (Google style plus project vocabulary) | yes | yes | yes | yes | yes |
| docs | `links` | lychee | Local links on every run; external links too when `FD_LINKS=full` | yes | yes | nightly: all | yes | yes |
| package | `build` | `go build` | Cross-compile for every target, stamped, and trimmed | yes | yes | yes | yes | yes |
| package | `repro` | `go build`, `sha256sum` | Build twice, bytes must match | yes | yes | yes | yes | yes |
| package | `sbom` | `cyclonedx-gomod` | CycloneDX SBOM per binary | yes | yes | yes | yes | yes |
| package | `binsize` | `shell` | Binary stays under the size budget | yes | yes | yes | yes | yes |
| package | `sums` | `sha256sum` | `SHA256SUMS` written and re-verified | yes | yes | yes | yes | yes |
| `pr` | `pr-title` | `shell` | Conventional Commits title | yes | no | no | no | yes |
| `pr` | `dco` | `shell` | Every commit has a `Signed-off-by` | yes | no | no | no | yes |
| `pr` | `changelog` | `shell` | `CHANGELOG.md` changed (label `no-changelog` or Dependabot exempts) | yes | no | no | no | yes |
| `pr` | `pr-size` | `shell` | Warns when a pull request is very large | yes | no | no | no | warning |
| `pr` | dependency review | actions/dependency-review-action | New dependencies: vulnerabilities and licenses | public only | no | no | no | yes |
| nightly | `flake` | `go test` | Three shuffled runs with the race detector | no | no | yes | no | yes |
| nightly | `test` on Go 1.24 | `go test` | Still works with the oldest supported Go | no | no | yes | no | yes |
| nightly | long `fuzz` | `go test -fuzz` | 10 minutes per target, corpus cached between runs | no | no | yes | no | yes |
| nightly | `mutation` | `gremlins` | Do the tests notice code changes? | no | no | yes | no | advisory |
| separate | CodeQL | codeql-action | Semantic security analysis | public or `FD_CODEQL_PRIVATE` | | weekly | | n/a |
| separate | Scorecard | scorecard | OpenSSF supply chain posture | public only | | weekly | | n/a |
| aggregate | "All checks passed" | check_needs.py (custom) | One required check for every job in this table | yes | yes | yes | yes | yes |

Notes on the table:

- **The aggregate job is exact.** It fails if any expected job is missing from the workflow (so
  deleting a job cannot hide a failure) and if any job was skipped for a reason that is not legitimate
  for the event. See `scripts/check_needs.py` and its tests.
- **Mutation testing is advisory.** It reports, and warns in the summary, but does not block. Once the
  baseline is known, set `FD_MUTATION_MIN_EFFICACY` (a percentage, default 0) in the job, and move
  `nightly-mutation` from `ADVISORY` to `CORE` in `check_needs.py` to make it blocking.
- **Coverage gate.** `tools/coverage-thresholds.txt` sets a minimum per package (95 percent for the
  security-critical packages, 90 for everything else). A package with no tests shows as 0 percent and
  fails.
- **Reproducibility.** Builds use `-trimpath`, `CGO_ENABLED=0`, `-buildvcs=false`, a fixed build ID,
  version fields injected with `-X` (see below) and `SOURCE_DATE_EPOCH` taken from the commit. The
  `repro` stage builds a second time and compares SHA-256 digests.

### Build stamping contract

Binaries are linked with `-X` flags for `internal/version.Version`, `internal/version.Commit` and
`internal/version.Date`. The `internal/version` package must declare these three string variables.

## Releases

`release.yml` runs by hand from the Actions tab, on `main` only. Choose Release, then Run workflow, and give the
version as `X.Y.Z`.

1. **preflight**: version format, a dated `CHANGELOG.md` section for it, the tag is free, CI is
   green on this commit, and the repository's visibility is read. "Green" is strict
   (`scripts/check_ci_runs.py`): among the `ci.yml` runs for exactly this commit on `main`
   (pushes, scheduled and manual runs; never pull request or merge queue runs), the latest completed
   run must have succeeded and its "All checks passed" job must have succeeded. An older success
   does not count, so a green run followed by a red re-run blocks the release. A newer run that is
   still going makes the job wait, for up to 20 minutes.
2. **checks**: the whole of `ci.yml`, called as a reusable workflow. `test-macos` runs in parallel.
3. **build**: reproducible binaries, CycloneDX SBOMs and `SHA256SUMS`, uploaded as artifacts, and
   verified again after download.
4. **sign** (public repositories only): `cosign sign-blob` of `SHA256SUMS`, keyless, using the
   workflow's OIDC identity.
5. **GitHub draft**: creates a **draft** release with every asset and the changelog section as the
   notes, and checks every uploaded digest. Publishing is a deliberate manual step, after review.

## Running the checks on your machine

```text
make tools                  # install every pinned tool, checksum-verified (one time)
make all                    # every stage, as a pull request does
make hygiene                # or: make lint, test, fuzz, security, config, docs, build
scripts/check.sh lint test  # any stages or groups, in one run
scripts/check.sh list       # all stages and groups
PR_TITLE='feat(x): y' make pr   # the pull request checks, against origin/main
FD_LINKS=full make links    # also check external links
FD_FUZZ_TIME=2m make fuzz   # fuzz longer
make nightly                # the slow checks
```

A restored cache is never trusted by itself. Next to each tool the installer keeps the verified
release asset. On every use it checks that asset's SHA-256 against `tools/versions.env` again, and
that the installed binary is byte for byte what the asset contains. If either check fails the tool
is downloaded and verified again, and a cache that cannot be repaired fails the job. The Go-built
tool (govulncheck) and the Python environments, which have no single digest to compare, are
rebuilt from pinned and hash-verified sources on every CI run instead of being reused from the cache
(on a developer machine they are reused).

The tools directory is placed first on `PATH` so the pinned versions win, which means a stray file
there could shadow `git`, `curl` or `sha256sum`. For that reason `scripts/verify_tools_dir.sh` compares the
directory with `tools/tools-manifest.txt` after the cache is restored, after the install, and at
the start of every `check.sh` run in CI. That last check runs before `check.sh` puts the tools
directory on `PATH`, with a system-only `PATH` and `/bin/bash`, so a planted `bin/bash` cannot run
the check. Symlinks must be absolute, contain no `.` or `..` component, and resolve to a
virtual environment's `bin` directory. Any unlisted entry, any symlink that does not point into
the hash-pinned virtual environments, and any file with the setuid bit fails the job. When you add a tool,
add its binary name to the manifest (a test checks that every installer is listed).

Release jobs also refuse the shared Go caches. The build and macOS test jobs in `release.yml` run
the setup action with `go-cache: "false"`, which deletes any Go build and module cache and checks
that they are empty, so a release and its "second build" never come from restored objects.

Tools install into `~/.local/share/faithful-directory/bin` and are put on `PATH` by `check.sh`
itself, so nothing is installed system-wide. The Python tools (yamllint, codespell, PyMarkdown,
`reuse`, zizmor, Semgrep) go into hash-pinned virtual environments from `tools/requirements/`.

If a stage reports `SKIPPED (tool unavailable)`, run `make tools`. If it reports
`SKIPPED (network unavailable): <host>`, the stage needs that host (for example `api.osv.dev` for
OSV-Scanner, or `semgrep.dev` for Semgrep's rule packs) and your machine cannot reach it. That is
acceptable on a laptop and never acceptable in CI. Set `FD_OFFLINE=1` to force that skip.

## Adding a check

1. Write the check as a `stage_<name>()` function in `scripts/check.sh`. Start with
   `need <tool> || return "$NEED_RC"`, and `need_host <host> || return "$NEED_RC"` if it uses the
   network. Return non-zero to fail.
2. Add the stage to a group in the `GROUPS_` table in the same file, so `make all` and CI pick it up.
3. If it needs a tool: pin the version and SHA-256 values in `tools/versions.env`, write
   `scripts/install_<tool>.sh` (copy a neighbor; it uses `install_lib.sh`), and add the tool name to
   `scripts/install_all.sh` and to the `tools:` input of the CI jobs that need it.
4. If it is a new job, add it to `.github/workflows/ci.yml` with `if: vars.FD_CI_ENABLED == 'true'`,
   least-privilege `permissions`, `persist-credentials: false`, and a `timeout-minutes`. Then add it
   to the right set in `scripts/check_needs.py` and to its `needs:` list on `all-checks-passed`.
   `workflow-policy` and the aggregate tests fail until you do.
5. Add a test in `scripts/tests/` for any logic that is not a plain tool call.
6. Add a row to the stage table, and a `CHANGELOG.md` entry.

Adding an action: use only GitHub-owned actions. Find the commit SHA of the release tag
(`git ls-remote --tags https://github.com/<owner>/<repo> '<tag>*'`, and take the peeled `^{}`
commit for annotated tags), and write `uses: owner/repo@<40-character SHA> # vX.Y.Z`. Dependabot
keeps these current once it is running.

## Custom checks developed for this project

### `fdlint`

`tools/fdlint` is a small linter written with only the Go standard library (`go/ast`, `go/parser`).
It enforces rules specific to an identity administration platform that general linters cannot know.
It has its own tests and passes its own lint, race, and coverage gates.

| Rule | What it forbids | Why |
| --- | --- | --- |
| `ldap-filter` | Building an LDAP filter from text and values outside `internal/ldapx`: `fmt.Sprintf` (the format may be a `const`, `var` or local), `+` and `+=`, `strings.Builder` and `bytes.Buffer` writes, `append` and `strings.Join`, `strings.ReplaceAll`, `strings.NewReplacer(...).Replace`, and `text/template` or `html/template` sources. Text counts as filter text if it holds `(attr=`, `(&`, `(\|`, `(objectClass` or `=*)` | LDAP injection |
| `exec-import` | Importing `os/exec` outside an allow-list | Command injection, uncontrolled processes |
| `math-rand` | Importing `math/rand` | Predictable values near security code; use `crypto/rand` |
| `stdlib-log` | Importing `log` | Bypasses the redacting logger in `internal/logging` |
| `insecure-skip-verify` | `InsecureSkipVerify: true` | Disables TLS verification |
| `http-default-client` | `http.DefaultClient`, `http.Get` and friends | No timeout |
| `http-client-timeout` | `http.Client{}` without `Timeout` | Hung connections |
| `http-server-timeout` | `http.Server{}` without `ReadHeaderTimeout`, `http.ListenAndServe` | Slow header attacks |
| `panic` | `panic` outside `main` and `init` of a command | Errors must be returned |
| `time-now` | `time.Now`, `Since`, `Until`, `After`, `Tick`, `NewTimer`, `NewTicker` and `AfterFunc` outside the clock allow-list, whether called or used as a value (method value, argument, assignment, import alias, dot import) | Tests and audit timestamps need an injected clock |
| `todo-issue` | `TODO`, `FIXME`, `XXX` without an issue link | Work markers must be tracked |
| `nolint-reason` | `//nolint` without a named linter and a reason | Suppressions must be justified |
| `spdx` | A source file without an SPDX header | Licensing (also checked by REUSE) |
| `ignore-reason`, `ignore-unknown-rule` | A bad `//fdlint:ignore` | The escape hatch itself must be explained |

The LDAP and clock rules are syntactic and work one file at a time, so they are a net, not a proof:
a filter prefix passed to a function as a parameter is out of reach, which is why the escaping
builders in `internal/ldapx` remain the real defense. Each bypass we know of has a test in
`tools/fdlint/bypass_test.go`.

Exceptions are explicit, either a line comment, `//fdlint:ignore <rule> -- <reason>`, or an entry in
`tools/fdlint-policy.txt` (reviewed like code). The HTTP rules do not apply to test files.

Two more `fdlint` subcommands run as their own stages:

- `fdlint coverage` parses a Go cover profile and enforces per-package minimums from
  `tools/coverage-thresholds.txt`. A package with no tests is at 0 percent, so it fails.
- `fdlint licenses` reads `go list -m -json all`, classifies each module's license text and compares
  it with `tools/license-policy.txt`. An unknown license fails until a person decides about it.

### The audit-catalog stage

Faithful Directory's value is a trustworthy audit trail, so the pipeline treats the audit catalog as
a contract. The `audit-catalog` stage runs the tests named `TestCatalog*`, `TestCompliance*` and
`TestNoSecrets*` in `internal/audit` and fails unless each group exists, ran, and passed. The stage
reads the test log, so deleting or skipping the tests does not satisfy it. The tests check that
every event type is documented and mapped to compliance requirements, and that no secret ever
reaches an audit record.

### The workflow policy checker

`scripts/check_workflow_policy.py` enforces what `actionlint` and `zizmor` do not: only GitHub-owned
actions, every `uses:` pinned to a 40-character SHA with a version comment, `permissions: {}` at the
top of each workflow, every job gated by `vars.FD_CI_ENABLED`, and no checkout that persists
credentials.

### The aggregate job

`scripts/check_needs.py` decides the result of the aggregate check. It is stricter than "no job failed": it also
fails when a job that should have run is missing or was skipped for an illegitimate reason, and it
always fails with `CI disabled` when `FD_CI_ENABLED` is not `true` (see the Turning it on section).

### The release CI check

`scripts/check_ci_runs.py` is described in the Releases section. Its tests use recorded run fixtures for
every case: an older success hiding a newer failure, re-run attempts, runs from pull requests and
other branches, cancelled and timed-out runs, a skipped aggregate job, and waiting.

## Deferred until the repository is public

These are in the repository, written and tested where they can be, and wait behind a visibility
check because they either cost money on private repositories or publish to a public service.

| Feature | Why it waits | What switches it on |
| --- | --- | --- |
| CodeQL | Needs GitHub Code Security on private repositories | The repository goes public, or `FD_CODEQL_PRIVATE=true` |
| OpenSSF Scorecard | Publishes results to a public API; meaningless while private | The repository goes public |
| Dependency review | Needs the dependency graph, free only on public repositories | The repository goes public |
| cosign keyless signing | Writes the signer's identity to the public Sigstore transparency log | The repository goes public (the `sign` job reads visibility itself) |
| SLSA build provenance | Same reason as signing; also needs a decision on the generator | **To do.** Open an issue and link it here: planned for the same switch as signing |
| Required "All checks passed" | A skipped aggregate counts as passing | The owner turns on `FD_CI_ENABLED` first |

Code scanning results from CodeQL and Scorecard also need code scanning enabled on the repository.

### Not yet configured

- **npm**: the Dependabot entry for `web/` is left out because there is no `web/` directory yet.
  When the web interface lands, add this to `.github/dependabot.yml`:

  ```yaml
  - package-ecosystem: npm
    directory: /web
    schedule:
      interval: weekly
    labels: [dependencies, javascript]
    groups:
      npm:
        patterns: ["*"]
  ```

  OSV-Scanner already picks up `web/package-lock.json` when it exists.
- **Docker and Helm**: `dockerlint` and `helm` do nothing until a Dockerfile or chart exists, then
  start enforcing automatically.
- **zizmor online audits**: CI runs zizmor with a token, so it also checks references against
  GitHub. Locally it runs offline.

## Maintenance

- **Dependabot** opens weekly, grouped updates for Go modules, GitHub Actions, and the Python tool
  locks. A pull request that bumps an action SHA must keep the version comment current.
- **Tool upgrades**: change the version and the SHA-256 values together in `tools/versions.env`,
  then run `make tools` and `make all`.
- **golangci-lint**: `.golangci.yml` uses the version 2 format. CI pins the version in
  `tools/versions.env`. An older local build can disagree with it, so run `make tools` before you
  trust a local lint result.
- **Go version**: `tools/go-version` is the single source for the toolchain. The nightly job also
  tests the oldest supported Go release.

## Test time limits

The `test` stage runs `go test -race` with a 25 minute limit per package, inside a 40 minute job.
The nightly flake stage runs everything three times with a 50 minute limit per package, inside the
100 minute `nightly-deep` job (which also runs the oldest-Go tests and the full link check).
`internal/audit` is the slowest package under `-race`. If it grows, raise `-timeout` in
`scripts/check.sh` and `timeout-minutes` in `ci.yml` together, and update this section.

`internal/audit` takes about 4 minutes under `-race` on a 2-CPU machine. Its secret-scanning
tests run a sampled matrix by default; `FD_EXHAUSTIVE=1` runs the full matrix, and the
`nightly-deep` flake step sets it.

## Gitleaks ignore list

`.gitleaksignore` holds exact fingerprints (`commit:file:rule:line`) of findings in git history
that a person checked and found to be synthetic test fixtures or review text. History cannot be
rewritten, so these stay. Never add wildcards, whole files or rules. A new finding is fixed (and
rotated, if it was real), not listed. Tests in `scripts/tests/test_install.py` prove a new
real-looking secret still fails, that the same synthetic text in a new place still fails, and
that every entry is an exact fingerprint.
