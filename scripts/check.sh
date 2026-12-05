#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Run the project's quality gates. Continuous integration calls this same script
# for every job, so a local pass means the same checks pass in CI.
#
# Usage: scripts/check.sh <stage-or-group>... | all | list
#
# Stages run one after another, and a failing stage does not stop the others, so
# one run shows every problem. The exit code is 1 if any stage failed.
#
# A tool that is not installed makes its stage print
#   SKIPPED (tool unavailable): <tool>
# when you run it locally (install the tools with `make tools`). In CI (CI=true)
# a missing tool is a failure: CI never skips a check.
#
# Environment (all optional):
#   FD_TOOLS_BIN        where install_*.sh put the pinned tools
#   FD_FUZZ_TIME        time per fuzz target (default 20s)
#   FD_LINKS            "full" checks external links too (default: local links only)
#   FD_VERSION          version stamped into binaries (default: git describe)
#   FD_MAX_BINARY_MB    binary size budget (default 60)
#   FD_BASE_SHA, FD_HEAD_SHA, PR_TITLE, PR_LABELS, PR_AUTHOR   pull request context

# The stage functions are called by name through "$2" and `declare -F`, which
# the linter cannot follow, so it reports each as unused.
# shellcheck disable=SC2329

set -euo pipefail
# Never leave Python bytecode in the tree: compiled test constants can hold the
# synthetic secrets that the tests assemble at run time, and gitleaks dir scans them.
export PYTHONDONTWRITEBYTECODE=1
# Until the tools directory has been verified, nothing from it may run. Work with a
# system-only PATH (and no external commands) first; the caller's PATH comes back below.
CALLER_PATH="$PATH"
PATH=/usr/bin:/bin
here="${BASH_SOURCE[0]}"
[[ "$here" == */* ]] && here="${here%/*}" || here=.
cd "$here/.."
unset here

FD_TOOLS_BIN="${FD_TOOLS_BIN:-${XDG_DATA_HOME:-$HOME/.local/share}/faithful-directory/bin}"
export FD_TOOLS_BIN

CI_MODE=false
[[ "${CI:-}" == "true" ]] && CI_MODE=true
FORMAT=text
[[ "${GITHUB_ACTIONS:-}" == "true" ]] && FORMAT=github

# The tools directory goes first on PATH and CI restores it from a cache: refuse to run
# anything if it holds a file the manifest does not list. The verifier runs under an
# absolute interpreter and its own system PATH, so a planted bin/bash cannot run it.
if $CI_MODE && [[ "${1:-}" != list ]]; then
  /bin/bash scripts/verify_tools_dir.sh >&2 || exit 1
fi

export PATH="$FD_TOOLS_BIN:$CALLER_PATH"
MODULE="github.com/faithful-oversight/faithful-directory"

# --- helpers -----------------------------------------------------------------

note() { echo "$*"; }
fail() { echo "::error::$*" >&2; return 1; }

# summary: append stdin to the job summary. Without one, still read stdin, so a
# writer upstream in a pipeline never gets SIGPIPE (which pipefail turns into a failure).
summary() {
  if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
    cat >> "$GITHUB_STEP_SUMMARY"
  else
    cat > /dev/null
  fi
}

# need <tool>: succeed if the tool is on PATH. Otherwise, in CI, fail the stage;
# locally, record a skip. Use as: need tool || return "$NEED_RC"
NEED_RC=0
need() {
  command -v "$1" >/dev/null 2>&1 && return 0
  if $CI_MODE; then
    echo "::error::required tool is not installed in CI: $1" >&2
    NEED_RC=1
  else
    echo "SKIPPED (tool unavailable): $1 (install the pinned tools with: make tools)"
    [[ -z "${FD_SKIP_FILE:-}" ]] || echo "$1" >> "$FD_SKIP_FILE"
    NEED_RC=0
  fi
  return 1
}

# need_host <host>...: the stage talks to these hosts. In CI an unreachable host is a
# failure; locally (sandboxes, airplanes) the stage is skipped and recorded. Any HTTP
# response counts as reachable, including 4xx; only a connect/TLS/proxy failure does not.
need_host() {
  local h
  for h in "$@"; do
    if [[ "${FD_OFFLINE:-0}" != "1" ]] && curl -sS -o /dev/null --max-time 8 "https://$h/" 2>/dev/null; then
      continue
    fi
    if $CI_MODE; then
      echo "::error::required network host is unreachable in CI: $h" >&2
      NEED_RC=1
    else
      echo "SKIPPED (network unavailable): $h"
      [[ -z "${FD_SKIP_FILE:-}" ]] || echo "$h" >> "$FD_SKIP_FILE"
      NEED_RC=0
    fi
    return 1
  done
  return 0
}

# repo_files <pathspec>...: NUL-separated tracked-or-new files (not ignored) that exist.
repo_files() {
  local f
  if git rev-parse --git-dir >/dev/null 2>&1; then
    git ls-files -z --cached --others --exclude-standard -- "$@" |
      while IFS= read -r -d '' f; do [[ -f "$f" ]] && printf '%s\0' "$f"; done
  else
    echo "::error::not a git checkout" >&2
    return 1
  fi
}

have_go_files() { [[ -n "$(git ls-files --cached --others --exclude-standard -- '*.go' | head -n 1)" ]]; }

fdlint() { go run ./tools/fdlint "$@"; }

# Race detection needs cgo and a C compiler. CI has both; locally, fall back.
race_flag() {
  if [[ "${CGO_ENABLED:-1}" == "0" ]] || ! command -v "${CC:-gcc}" >/dev/null 2>&1; then
    if $CI_MODE; then
      echo "::error::the race detector needs cgo and a C compiler in CI" >&2
      return 1
    fi
    echo "NOTE: no C compiler; running without -race (CI always uses -race)" >&2
    return 0
  fi
  echo "-race"
}

# Commands (main packages) under cmd/, as ./cmd/<name>.
list_mains() {
  go list -f '{{if eq .Name "main"}}{{.ImportPath}}{{end}}' ./cmd/... 2>/dev/null |
    sed "s#^$MODULE#.#" | sort || true
}

source_date_epoch() {
  if [[ -n "${SOURCE_DATE_EPOCH:-}" ]]; then echo "$SOURCE_DATE_EPOCH"; return; fi
  git log -1 --format=%ct 2>/dev/null || fail "set SOURCE_DATE_EPOCH or run inside a git checkout"
}

build_version() {
  if [[ -n "${FD_VERSION:-}" ]]; then echo "$FD_VERSION"; return; fi
  git describe --tags --always --dirty 2>/dev/null || echo "0.0.0-dev"
}

TARGETS=(linux/amd64 linux/arm64 windows/amd64 windows/arm64 darwin/amd64 darwin/arm64)

# build_into <dir>: cross-compile every command for every target, reproducibly.
build_into() {
  local out="$1" epoch version commit date target os arch main name ext ldflags
  local -a mains
  mapfile -t mains < <(list_mains)
  [[ ${#mains[@]} -gt 0 ]] || { echo "::error::no command packages under cmd/" >&2; return 1; }
  epoch="$(source_date_epoch)"
  version="$(build_version)"
  commit="$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  date="$(date -u -d "@$epoch" +%Y-%m-%dT%H:%M:%SZ)"
  ldflags="-s -w -buildid= -X $MODULE/internal/version.Version=$version"
  ldflags+=" -X $MODULE/internal/version.Commit=$commit -X $MODULE/internal/version.Date=$date"
  rm -rf "$out"
  mkdir -p "$out"
  for target in "${TARGETS[@]}"; do
    os="${target%/*}"
    arch="${target#*/}"
    ext=""
    [[ "$os" == windows ]] && ext=".exe"
    for main in "${mains[@]}"; do
      name="$(basename "$main")"
      CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" SOURCE_DATE_EPOCH="$epoch" \
        go build -trimpath -buildvcs=false -mod=readonly -ldflags "$ldflags" \
        -o "$out/${name}_${os}_${arch}${ext}" "$main" || return 1
    done
  done
}

binary_names() { (cd "$1" && find . -maxdepth 1 -type f ! -name 'SHA256SUMS' ! -name '*.json' -printf '%f\n' | LC_ALL=C sort); }

# --- stages ------------------------------------------------------------------

# hygiene
stage_fmt() {
  have_go_files || { note "no Go files yet"; return 0; }
  local bad
  bad="$(gofmt -s -l .)"
  if [[ -n "$bad" ]]; then
    echo "$bad" >&2
    gofmt -s -d . >&2 || true
    fail "gofmt -s found unformatted files (run: make fmt)"
  fi
  note "gofmt -s: clean"
}

stage_imports() {
  have_go_files || { note "no Go files yet"; return 0; }
  need golangci-lint || return "$NEED_RC"
  golangci-lint fmt --diff
}

stage_mod() {
  go mod verify
  go mod tidy -diff || fail "go.mod or go.sum is not tidy (run: go mod tidy)"
  note "go.mod and go.sum are tidy"
}

stage_vet() {
  have_go_files || { note "no Go files yet"; return 0; }
  go vet ./...
}

stage_spdx() { fdlint spdx -format "$FORMAT"; }

stage_reuse() {
  need reuse || return "$NEED_RC"
  reuse lint
}

stage_fdlint() { fdlint rules -policy tools/fdlint-policy.txt -format "$FORMAT"; }

# lint
stage_lint() {
  have_go_files || { note "no Go files yet"; return 0; }
  need golangci-lint || return "$NEED_RC"
  local have want
  have="$(golangci-lint version --short 2>/dev/null || golangci-lint --version | awk '{print $4}')"
  want="$(sed -n 's/^GOLANGCI_LINT_VERSION=//p' tools/versions.env)"
  if [[ "${have#v}" != "$want" ]]; then
    note "NOTE: golangci-lint $have is installed; CI pins $want (make tools installs the pinned one)"
  fi
  golangci-lint run --timeout 10m ./...
}

# tests
stage_test() {
  have_go_files || { note "no Go files yet"; return 0; }
  local race
  race="$(race_flag)" || return 1
  # shellcheck disable=SC2086 # race is empty or a single flag
  go test $race -shuffle=on -count=1 -timeout 25m -covermode=atomic -coverprofile=coverage.out ./...
  local table
  table="$(fdlint coverage -profile coverage.out -thresholds tools/coverage-thresholds.txt 2>&1)" && rc=0 || rc=$?
  echo "$table"
  { echo "### Coverage"; echo '```'; echo "$table"; echo '```'; } | summary
  return "$rc"
}

stage_test-portable() {
  have_go_files || { note "no Go files yet"; return 0; }
  go vet ./...
  go test -shuffle=on -count=1 -timeout 20m ./...
}

stage_flake() {
  have_go_files || { note "no Go files yet"; return 0; }
  local race
  race="$(race_flag)" || return 1
  # shellcheck disable=SC2086
  go test $race -shuffle=on -count=3 -timeout 50m ./...
}

# fuzz_one runs one fuzz target. Go's fuzzer sometimes ends a clean run with
# "context deadline exceeded" when a worker is busy at the deadline; no input
# fails and none is written. That case alone is run once more, and a second
# such ending fails the stage. A real failure writes its input under
# testdata/fuzz and is never retried.
fuzz_one() {
  local dir="$1" name="$2" fuzztime="$3" log attempt
  log="$(mktemp)"
  for attempt in 1 2; do
    if go test -run='^$' -fuzz="^${name}\$" -fuzztime="$fuzztime" "$dir" > "$log" 2>&1; then
      cat "$log"
      rm -f "$log"
      return 0
    fi
    cat "$log"
    if [[ $attempt -eq 1 ]] && grep -q 'context deadline exceeded' "$log" \
      && ! grep -q 'Failing input written to' "$log"; then
      note "$name ended with Go's fuzz deadline error and no failing input; running it once more"
      continue
    fi
    break
  done
  rm -f "$log"
  return 1
}

stage_fuzz() {
  have_go_files || { note "no Go files yet"; return 0; }
  local fuzztime="${FD_FUZZ_TIME:-20s}" found=0 rc=0 f dir name
  local -a files
  mapfile -d '' files < <(grep -rlZE --include='*_test.go' --exclude-dir=.git --exclude-dir=testdata \
    '^func Fuzz[A-Za-z0-9_]*\(' . || true)
  for f in "${files[@]}"; do
    dir="$(dirname "$f")"
    while read -r name; do
      [[ -n "$name" ]] || continue
      found=$((found + 1))
      note "fuzzing $dir $name for $fuzztime"
      fuzz_one "$dir" "$name" "$fuzztime" || rc=1
    done < <(grep -hoE '^func Fuzz[A-Za-z0-9_]*\(' "$f" | sed -E 's/^func (Fuzz[A-Za-z0-9_]*)\(/\1/')
  done
  if [[ $found -eq 0 ]]; then
    note "no Fuzz targets found yet (every parser and untrusted-input function needs one)"
  else
    note "fuzzed $found target(s) for $fuzztime each"
  fi
  return "$rc"
}

stage_audit-catalog() {
  if [[ ! -d internal/audit ]]; then
    note "internal/audit does not exist yet; nothing to check"
    return 0
  fi
  local log rc=0 prefix
  log="$(mktemp)"
  go test ./internal/audit/... -run 'TestCatalog|TestCompliance|TestNoSecrets' -count=1 -v > "$log" 2>&1 || rc=$?
  cat "$log"
  if [[ $rc -ne 0 ]]; then
    rm -f "$log"
    fail "audit catalog tests failed"
    return 1
  fi
  # Passing is not enough: each family of tests must exist and have run, so deleting
  # the tests cannot turn this check green.
  for prefix in TestCatalog TestCompliance TestNoSecrets; do
    if ! grep -Eq "^--- PASS: ${prefix}" "$log"; then
      rm -f "$log"
      fail "no passing ${prefix}* test ran in internal/audit. The audit package must provide TestCatalog*, TestCompliance* and TestNoSecrets* (see docs/engineering/pipeline.md)"
      return 1
    fi
  done
  rm -f "$log"
  note "audit catalog, compliance mapping and no-secrets tests ran and passed"
}

# security
stage_govulncheck() {
  have_go_files || { note "no Go files yet"; return 0; }
  need govulncheck || return "$NEED_RC"
  need_host vuln.go.dev || return "$NEED_RC"
  govulncheck ./...
}

stage_gitleaks() {
  need gitleaks || return "$NEED_RC"
  gitleaks git --redact --no-banner --exit-code 1 .
  gitleaks dir --redact --no-banner --exit-code 1 .
}

stage_osv() {
  need osv-scanner || return "$NEED_RC"
  need_host api.osv.dev || return "$NEED_RC"
  local -a args=(scan source --config tools/osv-scanner.toml --lockfile go.mod)
  [[ -f web/package-lock.json ]] && args+=(--lockfile web/package-lock.json)
  args+=(--lockfile requirements.txt:tools/requirements/lint.txt)
  args+=(--lockfile requirements.txt:tools/requirements/semgrep.txt)
  local rc=0
  osv-scanner "${args[@]}" || rc=$?
  if [[ $rc -eq 128 ]] && ! grep -Eq '^\s*(require\s|\S+\s+v[0-9])' go.mod; then
    note "osv-scanner found no packages, and go.mod requires none (standard library only)"
    return 0
  fi
  return "$rc"
}

stage_trivy() {
  need trivy || return "$NEED_RC"
  need_host mirror.gcr.io ghcr.io || return "$NEED_RC"
  trivy fs --scanners vuln,secret,misconfig --severity HIGH,CRITICAL --exit-code 1 \
    --no-progress --skip-version-check --skip-java-db-update --skip-dirs .git .
}

stage_semgrep() {
  need semgrep || return "$NEED_RC"
  need_host semgrep.dev || return "$NEED_RC"
  semgrep scan --config p/golang --config p/secrets --config p/github-actions \
    --error --metrics=off --disable-version-check --quiet \
    --exclude .git --exclude node_modules .
}

stage_licenses() {
  have_go_files || { note "no Go files yet"; return 0; }
  if grep -Eq '^\s*(require\s|\S+\s+v[0-9])' go.mod; then
    go mod download
  fi
  fdlint licenses -policy tools/license-policy.txt
}

# workflows and configuration
stage_actionlint() {
  need actionlint || return "$NEED_RC"
  actionlint
}

stage_zizmor() {
  need zizmor || return "$NEED_RC"
  # Online audits (known-vulnerable actions, for example) need a valid GitHub
  # token, which zizmor reads from any of three variables. Without one, run the
  # offline audits only, and remove the variables: zizmor rejects an empty one
  # even with --offline.
  local token="${GH_TOKEN:-${GITHUB_TOKEN:-${ZIZMOR_GITHUB_TOKEN:-}}}"
  local -a mode=()
  local out rc=0
  [[ -n "$token" ]] || mode=(--offline)
  out="$(mktemp)"
  (
    [[ -n "$token" ]] || unset GH_TOKEN GITHUB_TOKEN ZIZMOR_GITHUB_TOKEN
    RUST_BACKTRACE=0 zizmor ${mode[@]+"${mode[@]}"} --persona=auditor --min-severity=low .github
  ) > "$out" 2>&1 || rc=$?
  if [[ $rc -eq 1 ]] && ! $CI_MODE && [[ ${#mode[@]} -eq 0 ]]; then
    # Locally, a rejected token or no route to github.com is not a reason to fail:
    # fall back to the offline audits. CI never falls back.
    note "NOTE: zizmor's online audits failed; running the offline audits only (CI runs both)"
    rc=0
    (
      unset GH_TOKEN GITHUB_TOKEN ZIZMOR_GITHUB_TOKEN
      RUST_BACKTRACE=0 zizmor --offline --persona=auditor --min-severity=low .github
    ) > "$out" 2>&1 || rc=$?
  fi
  if [[ $rc -eq 1 ]]; then
    # Exit code 1 means zizmor could not finish; findings use higher codes.
    sed '/^Stack backtrace:/,$d' "$out" >&2
    {
      echo "zizmor could not finish its online audits. The usual cause is a GH_TOKEN"
      echo "(or GITHUB_TOKEN) that GitHub rejects, or no route to github.com. Fix the"
      echo "token, or unset GH_TOKEN and GITHUB_TOKEN to run only the offline audits."
    } >&2
  else
    cat "$out"
  fi
  rm -f "$out"
  return "$rc"
}

stage_yamllint() {
  need yamllint || return "$NEED_RC"
  yamllint --strict -c .yamllint.yml .
}

stage_shellcheck() {
  need shellcheck || return "$NEED_RC"
  local -a files
  mapfile -d '' files < <(repo_files '*.sh')
  [[ ${#files[@]} -gt 0 ]] || { note "no shell scripts"; return 0; }
  shellcheck --external-sources --severity=style "${files[@]}"
}

stage_dockerlint() {
  local -a files
  mapfile -d '' files < <(repo_files 'Dockerfile' '*/Dockerfile' 'Dockerfile.*' '*/Dockerfile.*' '*.Dockerfile')
  if [[ ${#files[@]} -eq 0 ]]; then
    note "no Dockerfile in the repository; nothing to lint"
    return 0
  fi
  need hadolint || return "$NEED_RC"
  hadolint "${files[@]}"
}

stage_helm() {
  if [[ ! -d deploy/helm ]]; then
    note "no deploy/helm directory; nothing to lint"
    return 0
  fi
  need helm || return "$NEED_RC"
  need kubeconform || return "$NEED_RC"
  local chart
  while IFS= read -r chart; do
    helm lint --strict "$(dirname "$chart")"
    helm template ci "$(dirname "$chart")" | kubeconform -strict -summary -ignore-missing-schemas
  done < <(find deploy/helm -name Chart.yaml | sort)
}

stage_workflow-policy() {
  need fd-python || return "$NEED_RC"
  fd-python -I -B scripts/check_workflow_policy.py
}

stage_pipeline-test() {
  need fd-python || return "$NEED_RC"
  fd-python -I -B -m unittest discover -s scripts/tests -t scripts/tests -v
}

# docs
stage_markdown() {
  need pymarkdown || return "$NEED_RC"
  local -a docs
  mapfile -d '' docs < <(repo_files '*.md' ':!:LICENSES/*')
  pymarkdown --config .pymarkdown.json scan "${docs[@]}"
}

stage_codespell() {
  need codespell || return "$NEED_RC"
  repo_files | xargs -0 codespell --config .codespellrc --
}

stage_vale() {
  need vale || return "$NEED_RC"
  # Pinned, checksum-verified styles. `vale sync` would fetch the newest release unchecked.
  scripts/install_vale_styles.sh > /dev/null
  local -a docs
  mapfile -d '' docs < <(repo_files '*.md' ':!:LICENSES/*')
  vale --minAlertLevel=warning "${docs[@]}"
}

# The end-state preview: the committed HTML must equal a fresh build, the font files must match
# their recorded SHA-256, and every design-token pair must meet WCAG AA. Standard library only, no
# browser. The browser and axe-core check (check.py) is a manual check; see docs/design/end-state-spec.md.
stage_preview() {
  need fd-python || return "$NEED_RC"
  local src=docs/design/end-state-src
  fd-python -I -B "$src/build.py" --check-fonts
  fd-python -I -B "$src/build.py" --check
  fd-python -I -B "$src/contrast.py"
}

stage_links() {
  need lychee || return "$NEED_RC"
  local -a mode=(--offline)
  [[ "${FD_LINKS:-}" == "full" ]] && mode=()
  local -a docs
  mapfile -d '' docs < <(repo_files '*.md' ':!:LICENSES/*')
  lychee --config lychee.toml --no-progress "${mode[@]}" "${docs[@]}"
}

# build and package
stage_build() {
  have_go_files || { note "no Go files yet"; return 0; }
  # Every package must compile and vet for every operating system we ship.
  local target os arch rc=0
  for target in "${TARGETS[@]}"; do
    os="${target%/*}"
    arch="${target#*/}"
    CGO_ENABLED=0 GOOS="$os" GOARCH="$arch" go build ./... || { echo "::error::go build ./... failed for $target" >&2; rc=1; }
  done
  for os in windows darwin; do
    CGO_ENABLED=0 GOOS="$os" GOARCH=amd64 go vet ./... || { echo "::error::go vet failed for $os" >&2; rc=1; }
  done
  [[ $rc -eq 0 ]] || return 1
  if [[ -z "$(list_mains)" ]]; then
    note "no command packages under cmd/ yet; nothing to build"
    rm -rf dist
    return 0
  fi
  build_into dist
  note "built $(binary_names dist | wc -l) binaries into dist/"
}

stage_repro() {
  [[ -d dist ]] && [[ -n "$(binary_names dist)" ]] || { note "no binaries built; nothing to compare"; return 0; }
  local -a names
  mapfile -t names < <(binary_names dist)
  build_into build/rebuild
  if ! diff <(cd dist && sha256sum -- "${names[@]}") <(cd build/rebuild && sha256sum -- "${names[@]}") >&2; then
    fail "a second build produced different bytes; the build is not reproducible"
    return 1
  fi
  note "second build matches byte for byte (${#names[@]} binaries)"
  rm -rf build/rebuild
}

stage_sbom() {
  [[ -d dist ]] && [[ -n "$(binary_names dist)" ]] || { note "no binaries built; no SBOM to write"; return 0; }
  need cyclonedx-gomod || return "$NEED_RC"
  local main name out
  local -a mains
  mapfile -t mains < <(list_mains)
  for main in "${mains[@]}"; do
    name="$(basename "$main")"
    out="dist/sbom-${name}.cdx.json"
    CGO_ENABLED=0 cyclonedx-gomod app -json -std -licenses -noserial -notimestamp \
      -main "${main#./}" -output "$out" .
    python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); assert d["bomFormat"]=="CycloneDX" and d["components"] is not None' "$out"
  done
  CGO_ENABLED=0 cyclonedx-gomod mod -json -licenses -noserial -notimestamp -output dist/sbom-module.cdx.json .
  note "wrote CycloneDX SBOMs to dist/"
}

stage_binsize() {
  [[ -d dist ]] && [[ -n "$(binary_names dist)" ]] || { note "no binaries built; no size report"; return 0; }
  local budget="${FD_MAX_BINARY_MB:-60}" over=0 name size report
  report="| binary | MiB |"$'\n'"|---|---|"
  while read -r name; do
    size="$(stat -c %s "dist/$name")"
    report+=$'\n'"| $name | $(awk -v s="$size" 'BEGIN{printf "%.2f", s/1048576}') |"
    [[ $size -le $((budget * 1048576)) ]] || over=1
  done < <(binary_names dist)
  echo "$report"
  { echo "### Binary sizes"; echo "$report"; } | summary
  [[ $over -eq 0 ]] || fail "a binary is larger than the ${budget} MiB budget (FD_MAX_BINARY_MB)"
}

stage_sums() {
  [[ -d dist ]] && [[ -n "$(binary_names dist)" ]] || { note "no binaries built; no checksums"; return 0; }
  (
    cd dist
    rm -f SHA256SUMS
    LC_ALL=C find . -maxdepth 1 -type f -printf '%f\n' | LC_ALL=C sort | xargs sha256sum -- > ../build-sha256sums.tmp
    mv ../build-sha256sums.tmp SHA256SUMS
  )
  scripts/verify_artifacts.sh dist
}

# nightly only
stage_mutation() {
  have_go_files || { note "no Go files yet"; return 0; }
  need gremlins || return "$NEED_RC"
  mkdir -p build
  gremlins unleash --workers 2 --timeout-coefficient 5 \
    --threshold-efficacy "${FD_MUTATION_MIN_EFFICACY:-0}" \
    -E '_test\.go$' -E '^tools/' -o build/mutation.json .
}

# pull requests
pr_range() {
  local base="${FD_BASE_SHA:-}"
  # CI must be told the base explicitly; guessing it could check an empty range.
  if [[ -z "$base" ]] && ! $CI_MODE; then
    base="$(git merge-base HEAD origin/main 2>/dev/null || git merge-base HEAD main 2>/dev/null || true)"
  fi
  [[ -n "$base" ]] || return 1
  PR_BASE="$base"
  PR_HEAD="${FD_HEAD_SHA:-HEAD}"
}

stage_pr-title() {
  if [[ -z "${PR_TITLE:-}" ]]; then
    if $CI_MODE; then fail "PR_TITLE is not set"; return 1; fi
    note "SKIPPED (not a pull request context): set PR_TITLE to check a title"
    return 0
  fi
  scripts/check_pr_title.sh "$PR_TITLE"
}

stage_dco() {
  if ! pr_range; then
    if $CI_MODE; then fail "cannot determine the base commit"; return 1; fi
    note "SKIPPED (no base branch to compare with): set FD_BASE_SHA"
    return 0
  fi
  scripts/check_dco.sh "$PR_BASE" "$PR_HEAD"
}

stage_changelog() {
  if ! pr_range; then
    if $CI_MODE; then fail "cannot determine the base commit"; return 1; fi
    note "SKIPPED (no base branch to compare with): set FD_BASE_SHA"
    return 0
  fi
  scripts/check_changelog.sh "$PR_BASE" "$PR_HEAD"
}

stage_pr-size() {
  if ! pr_range; then
    if $CI_MODE; then fail "cannot determine the base commit"; return 1; fi
    note "SKIPPED (no base branch to compare with): set FD_BASE_SHA"
    return 0
  fi
  scripts/check_pr_size.sh "$PR_BASE" "$PR_HEAD"
}

# release
stage_release-preflight() {
  need fd-python || return "$NEED_RC"
  fd-python -I -B scripts/release_preflight.py --version "${FD_VERSION:?set FD_VERSION to the release version}" "${FD_NOTES_FILE:-release-notes.md}"
}

# --- groups ------------------------------------------------------------------

declare -A GROUPS_=(
  [hygiene]="fmt imports mod vet spdx reuse fdlint"
  [security-deps]="govulncheck osv trivy licenses"
  [security-code]="gitleaks semgrep"
  [security]="security-deps security-code"
  [config]="actionlint zizmor yamllint shellcheck dockerlint helm workflow-policy pipeline-test"
  [docs]="markdown codespell vale links preview"
  [package]="build repro sbom binsize sums"
  [pr]="pr-title dco changelog pr-size"
  [nightly]="flake mutation"
  [all]="hygiene lint test audit-catalog fuzz security config docs package pr"
)

expand() {
  local item
  for item in "$@"; do
    if [[ -n "${GROUPS_[$item]:-}" ]]; then
      # shellcheck disable=SC2086 # a group's members are space-separated words
      expand ${GROUPS_[$item]}
    else
      echo "$item"
    fi
  done
}

list_stages() {
  echo "groups:"
  for g in "${!GROUPS_[@]}"; do echo "  $g: ${GROUPS_[$g]}"; done | sort
  echo "stages:"
  declare -F | sed -n 's/^declare -f stage_/  /p' | sort
}

# --- main --------------------------------------------------------------------

# Each stage runs in its own bash so `set -e` applies inside it in full.
if [[ "${1:-}" == "__stage" ]]; then
  "stage_$2"
  exit $?
fi

[[ $# -gt 0 ]] || { echo "usage: $0 <stage-or-group>... | all | list" >&2; exit 2; }
if [[ "$1" == "list" ]]; then list_stages; exit 0; fi

mapfile -t STAGES < <(expand "$@" | awk '!seen[$0]++')
for s in "${STAGES[@]}"; do
  declare -F "stage_${s}" > /dev/null || { echo "unknown stage: ${s} (see: $0 list)" >&2; exit 2; }
done

FD_SKIP_FILE="$(mktemp)"
export FD_SKIP_FILE
trap 'rm -f "$FD_SKIP_FILE"' EXIT

declare -a results=()
failed=0
for s in "${STAGES[@]}"; do
  echo "::group::${s}"
  rc=0
  skips_before=$(wc -l < "$FD_SKIP_FILE")
  bash "${BASH_SOURCE[0]}" __stage "$s" || rc=$?
  echo "::endgroup::"
  skips_after=$(wc -l < "$FD_SKIP_FILE")
  if [[ $rc -eq 0 && $skips_after -gt $skips_before ]]; then
    # A stage that skipped its main tool or host did not check anything: never report it as PASS.
    results+=("SKIP  $s ($(tail -n "$((skips_after - skips_before))" "$FD_SKIP_FILE" | sort -u | tr '\n' ' ' | sed 's/ $//'))")
  elif [[ $rc -eq 0 ]]; then
    results+=("PASS  $s")
  else
    results+=("FAIL  $s")
    failed=1
  fi
done

echo
echo "== check summary =="
printf '%s\n' "${results[@]}"
if [[ -s "$FD_SKIP_FILE" ]]; then
  echo "Skipped (tool or network unavailable): $(sort -u "$FD_SKIP_FILE" | tr '\n' ' ')"
fi
{ echo "### check.sh summary"; echo '```'; printf '%s\n' "${results[@]}"; echo '```'; } | summary
exit "$failed"
