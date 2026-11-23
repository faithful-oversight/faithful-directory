#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install every pinned tool that scripts/check.sh can use, for local development.
# CI jobs install only what they need. Set FD_TOOLS_BIN to change the destination.
#
# Usage: scripts/install_all.sh [--no-semgrep] [--no-govulncheck]

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"

semgrep=true
govuln=true
for arg in "$@"; do
  case "$arg" in
    --no-semgrep) semgrep=false ;;
    --no-govulncheck) govuln=false ;;
    *) echo "usage: $0 [--no-semgrep] [--no-govulncheck]" >&2; exit 2 ;;
  esac
done

for tool in golangci-lint gitleaks osv-scanner trivy actionlint hadolint kubeconform \
  vale lychee cyclonedx-gomod cosign gremlins scorecard; do
  "$here/install_$tool.sh"
done
"$here/install_pytools.sh" lint
[[ "$semgrep" == false ]] || "$here/install_pytools.sh" semgrep
[[ "$govuln" == false ]] || "$here/install_govulncheck.sh"
