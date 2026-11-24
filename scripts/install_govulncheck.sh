#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install govulncheck at the version pinned in tools/versions.env.
#
# The Go project publishes no govulncheck binaries, so this builds it from source
# with `go install`. The Go toolchain verifies every module it downloads against
# the public checksum database (GOSUMDB stays at its default; never set it to off
# or GOFLAGS=-insecure), and the version below is an exact tag, never "latest".
# A repeat run on a developer machine does nothing once the marker file exists. In CI the
# marker is never trusted (a restored cache could hold anything), so it always rebuilds.
#
# Usage: scripts/install_govulncheck.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions

version="$GOVULNCHECK_VERSION"
marker="$FD_TOOLS_BIN/.installed/govulncheck-${version}"
if ! fd_in_ci && [[ -x "$FD_TOOLS_BIN/govulncheck" && -f "$marker" ]]; then
  echo "govulncheck $version already installed"
  fd_publish_path
  exit 0
fi
command -v go >/dev/null 2>&1 || fd_die "go is required to build govulncheck"
mkdir -p "$FD_TOOLS_BIN/.installed"
GOBIN="$FD_TOOLS_BIN" GOFLAGS=-mod=mod CGO_ENABLED=0 \
  go install "golang.org/x/vuln/cmd/govulncheck@v${version}" ||
  fd_die "go install govulncheck v${version} failed (is the Go module proxy reachable?)"
rm -f "$FD_TOOLS_BIN/.installed/govulncheck-"*
: > "$marker"
"$FD_TOOLS_BIN/govulncheck" -version
fd_publish_path
