#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned golangci-lint release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_golangci-lint.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 golangci-lint

version="$GOLANGCI_LINT_VERSION"
asset="golangci-lint-${version}-linux-amd64.tar.gz"
base="https://github.com/golangci/golangci-lint/releases/download/v${version}"
fd_install "golangci-lint" "$version" "$GOLANGCI_LINT_SHA256" "$base/$asset" "$asset" "$base/golangci-lint-${version}-checksums.txt" "golangci-lint" archive
fd_publish_path
