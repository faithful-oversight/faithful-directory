#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned osv-scanner release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_osv-scanner.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 osv-scanner

version="$OSV_SCANNER_VERSION"
asset="osv-scanner_linux_amd64"
base="https://github.com/google/osv-scanner/releases/download/v${version}"
fd_install "osv-scanner" "$version" "$OSV_SCANNER_SHA256" "$base/$asset" "$asset" "$base/osv-scanner_SHA256SUMS" "osv-scanner" raw
fd_publish_path
