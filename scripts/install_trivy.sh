#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned trivy release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_trivy.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 trivy

version="$TRIVY_VERSION"
asset="trivy_${version}_Linux-64bit.tar.gz"
base="https://github.com/aquasecurity/trivy/releases/download/v${version}"
fd_install "trivy" "$version" "$TRIVY_SHA256" "$base/$asset" "$asset" "$base/trivy_${version}_checksums.txt" "trivy" archive
fd_publish_path
