#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned gitleaks release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_gitleaks.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 gitleaks

version="$GITLEAKS_VERSION"
asset="gitleaks_${version}_linux_x64.tar.gz"
base="https://github.com/gitleaks/gitleaks/releases/download/v${version}"
fd_install "gitleaks" "$version" "$GITLEAKS_SHA256" "$base/$asset" "$asset" "$base/gitleaks_${version}_checksums.txt" "gitleaks" archive
fd_publish_path
