#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned actionlint release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_actionlint.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 actionlint

version="$ACTIONLINT_VERSION"
asset="actionlint_${version}_linux_amd64.tar.gz"
base="https://github.com/rhysd/actionlint/releases/download/v${version}"
fd_install "actionlint" "$version" "$ACTIONLINT_SHA256" "$base/$asset" "$asset" "$base/actionlint_${version}_checksums.txt" "actionlint" archive
fd_publish_path
