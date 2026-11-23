#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned lychee release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_lychee.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 lychee

version="$LYCHEE_VERSION"
asset="lychee-x86_64-unknown-linux-gnu.tar.gz"
base="https://github.com/lycheeverse/lychee/releases/download/lychee-v${version}"
fd_install "lychee" "$version" "$LYCHEE_SHA256" "$base/$asset" "$asset" "$base/lychee-x86_64-unknown-linux-gnu.tar.gz.sha256" "lychee" archive
fd_publish_path
