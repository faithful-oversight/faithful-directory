#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned gremlins release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_gremlins.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 gremlins

version="$GREMLINS_VERSION"
asset="gremlins_${version}_linux_amd64.tar.gz"
base="https://github.com/go-gremlins/gremlins/releases/download/v${version}"
fd_install "gremlins" "$version" "$GREMLINS_SHA256" "$base/$asset" "$asset" "$base/checksums.txt" "gremlins" archive
fd_publish_path
