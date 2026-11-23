#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned vale release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_vale.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 vale

version="$VALE_VERSION"
asset="vale_${version}_Linux_64-bit.tar.gz"
base="https://github.com/vale-cli/vale/releases/download/v${version}"
fd_install "vale" "$version" "$VALE_SHA256" "$base/$asset" "$asset" "$base/vale_${version}_checksums.txt" "vale" archive
fd_publish_path
