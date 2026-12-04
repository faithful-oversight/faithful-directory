#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned cosign release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_cosign.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 cosign

version="$COSIGN_VERSION"
asset="cosign-linux-amd64"
base="https://github.com/sigstore/cosign/releases/download/v${version}"
fd_install "cosign" "$version" "$COSIGN_SHA256" "$base/$asset" "$asset" "$base/cosign_checksums.txt" "cosign" raw
fd_publish_path
