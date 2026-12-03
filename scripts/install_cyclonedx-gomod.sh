#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned cyclonedx-gomod release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_cyclonedx-gomod.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 cyclonedx-gomod

version="$CYCLONEDX_GOMOD_VERSION"
asset="cyclonedx-gomod_${version}_linux_amd64.tar.gz"
base="https://github.com/CycloneDX/cyclonedx-gomod/releases/download/v${version}"
fd_install "cyclonedx-gomod" "$version" "$CYCLONEDX_GOMOD_SHA256" "$base/$asset" "$asset" "$base/cyclonedx-gomod_${version}_checksums.txt" "cyclonedx-gomod" archive
fd_publish_path
