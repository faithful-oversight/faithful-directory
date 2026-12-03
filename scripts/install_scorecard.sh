#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned scorecard release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_scorecard.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 scorecard

version="$SCORECARD_VERSION"
asset="scorecard_${version}_linux_amd64.tar.gz"
base="https://github.com/ossf/scorecard/releases/download/v${version}"
fd_install "scorecard" "$version" "$SCORECARD_SHA256" "$base/$asset" "$asset" "$base/scorecard_checksums.txt" "scorecard" archive
fd_publish_path
