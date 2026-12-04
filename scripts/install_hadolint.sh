#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned hadolint release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_hadolint.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 hadolint

version="$HADOLINT_VERSION"
asset="hadolint-linux-x86_64"
base="https://github.com/hadolint/hadolint/releases/download/v${version}"
fd_install "hadolint" "$version" "$HADOLINT_SHA256" "$base/$asset" "$asset" "-" "hadolint" raw
fd_publish_path
