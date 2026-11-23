#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned kubeconform release (version and SHA-256 in tools/versions.env).
# Usage: scripts/install_kubeconform.sh

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"
fd_load_versions
fd_require_linux_amd64 kubeconform

version="$KUBECONFORM_VERSION"
asset="kubeconform-linux-amd64.tar.gz"
base="https://github.com/yannh/kubeconform/releases/download/v${version}"
fd_install "kubeconform" "$version" "$KUBECONFORM_SHA256" "$base/$asset" "$asset" "$base/CHECKSUMS" "kubeconform" archive
fd_publish_path
