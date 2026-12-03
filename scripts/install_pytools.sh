#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Install the pinned Python command-line tools into a private virtual environment.
# Every package, direct or indirect, is pinned with hashes in tools/requirements/
# and pip refuses anything else (--require-hashes). Entry points are linked into
# FD_TOOLS_BIN, and `fd-python` links to the environment's interpreter.
#
#   lint     reuse, codespell, yamllint, pymarkdown, shellcheck, zizmor
#   semgrep  semgrep (large; install only where it runs)
#
# Usage: scripts/install_pytools.sh [lint|semgrep]...   (default: lint)

set -euo pipefail
# shellcheck source=scripts/install_lib.sh
. "$(dirname "$0")/install_lib.sh"

command -v python3 >/dev/null 2>&1 || fd_die "python3 is required"
[[ $# -gt 0 ]] || set -- lint

declare -A links=(
  [lint]="reuse codespell yamllint pymarkdown shellcheck zizmor"
  [semgrep]="semgrep pysemgrep"
)

for group in "$@"; do
  [[ -n "${links[$group]:-}" ]] || fd_die "unknown tool group '$group' (lint, semgrep)"
  req="$FD_ROOT/tools/requirements/$group.txt"
  [[ -f "$req" ]] || fd_die "$req not found"
  venv="$(dirname "$FD_TOOLS_BIN")/venv-$group"
  digest="$(fd_sha256 "$req")"
  marker="$FD_TOOLS_BIN/.installed/py-$group-$digest"
  if ! fd_in_ci && [[ -f "$marker" && -x "$venv/bin/python" ]]; then
    echo "python tools '$group' already installed"
    continue
  fi
  rm -rf "$venv"
  python3 -m venv "$venv"
  PIP_DISABLE_PIP_VERSION_CHECK=1 "$venv/bin/python" -m pip install --quiet \
    --require-hashes --no-deps --only-binary=:all: -r "$req"
  mkdir -p "$FD_TOOLS_BIN/.installed"
  for tool in ${links[$group]}; do
    [[ -x "$venv/bin/$tool" ]] || fd_die "$group: $venv/bin/$tool was not installed"
    ln -sf "$venv/bin/$tool" "$FD_TOOLS_BIN/$tool"
  done
  [[ "$group" != lint ]] || ln -sf "$venv/bin/python" "$FD_TOOLS_BIN/fd-python"
  rm -f "$FD_TOOLS_BIN/.installed/py-$group-"*
  : > "$marker"
  echo "installed python tools '$group' into $venv"
done
fd_publish_path
