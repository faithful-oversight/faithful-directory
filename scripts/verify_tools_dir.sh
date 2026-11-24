#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Fail if the tools directory holds anything tools/tools-manifest.txt does not list.
#
# The bin/ directory is placed first on PATH, and CI restores it from a cache, so an
# unexpected file there could shadow git, curl or sha256sum in every later step.
# Also checked: bin/ entries are regular files or symlinks into one of our virtual
# environments (never anywhere else), and the cache holds no setuid files.
#
# Usage: scripts/verify_tools_dir.sh [<tools-root>]
#   The default root is the parent of FD_TOOLS_BIN.

set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
manifest="${FD_TOOLS_MANIFEST:-$here/../tools/tools-manifest.txt}"
bin_dir="${FD_TOOLS_BIN:-${XDG_DATA_HOME:-$HOME/.local/share}/faithful-directory/bin}"
root="${1:-$(dirname "$bin_dir")}"

[[ -f "$manifest" ]] || { echo "::error::manifest $manifest not found" >&2; exit 1; }
[[ -d "$bin_dir" ]] || { echo "no tools directory yet ($bin_dir); nothing to verify"; exit 0; }

declare -A allowed_bin=() allowed_root=()
while read -r kind name _; do
  case "$kind" in
    bin) allowed_bin[$name]=1 ;;
    root) allowed_root[$name]=1 ;;
    '' | '#'*) ;;
    *) echo "::error::bad manifest line: $kind $name" >&2; exit 1 ;;
  esac
done < "$manifest"

bad=0
unexpected() { echo "::error::unexpected entry in the tools directory: $1" >&2; bad=1; }

shopt -s nullglob dotglob
if [[ "$bin_dir" == "$root/bin" ]]; then # the standard layout; a custom FD_TOOLS_BIN has no known siblings
  for entry in "$root"/*; do
    [[ -n "${allowed_root[$(basename "$entry")]:-}" ]] || unexpected "$entry"
  done
fi
if [[ -d "$bin_dir" ]]; then
  for entry in "$bin_dir"/*; do
    name="$(basename "$entry")"
    if [[ -z "${allowed_bin[$name]:-}" ]]; then
      unexpected "$entry"
    elif [[ -L "$entry" ]]; then
      # The link's own target, one level (a venv's python is itself a link to the system one).
      target="$(readlink -- "$entry" || true)"
      case "$target" in
        "$root"/venv-*/bin/*) ;;
        *) unexpected "$entry (a symlink to $target, outside the virtual environments)" ;;
      esac
    elif [[ "$name" != .installed && "$name" != .assets && ! -f "$entry" ]]; then
      unexpected "$entry (not a regular file)"
    fi
  done
fi
if [[ -n "$(find "$root" -xdev \( -perm -4000 -o -perm -2000 \) -print -quit 2>/dev/null)" ]]; then
  echo "::error::the tools directory holds a setuid or setgid file" >&2
  bad=1
fi

[[ $bad -eq 0 ]] || exit 1
echo "tools directory matches the manifest"
