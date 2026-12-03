#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Shared functions for the install_<tool>.sh scripts. Source it; do not run it.
#
# Every third-party tool is downloaded from its GitHub release page at a pinned
# version and must match two checks before it is installed:
#
#   1. the SHA-256 pinned in tools/versions.env (the trust anchor), and
#   2. the SHA-256 the release itself publishes in its checksums file, when it has one.
#
# A mismatch of either stops the install. Installed tools go to FD_TOOLS_BIN
# (default ~/.local/share/faithful-directory/bin), never into the repository.
# A restored cache is never trusted on its own. Next to each tool the installer keeps
# the verified release asset; on every use it checks that asset's SHA-256 against
# tools/versions.env again and that the installed binary is byte-for-byte what the
# asset contains. A cache that fails either check is discarded and the tool is
# downloaded and verified afresh. The marker file only says an install was attempted.

# shellcheck shell=bash

FD_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
FD_TOOLS_BIN="${FD_TOOLS_BIN:-${XDG_DATA_HOME:-$HOME/.local/share}/faithful-directory/bin}"
FD_VERSIONS="${FD_VERSIONS:-$FD_ROOT/tools/versions.env}"

fd_err() {
  echo "::error::$*" >&2
}

fd_die() {
  fd_err "$@"
  exit 1
}

# Load tools/versions.env into this shell (every line is KEY=value).
fd_load_versions() {
  [[ -f "$FD_VERSIONS" ]] || fd_die "$FD_VERSIONS not found"
  set -a
  # shellcheck disable=SC1090
  . "$FD_VERSIONS"
  set +a
}

# The pinned checksums are for Linux amd64 only.
fd_require_linux_amd64() {
  local os arch
  os="$(uname -s)"
  arch="$(uname -m)"
  if [[ "$os" != "Linux" || ("$arch" != "x86_64" && "$arch" != "amd64") ]]; then
    fd_die "the installers support Linux amd64 only (this is $os $arch); install $1 yourself and put it on PATH"
  fi
}

fd_sha256() {
  sha256sum -- "$1" | cut -d' ' -f1
}

fd_fetch() {
  curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
    --retry 3 --retry-delay 2 --output "$2" "$1"
}

# Look up an asset's digest in a checksums file ("<sha256>  <name>" lines).
fd_checksum_for() {
  awk -v want="$2" '$2 == want || $2 == "*" want { print $1; exit }' "$1"
}

# fd_in_ci: true on a CI runner. Installers whose result cannot be re-checked against a
# pinned digest (a Go build, a Python virtual environment) never reuse a restored cache
# in CI: they rebuild from the pinned, hash-verified sources every time.
fd_in_ci() {
  [[ "${CI:-}" == "true" || "${GITHUB_ACTIONS:-}" == "true" ]]
}

# fd_extract_binary <asset-file> <binary-name> <archive|raw> <workdir>: print the path of the
# binary inside the asset (the asset itself for raw), or return 1.
fd_extract_binary() {
  local asset="$1" bin="$2" kind="$3" work="$4"
  if [[ "$kind" == raw ]]; then
    printf '%s\n' "$asset"
    return 0
  fi
  mkdir -p "$work/x"
  tar --extract --gzip --file "$asset" --directory "$work/x" || return 1
  local found count
  found="$(find "$work/x" -type f -name "$bin")"
  count="$(printf '%s\n' "$found" | grep -c .)" || true
  [[ "$count" -eq 1 ]] || return 1
  printf '%s\n' "$found"
}

# fd_cached_ok <name> <version> <pinned> <binary-name> <kind>: succeed only if the kept asset
# still has the pinned SHA-256 and the installed binary is exactly what it contains.
fd_cached_ok() {
  local name="$1" version="$2" pinned="$3" bin="$4" kind="$5"
  local kept="$FD_TOOLS_BIN/.assets/${name}-${version}-${pinned}"
  [[ "$pinned" =~ ^[0-9a-f]{64}$ && -f "$kept" ]] || return 1
  [[ "$(fd_sha256 "$kept")" == "$pinned" ]] || return 1
  local work rc=0 src
  work="$(mktemp -d)"
  src="$(fd_extract_binary "$kept" "$bin" "$kind" "$work")" && cmp -s -- "$src" "$FD_TOOLS_BIN/$bin" || rc=1
  rm -rf "$work"
  return "$rc"
}

# fd_install <name> <version> <sha256> <asset-url> <asset-name> <checksums-url|-> <binary-name> [archive|raw]
#
#   archive (default): the asset is a .tar.gz; the binary is found inside by name.
#   raw: the asset is the executable itself.
fd_install() {
  local name="$1" version="$2" pinned="$3"
  local marker="$FD_TOOLS_BIN/.installed/${name}-${version}-${pinned}"
  local bin="$7"
  if [[ -x "$FD_TOOLS_BIN/$bin" && -f "$marker" ]]; then
    if fd_cached_ok "$name" "$version" "$pinned" "$bin" "${8:-archive}"; then
      echo "$name $version already installed (cache re-verified against the pinned SHA-256)"
      return 0
    fi
    echo "::warning::$name $version: the cached copy does not match the pinned SHA-256; reinstalling" >&2
  fi
  local tmp rc=0
  tmp="$(mktemp -d)"
  fd_install_work "$tmp" "$@" || rc=$?
  rm -rf "$tmp"
  [[ $rc -eq 0 ]] || exit 1
}

fd_install_work() {
  local tmp="$1" name="$2" version="$3" pinned="$4" url="$5" asset="$6" sums_url="$7" bin="$8" kind="${9:-archive}"
  local marker="$FD_TOOLS_BIN/.installed/${name}-${version}-${pinned}"
  [[ "$pinned" =~ ^[0-9a-f]{64}$ ]] || { fd_err "$name: no valid pinned SHA-256 in tools/versions.env"; return 1; }

  fd_fetch "$url" "$tmp/$asset" || { fd_err "$name: cannot download $url"; return 1; }
  local actual
  actual="$(fd_sha256 "$tmp/$asset")"
  if [[ "$actual" != "$pinned" ]]; then
    fd_err "$name $version: $asset has SHA-256 $actual, but tools/versions.env pins $pinned"
    return 1
  fi
  if [[ "$sums_url" != "-" ]]; then
    fd_fetch "$sums_url" "$tmp/checksums" || { fd_err "$name: cannot download $sums_url"; return 1; }
    local published
    published="$(fd_checksum_for "$tmp/checksums" "$asset")"
    [[ -n "$published" ]] || { fd_err "$name: $asset is not listed in the release checksums file"; return 1; }
    if [[ "$published" != "$pinned" ]]; then
      fd_err "$name $version: the release checksums file says $published, but tools/versions.env pins $pinned"
      return 1
    fi
  fi

  mkdir -p "$FD_TOOLS_BIN/.installed"
  if [[ "$kind" == raw ]]; then
    install -m 0755 "$tmp/$asset" "$FD_TOOLS_BIN/$bin"
  else
    mkdir "$tmp/x"
    tar --extract --gzip --file "$tmp/$asset" --directory "$tmp/x"
    local found count
    found="$(find "$tmp/x" -type f -name "$bin")"
    count="$(printf '%s\n' "$found" | grep -c .)" || true
    [[ "$count" -eq 1 ]] || { fd_err "$name: expected exactly one file named $bin in $asset, found $count"; return 1; }
    install -m 0755 "$found" "$FD_TOOLS_BIN/$bin"
  fi
  rm -f "$FD_TOOLS_BIN/.installed/${name}-"* "$FD_TOOLS_BIN/.assets/${name}-"*
  mkdir -p "$FD_TOOLS_BIN/.assets"
  install -m 0644 "$tmp/$asset" "$FD_TOOLS_BIN/.assets/${name}-${version}-${pinned}"
  : > "$marker"
  echo "installed $name $version to $FD_TOOLS_BIN/$bin"
}

# Tell later GitHub Actions steps where the tools are.
fd_publish_path() {
  if [[ -n "${GITHUB_PATH:-}" ]]; then
    echo "$FD_TOOLS_BIN" >> "$GITHUB_PATH"
  fi
}
