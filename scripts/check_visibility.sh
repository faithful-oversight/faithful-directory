#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Read the repository's real visibility. The release workflow signs artifacts with
# cosign keyless signing, and records build provenance, only when the repository
# is public, because both need the public Sigstore transparency log and GitHub's
# attestation service. The decision comes from the API, never from a variable
# that could be wrong.
#
# Prints public=true or public=false to $GITHUB_OUTPUT (stdout when unset).
#
# Usage: scripts/check_visibility.sh <owner/repo>
# Needs the gh CLI with a token that can read the repository (GH_TOKEN).

set -euo pipefail

repo="${1:?owner/repo required}"

if ! private="$(gh api "repos/${repo}" --jq '.private')"; then
  echo "::error::cannot read the visibility of ${repo}, so the release cannot tell whether it is public" >&2
  exit 1
fi
case "$private" in
  false) public=true ;;
  true) public=false ;;
  *)
    echo "::error::unexpected visibility answer for ${repo}: '${private}'" >&2
    exit 1
    ;;
esac

echo "${repo} is $([[ "$public" == "true" ]] && echo public || echo private)."
echo "public=${public}" >> "${GITHUB_OUTPUT:-/dev/stdout}"
