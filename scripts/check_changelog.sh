#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Require that a pull request adds a line to CHANGELOG.md, unless it carries the
# label no-changelog, or Dependabot opened it (a generated change with no author
# to write an entry; the exemption needs the pull request itself to be Dependabot's).
#
# Environment:
#   PR_LABELS  the labels as JSON, e.g. toJSON(github.event.pull_request.labels.*.name)
#   PR_AUTHOR  the login of the pull request's author
#
# Usage: scripts/check_changelog.sh <base-sha> <head-sha>

set -euo pipefail

base="${1:?base commit required}"
head="${2:?head commit required}"
labels="${PR_LABELS:-}"
author="${PR_AUTHOR:-}"

if [[ "$author" == "dependabot[bot]" ]]; then
  echo "Dependabot pull request: no changelog entry required"
  exit 0
fi
if grep -Fq '"no-changelog"' <<< "$labels"; then
  echo "label no-changelog is set: no changelog entry required"
  exit 0
fi
if ! git cat-file -e "${base}^{commit}" 2>/dev/null || ! git cat-file -e "${head}^{commit}" 2>/dev/null; then
  echo "::error::cannot read ${base}..${head}; fetch the full history (fetch-depth: 0)" >&2
  exit 1
fi
added="$(git diff -U0 "${base}...${head}" -- CHANGELOG.md | grep -c '^+[^+]' || true)"
if [[ "$added" -lt 1 ]]; then
  echo "::error::CHANGELOG.md has no new entry. Add one under [Unreleased], or add the label no-changelog if this change needs none (documentation typos, CI-only changes)." >&2
  exit 1
fi
echo "CHANGELOG.md gains ${added} line(s)"
