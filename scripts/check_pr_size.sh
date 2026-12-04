#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Warn when a pull request is large. Large pull requests are reviewed less
# carefully, so the warning asks for a split. It never fails the check.
# Lock files, checksums and generated files do not count.
#
# Environment: FD_PR_SIZE_WARN (default 800 changed lines), FD_PR_SIZE_HUGE (default 2500).
#
# Usage: scripts/check_pr_size.sh <base-sha> <head-sha>

set -euo pipefail

base="${1:?base commit required}"
head="${2:?head commit required}"
warn="${FD_PR_SIZE_WARN:-800}"
huge="${FD_PR_SIZE_HUGE:-2500}"

total="$(git diff --numstat "${base}...${head}" -- . \
  ':!go.sum' ':!*.lock' ':!package-lock.json' ':!tools/requirements/*.txt' \
  ':!*.svg' ':!docs/design/*.html' ':!testdata/*' |
  awk '$1 != "-" { n += $1 + $2 } END { print n + 0 }')"

echo "changed lines (excluding lock files and generated files): ${total}"
if [[ "$total" -ge "$huge" ]]; then
  echo "::warning::This pull request changes ${total} lines. Split it: reviewers miss defects in changes this large."
elif [[ "$total" -ge "$warn" ]]; then
  echo "::warning::This pull request changes ${total} lines (warning at ${warn}). Consider splitting it."
fi
if [[ -n "${GITHUB_STEP_SUMMARY:-}" ]]; then
  echo "Pull request size: ${total} changed lines (warning at ${warn})." >> "$GITHUB_STEP_SUMMARY"
fi
