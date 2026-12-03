#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Check that a pull request title is a Conventional Commits title. The title
# becomes the squash commit message, so it is what the history shows.
#
#   <type>[(<scope>)][!]: <description>
#
# Types: feat fix docs test refactor perf build ci chore revert security.
# The scope is lowercase words joined by - . / or _; the description is non-empty,
# has no trailing period, and the whole title is at most 100 characters.
#
# Usage: scripts/check_pr_title.sh "<title>"

set -euo pipefail

title="${1-}"
types="feat|fix|docs|test|refactor|perf|build|ci|chore|revert|security"
pattern="^(${types})(\\([a-z0-9][a-z0-9._/-]*\\))?!?: [^[:space:]].*$"

if [[ -z "$title" ]]; then
  echo "::error::the pull request title is empty" >&2
  exit 1
fi
if [[ "$title" == *$'\n'* ]]; then
  echo "::error::the pull request title must be a single line" >&2
  exit 1
fi
if [[ ! "$title" =~ $pattern ]]; then
  echo "::error::title '${title}' is not a Conventional Commits title: <type>[(scope)][!]: <description>, with type one of ${types//|/, }" >&2
  exit 1
fi
if [[ "$title" == *. ]]; then
  echo "::error::title '${title}' must not end with a period" >&2
  exit 1
fi
if [[ ${#title} -gt 100 ]]; then
  echo "::error::title is ${#title} characters; keep it to 100 or fewer" >&2
  exit 1
fi
echo "title is a valid Conventional Commits title"
