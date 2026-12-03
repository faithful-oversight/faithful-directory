#!/usr/bin/env bash
# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
#
# Verify that every commit in a range carries a Developer Certificate of
# Origin sign-off matching its author.
#
# Dependabot's commits are generated and cannot be signed off, so they are
# exempt, but only on a pull request that Dependabot itself opened. The commit
# author is text any contributor can set, so it is never enough on its own:
# set PR_AUTHOR to the login of the pull request's author
# (github.event.pull_request.user.login). Unset, empty, or any other value
# means there is no exemption at all.
#
# A commit that is not signed off passes only if its exact, full 40-hex SHA is
# listed in .github/dco-exceptions.txt (see that file for the format and the
# approvals). The list is reviewed like code. There are no patterns and no author
# rules, a short SHA is refused, and a malformed list fails the check. A missing
# list means no exceptions.
#
# Usage: PR_AUTHOR=<login> scripts/check_dco.sh <base-sha> <head-sha>

set -euo pipefail

base="${1:?base commit required}"
head="${2:?head commit required}"
pr_author="${PR_AUTHOR:-}"
dependabot_author="dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>"
status=0
excused=0

exceptions_file="$(dirname "${BASH_SOURCE[0]}")/../.github/dco-exceptions.txt"
declare -A excepted=()
if [[ -e "$exceptions_file" ]]; then
  lineno=0
  while IFS= read -r line || [[ -n "$line" ]]; do
    lineno=$((lineno + 1))
    [[ -z "$line" || "$line" == "#"* ]] && continue
    # Exactly: 40 lowercase hex digits, " # ", a reason. Anything else is refused.
    if [[ ! "$line" =~ ^([0-9a-f]{40})\ \#\ [^[:space:]].*$ ]]; then
      echo "::error::${exceptions_file}:${lineno}: not '<40-hex sha> # <reason>' (short SHAs, patterns and authors are refused)" >&2
      exit 1
    fi
    entry="${BASH_REMATCH[1]}"
    if [[ -n "${excepted[$entry]:-}" ]]; then
      echo "::error::${exceptions_file}:${lineno}: duplicate entry ${entry}" >&2
      exit 1
    fi
    excepted[$entry]=1
  done < "$exceptions_file"
fi

# List the range first. An error inside a process substitution would not stop
# the loop below, and an unreadable range would then count as "all signed off".
if ! commits="$(git rev-list --no-merges "${base}..${head}")"; then
  echo "::error::cannot list the commits in ${base}..${head}" >&2
  exit 1
fi

if [[ -z "$commits" ]]; then
  echo "no commits to check"
  exit 0
fi

while read -r sha; do
  author="$(git show -s --format='%an <%ae>' "$sha")"
  # Dependabot cannot sign off; its commits are generated, not authored. The
  # exemption needs the pull request itself to be Dependabot's, because anyone
  # can write that author on a commit of their own.
  if [[ "$pr_author" == "dependabot[bot]" && "$author" == "$dependabot_author" ]]; then
    continue
  fi
  if ! git show -s --format='%(trailers:key=Signed-off-by,valueonly)' "$sha" | grep -qxF "$author"; then
    if [[ -n "${excepted[$sha]:-}" ]]; then
      echo "::notice::commit ${sha} has no sign-off but is on the reviewed exception list (.github/dco-exceptions.txt)"
      excused=$((excused + 1))
      continue
    fi
    echo "::error::commit ${sha} has no 'Signed-off-by: ${author}' trailer"
    status=1
  fi
done <<< "$commits"

if [[ $status -eq 0 ]]; then
  if [[ $excused -gt 0 ]]; then
    echo "every commit is signed off, or is one of the ${excused} on the reviewed exception list"
  else
    echo "every commit is signed off"
  fi
fi
exit "$status"
