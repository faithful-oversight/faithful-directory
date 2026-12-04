# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Decide whether an unsigned commit is a squash merge of an already-checked pull request.

GitHub writes a squash merge with the merging maintainer as author and the pull
request description as the message, so the author's own sign-off is missing even
when every commit of the pull request was signed off. Filip approved on
2026-12-04 that such a commit passes the DCO check when all of this holds, each
fact read from git or the GitHub API, never from the commit message:

1. git records GitHub (noreply@github.com) as the committer, and the commit has
   one parent.
2. The GitHub API lists exactly one merged pull request in this repository whose
   merge commit is this SHA, with base `main` or `integration/...`.
3. Every commit of that pull request carries a sign-off matching its author, is
   on the reviewed exception list, or is a Dependabot commit on a pull request
   Dependabot opened. The same rules as scripts/check_dco.sh.

Usage: dco_squash.py <sha> <exceptions-file-of-shas>
Needs REPO (owner/name) and an authenticated `gh`. Exit 0 trusts the commit;
exit 1 does not, with the reason on stderr.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys

DEPENDABOT_LOGIN = "dependabot[bot]"
DEPENDABOT_AUTHOR = "dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>"
BASE_RE = re.compile(r"^(main|integration/[A-Za-z0-9._-]+)$")
MAX_PR_COMMITS = 250  # the API lists at most 250 commits of a pull request


class NotTrusted(Exception):
    pass


def git(*args: str, stdin: str | None = None) -> str:
    return subprocess.run(["git", *args], input=stdin, capture_output=True, text=True, check=True).stdout


def gh_json(path: str) -> object:
    out = subprocess.run(["gh", "api", "--paginate", "--slurp", path], capture_output=True, text=True)
    if out.returncode != 0:
        raise NotTrusted(f"GitHub API call failed for {path}: {out.stderr.strip()}")
    pages = json.loads(out.stdout)
    if pages and all(isinstance(p, list) for p in pages):
        return [item for page in pages for item in page]
    return pages[0] if len(pages) == 1 else pages


def signoffs(message: str) -> set[str]:
    parsed = git("interpret-trailers", "--parse", stdin=message)
    return {line.split(":", 1)[1].strip() for line in parsed.splitlines() if line.lower().startswith("signed-off-by:")}


def check(sha: str, excepted: set[str], repo: str) -> str:
    committer = git("show", "-s", "--format=%ce", sha).strip()
    if committer != "noreply@github.com":
        raise NotTrusted(f"committer is {committer!r}, not GitHub")
    parents = git("show", "-s", "--format=%P", sha).split()
    if len(parents) != 1:
        raise NotTrusted(f"has {len(parents)} parents, not one")

    pulls = gh_json(f"repos/{repo}/commits/{sha}/pulls")
    if not isinstance(pulls, list):
        raise NotTrusted("unexpected API answer for the commit's pull requests")
    merged = [p for p in pulls if p.get("merged_at") and p.get("merge_commit_sha") == sha
              and p.get("base", {}).get("repo", {}).get("full_name") == repo]
    if len(merged) != 1:
        raise NotTrusted(f"{len(merged)} merged pull requests in {repo} have this as their merge commit, not one")
    pr = merged[0]
    base = pr["base"]["ref"]
    if not BASE_RE.match(base):
        raise NotTrusted(f"pull request #{pr['number']} merged into {base!r}, not main or integration/*")

    commits = gh_json(f"repos/{repo}/pulls/{pr['number']}/commits?per_page=100")
    if not isinstance(commits, list) or not commits:
        raise NotTrusted(f"pull request #{pr['number']} has no readable commits")
    if len(commits) >= MAX_PR_COMMITS:
        raise NotTrusted(f"pull request #{pr['number']} has {len(commits)} commits; the API cannot list them all")
    pr_author = pr.get("user", {}).get("login", "")
    for c in commits:
        inner = c["sha"]
        author = f"{c['commit']['author']['name']} <{c['commit']['author']['email']}>"
        if pr_author == DEPENDABOT_LOGIN and author == DEPENDABOT_AUTHOR:
            continue
        if author in signoffs(c["commit"]["message"]) or inner in excepted:
            continue
        raise NotTrusted(f"commit {inner} of pull request #{pr['number']} has no sign-off by {author}")
    return f"squash merge of pull request #{pr['number']} into {base}; all {len(commits)} of its commits pass the DCO check"


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: dco_squash.py <sha> <exceptions-file-of-shas>", file=sys.stderr)
        return 2
    sha, listed = argv[1], argv[2]
    repo = os.environ.get("REPO", "")
    if not repo:
        print("REPO is not set; squash commits cannot be checked", file=sys.stderr)
        return 1
    with open(listed, encoding="utf-8") as fh:
        excepted = {line.strip() for line in fh if line.strip()}
    try:
        print(check(sha, excepted, repo))
    except NotTrusted as err:
        print(str(err), file=sys.stderr)
        return 1
    except (subprocess.CalledProcessError, KeyError, TypeError, ValueError) as err:
        print(f"cannot check: {err}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
