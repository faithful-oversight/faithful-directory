# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Decide whether CI is green for a commit, for the release preflight.

The rule is strict on purpose. Among the ``ci.yml`` runs for exactly this commit on
the main branch (pushes, scheduled and manual runs; never pull request or merge
queue runs, which are on other branches):

* the LATEST completed run must have concluded ``success`` and its
  "All checks passed" job must have concluded ``success``. An older success never
  counts, so a green run followed by a red re-run blocks the release;
* a run that is still queued or in progress and is newer than that run means CI has
  not finished, so the caller waits;
* no run at all means CI has not started, so the caller waits.

Exit status: 0 green, 1 anything else (the reason is printed). With ``--wait`` the
script polls while CI is still running, and fails when the time runs out.

Usage: python scripts/check_ci_runs.py --repo OWNER/REPO --sha SHA [--wait SECONDS]
The GitHub calls use the ``gh`` command, authenticated with ``GH_TOKEN``.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
import time
from collections.abc import Callable
from typing import Any, Protocol

AGGREGATE = "All checks passed"
WORKFLOW = "ci.yml"
BRANCH = "main"
EVENTS = frozenset({"push", "schedule", "workflow_dispatch"})
GREEN, FAILED, WAITING = 0, 1, 3


class Api(Protocol):
    """The two GitHub reads this script needs."""

    def runs(self, repo: str, sha: str) -> list[dict[str, Any]]:
        """Return the workflow runs of ci.yml whose head commit is ``sha``."""
        ...

    def jobs(self, repo: str, run_id: int) -> list[dict[str, Any]]:
        """Return the jobs of the latest attempt of a run."""
        ...


def relevant(runs: list[dict[str, Any]], sha: str) -> list[dict[str, Any]]:
    """Keep only ci.yml runs on main for this exact commit, oldest first."""
    kept = [
        r
        for r in runs
        if r.get("head_sha") == sha
        and r.get("head_branch") == BRANCH
        and r.get("event") in EVENTS
        and str(r.get("path", "")).split("@", 1)[0].endswith(f"/{WORKFLOW}")
    ]
    return sorted(kept, key=lambda r: (int(r.get("run_number", 0)), int(r.get("run_attempt", 1))))


def judge(api: Api, repo: str, sha: str) -> tuple[int, str]:
    """Return (status, message) for one look at CI."""
    runs = relevant(api.runs(repo, sha), sha)
    if not runs:
        return WAITING, f"no {WORKFLOW} run on {BRANCH} for {sha} yet"
    completed = [r for r in runs if r.get("status") == "completed"]
    if not completed:
        return WAITING, f"CI is still running on {sha}"
    latest = completed[-1]
    if latest.get("conclusion") != "success":
        return FAILED, (
            f"the latest completed CI run for {sha} (run {latest.get('run_number')}) concluded "
            f"{latest.get('conclusion')!r}; fix main, then run the release again"
        )
    newer = [r for r in runs if (r.get("run_number"), r.get("run_attempt")) > (latest.get("run_number"), latest.get("run_attempt"))]
    if any(r.get("status") != "completed" for r in newer):
        return WAITING, f"a newer CI run for {sha} is still in progress"
    gate = [j for j in api.jobs(repo, int(latest["id"])) if j.get("name") == AGGREGATE]
    if len(gate) != 1 or gate[0].get("conclusion") != "success":
        return FAILED, f"the '{AGGREGATE}' job did not conclude success in CI run {latest.get('run_number')}"
    return GREEN, f"CI passed on {sha} (run {latest.get('run_number')})"


def wait_for_ci(
    api: Api,
    repo: str,
    sha: str,
    seconds: int,
    *,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    interval: int = 30,
) -> tuple[int, str]:
    """Poll until the answer is final or ``seconds`` have passed."""
    deadline = clock() + seconds
    while True:
        status, message = judge(api, repo, sha)
        if status != WAITING:
            return status, message
        if clock() >= deadline:
            return FAILED, f"{message} after waiting {seconds} seconds; check CI, then run the release again"
        print(f"{message}; checking again in {interval} seconds")  # noqa: T201
        sleep(interval)


class GhApi:  # pragma: no cover - thin wrapper over the gh command, exercised in CI
    """GitHub reads through the ``gh`` command."""

    def _get(self, path: str) -> Any:
        result = subprocess.run(  # noqa: S603 - fixed command, the path is built from validated parts
            ["gh", "api", path],  # noqa: S607 - gh is resolved from PATH by design
            check=False,
            capture_output=True,
            text=True,
        )
        if result.returncode != 0:
            msg = f"gh api {path} failed: {result.stderr.strip()}"
            raise RuntimeError(msg)
        return json.loads(result.stdout)

    def runs(self, repo: str, sha: str) -> list[dict[str, Any]]:
        """Return up to 100 runs of ci.yml for the commit on main."""
        data = self._get(
            f"repos/{repo}/actions/workflows/{WORKFLOW}/runs?head_sha={sha}&branch={BRANCH}&per_page=100"
        )
        return list(data.get("workflow_runs", []))

    def jobs(self, repo: str, run_id: int) -> list[dict[str, Any]]:
        """Return the jobs of the latest attempt."""
        data = self._get(f"repos/{repo}/actions/runs/{run_id}/jobs?filter=latest&per_page=100")
        return list(data.get("jobs", []))


def main(argv: list[str] | None = None, api: Api | None = None) -> int:
    """Check CI for a commit; wait if asked."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--sha", required=True)
    parser.add_argument("--wait", type=int, default=0, help="seconds to wait for CI to finish")
    args = parser.parse_args(argv)
    if len(args.sha) != 40 or any(c not in "0123456789abcdef" for c in args.sha):
        print("::error::--sha must be a full 40-character commit hash", file=sys.stderr)  # noqa: T201
        return FAILED
    client = api or GhApi()
    try:
        status, message = wait_for_ci(client, args.repo, args.sha, args.wait)
    except RuntimeError as error:
        print(f"::error::{error}", file=sys.stderr)  # noqa: T201
        return FAILED
    stream = sys.stdout if status == GREEN else sys.stderr
    print(message if status == GREEN else f"::error::{message}", file=stream)  # noqa: T201
    return status


if __name__ == "__main__":
    sys.exit(main())
