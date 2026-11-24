# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Decide whether the CI aggregate check ("All checks passed") passes.

Reads the ``needs`` context as JSON from the ``NEEDS`` environment variable, the
triggering event from ``EVENT``, and the repository visibility from
``REPO_PRIVATE`` (``true`` or ``false``).

Every job in ``EXPECTED`` must appear in ``needs``. A missing job fails the
aggregate, so dropping a job from the workflow cannot go unnoticed. A job must
succeed unless the workflow legitimately skips it for this event:

* ``CORE`` jobs run on every event and are never skipped.
* ``pr-checks`` runs on pull requests only.
* ``dependency-review`` runs on pull requests in a public repository only.
* ``test-windows`` runs on push, schedule and manual runs, not on pull requests
  or in the merge queue.
* ``nightly-*`` jobs run on the schedule (and on a manual run that asks for them).
* ``ADVISORY`` jobs report but never block: they may fail or be skipped, and
  the aggregate prints a warning.

If ``CI_ENABLED`` (the ``FD_CI_ENABLED`` repository variable) is set and is not
``true``, the aggregate fails at once with "CI disabled". The workflow starts the
aggregate in that state only when ``FD_CI_REQUIRED_CHECK`` is ``true``, which the
owner sets when branch protection requires this check; a skipped aggregate would
pass a required check, a failing one cannot.

Unknown values never excuse a skip. An empty or unrecognized ``EVENT``, or a
``REPO_PRIVATE`` other than ``true``, means the job was expected to run.
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

CORE = frozenset(
    {
        "hygiene",
        "lint",
        "test",
        "audit-catalog",
        "fuzz",
        "security-deps",
        "security-code",
        "config",
        "docs",
        "package",
    }
)
PULL_REQUEST_ONLY = frozenset({"pr-checks"})
PUBLIC_PULL_REQUEST_ONLY = frozenset({"dependency-review"})
MAIN_AND_NIGHTLY = frozenset({"test-windows"})
NIGHTLY = frozenset({"nightly-deep", "nightly-fuzz"})
ADVISORY = frozenset({"nightly-mutation"})

EXPECTED = (
    CORE
    | PULL_REQUEST_ONLY
    | PUBLIC_PULL_REQUEST_ONLY
    | MAIN_AND_NIGHTLY
    | NIGHTLY
    | ADVISORY
)
"""The jobs the aggregate waits for. Keep in sync with ``needs`` in ci.yml; a test checks it."""

PULL_REQUEST = "pull_request"
NON_PR_EVENTS = frozenset({"push", "merge_group", "schedule", "workflow_dispatch"})
"""Events on which pull-request jobs do not apply. ``workflow_call`` reports its caller's event."""
NIGHTLY_EVENT = "schedule"


def may_skip(job: str, event: str, private: str) -> bool:
    """Return True if the workflow legitimately skips this job for this event."""
    if job in PULL_REQUEST_ONLY:
        return event in NON_PR_EVENTS
    if job in PUBLIC_PULL_REQUEST_ONLY:
        return event in NON_PR_EVENTS or (event == PULL_REQUEST and private == "true")
    if job in MAIN_AND_NIGHTLY:
        return event in {PULL_REQUEST, "merge_group"}
    if job in NIGHTLY:
        return event != NIGHTLY_EVENT and event in (NON_PR_EVENTS | {PULL_REQUEST})
    return False


def failures(needs: dict[str, Any], event: str = "", private: str = "") -> list[str]:
    """Return the jobs that block the aggregate, with their results."""
    bad = [f"{job} (missing from needs)" for job in sorted(EXPECTED - needs.keys())]
    for job, info in sorted(needs.items()):
        result = info.get("result")
        if job in ADVISORY:
            continue
        if result == "success" or (result == "skipped" and may_skip(job, event, private)):
            continue
        bad.append(f"{job} ({result})")
    return bad


def advisories(needs: dict[str, Any]) -> list[str]:
    """Return advisory jobs that did not succeed; they are reported, not blocking."""
    return [
        f"{job} ({needs[job].get('result')})"
        for job in sorted(ADVISORY & needs.keys())
        if needs[job].get("result") not in {"success", "skipped"}
    ]


def disabled_reason(value: str) -> str:
    """Explain why CI counts as off, naming the exact value that turns it on."""
    if value == "":
        return (
            "the repository variable FD_CI_ENABLED is not set, so no check ran. "
            "Set it to exactly: true (lowercase). This required check fails until CI is enabled."
        )
    return (
        f"the repository variable FD_CI_ENABLED is set to {value!r}, but the only value that "
        "enables CI is exactly: true (lowercase, no spaces; TRUE, True, 1 and yes do not work). "
        "No check ran, and this required check fails until the value is corrected."
    )


def main() -> int:
    """Print each job's result and fail if any required job did not pass."""
    try:
        needs = json.loads(os.environ["NEEDS"])
    except (KeyError, json.JSONDecodeError):
        print("::error::NEEDS must hold the needs context as JSON")  # noqa: T201
        return 1
    if not isinstance(needs, dict):
        print("::error::NEEDS must be a JSON object")  # noqa: T201
        return 1
    enabled = os.environ.get("CI_ENABLED", "true")
    if enabled != "true":
        print(f"::error title=CI disabled::CI disabled: {disabled_reason(enabled)}")  # noqa: T201
        return 1
    event = os.environ.get("EVENT", "")
    private = os.environ.get("REPO_PRIVATE", "")
    print(f"event: {event or '(unset)'}; repository private: {private or '(unset)'}")  # noqa: T201
    for job, info in sorted(needs.items()):
        print(f"{job}: {info.get('result')}")  # noqa: T201
    for item in advisories(needs):
        print(f"::warning::advisory job did not succeed: {item}")  # noqa: T201
    bad = failures(needs, event, private)
    if bad:
        print("::error::required jobs did not pass: " + ", ".join(bad))  # noqa: T201
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
