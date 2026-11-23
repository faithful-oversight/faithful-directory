# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Enforce this repository's workflow rules, which the stock linters cannot know.

actionlint checks syntax and zizmor checks security patterns. This script checks
the project's own policy, so a new workflow cannot quietly break it:

* ``permissions: {}`` at the top of every workflow, and a ``permissions`` block
  on every job.
* Every job is gated by ``vars.FD_CI_ENABLED == 'true'``, so nothing runs or
  bills until the owner sets that repository variable.
* Every job has ``timeout-minutes`` (jobs that call a reusable workflow cannot).
* Every ``uses:`` is local (``./``) or pinned to a full 40-character commit SHA
  with a trailing version comment, and the action is one of the GitHub-owned
  actions in ``ALLOWED_ACTIONS``.
* ``actions/checkout`` sets ``persist-credentials: false``.
* No ``pull_request_target`` trigger and no ``secrets: inherit``.
* No ``${{ }}`` expression inside a ``run:`` script: pass values through ``env:``.
* In ci.yml, the aggregate job is named "All checks passed", always runs, is
  gated, and waits for exactly the jobs that scripts/check_needs.py expects.

Usage: python scripts/check_workflow_policy.py [<repository-root>]
Needs PyYAML (installed with the pinned Python tools).
"""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from typing import Any

import yaml

GATE = "vars.FD_CI_ENABLED == 'true'"
ALLOWED_ACTIONS = frozenset(
    {
        "actions/checkout",
        "actions/setup-go",
        "actions/setup-node",
        "actions/cache",
        "actions/upload-artifact",
        "actions/download-artifact",
        "actions/dependency-review-action",
        "github/codeql-action/init",
        "github/codeql-action/analyze",
        "github/codeql-action/upload-sarif",
    }
)
USES_LINE = re.compile(r"^\s*-?\s*uses:\s*(?P<ref>\S+)(?P<rest>.*)$")
PINNED = re.compile(r"^(?P<name>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?)@(?P<sha>[0-9a-f]{40})$")
VERSION_COMMENT = re.compile(r"#\s*v?\d+(\.\d+)*\S*\s*$")
AGGREGATE_NAME = "All checks passed"


def _steps(job: dict[str, Any]) -> list[dict[str, Any]]:
    steps = job.get("steps") or []
    return [s for s in steps if isinstance(s, dict)]


def check_uses_lines(path: str, text: str) -> list[str]:
    """Check every ``uses:`` line for SHA pinning, a version comment and the allow list."""
    problems: list[str] = []
    for number, line in enumerate(text.splitlines(), start=1):
        match = USES_LINE.match(line)
        if not match:
            continue
        ref = match.group("ref").strip("\"'")
        where = f"{path}:{number}"
        if ref.startswith("./"):
            continue
        pinned = PINNED.match(ref)
        if not pinned:
            problems.append(f"{where}: '{ref}' is not pinned to a full 40-character commit SHA")
            continue
        if pinned.group("name") not in ALLOWED_ACTIONS:
            problems.append(
                f"{where}: '{pinned.group('name')}' is not an allowed action "
                "(only the GitHub-owned actions in ALLOWED_ACTIONS; install other tools with scripts/install_<tool>.sh)"
            )
        if not VERSION_COMMENT.search(match.group("rest")):
            problems.append(f"{where}: '{ref}' needs a trailing version comment such as '# v1.2.3'")
    return problems


def check_step(where: str, step: dict[str, Any]) -> list[str]:
    """Check one step: checkout credentials and expressions in scripts."""
    problems: list[str] = []
    uses = str(step.get("uses", ""))
    if uses.startswith("actions/checkout@"):
        with_ = step.get("with") or {}
        if with_.get("persist-credentials") is not False:
            problems.append(f"{where}: actions/checkout must set persist-credentials: false")
    run = step.get("run")
    if isinstance(run, str) and "${{" in run:
        problems.append(f"{where}: a run script contains ${{{{ }}}}; pass the value through env: instead")
    return problems


def check_job(path: str, name: str, job: dict[str, Any]) -> list[str]:
    """Check one job's gate, permissions, timeout and steps."""
    where = f"{path}: job '{name}'"
    problems: list[str] = []
    condition = job.get("if")
    if not isinstance(condition, str) or GATE not in condition:
        problems.append(f"{where}: needs 'if' containing {GATE}")
    if not isinstance(job.get("permissions"), dict):
        problems.append(f"{where}: needs its own permissions block (least privilege)")
    if "uses" not in job and "timeout-minutes" not in job:
        problems.append(f"{where}: needs timeout-minutes")
    if job.get("secrets") == "inherit":
        problems.append(f"{where}: must not use 'secrets: inherit'")
    for index, step in enumerate(_steps(job), start=1):
        problems.extend(check_step(f"{where} step {index}", step))
    return problems


def check_workflow(path: str, text: str) -> list[str]:
    """Return the policy problems in one workflow file."""
    problems = check_uses_lines(path, text)
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [*problems, f"{path}: not valid YAML: {exc}"]
    if not isinstance(doc, dict):
        return [*problems, f"{path}: not a workflow mapping"]
    # YAML 1.1 reads the key "on" as the boolean True.
    triggers = doc.get("on", doc.get(True))
    if triggers is None:
        problems.append(f"{path}: has no 'on' triggers")
    elif "pull_request_target" in (triggers if isinstance(triggers, (dict, list)) else [triggers]):
        problems.append(f"{path}: must not use pull_request_target")
    if doc.get("permissions") != {}:
        problems.append(f"{path}: top-level 'permissions: {{}}' is required")
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        return [*problems, f"{path}: has no jobs"]
    for name, job in jobs.items():
        problems.extend(check_job(path, str(name), job if isinstance(job, dict) else {}))
    return problems


def check_action(path: str, text: str) -> list[str]:
    """Return the policy problems in one composite action file."""
    problems = check_uses_lines(path, text)
    try:
        doc = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        return [*problems, f"{path}: not valid YAML: {exc}"]
    runs = doc.get("runs") if isinstance(doc, dict) else None
    if not isinstance(runs, dict):
        return [*problems, f"{path}: not an action"]
    for index, step in enumerate(_steps(runs), start=1):
        problems.extend(check_step(f"{path} step {index}", step))
    return problems


def load_check_needs(root: Path) -> Any:
    """Import scripts/check_needs.py from the repository being checked."""
    spec = importlib.util.spec_from_file_location("check_needs", root / "scripts" / "check_needs.py")
    if spec is None or spec.loader is None:
        message = "cannot load scripts/check_needs.py"
        raise ImportError(message)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def check_aggregate(path: str, text: str, expected: frozenset[str]) -> list[str]:
    """Check ci.yml's aggregate job against the jobs check_needs.py expects."""
    doc = yaml.safe_load(text)
    jobs = doc.get("jobs", {}) if isinstance(doc, dict) else {}
    aggregate = [n for n, j in jobs.items() if isinstance(j, dict) and j.get("name") == AGGREGATE_NAME]
    if len(aggregate) != 1:
        return [f"{path}: exactly one job must be named '{AGGREGATE_NAME}' (found {len(aggregate)})"]
    job = jobs[aggregate[0]]
    problems: list[str] = []
    condition = str(job.get("if", ""))
    if "always()" not in condition:
        problems.append(f"{path}: the aggregate job needs always() in its 'if', or it skips when a job fails")
    needs = job.get("needs") or []
    needs = [needs] if isinstance(needs, str) else list(needs)
    others = set(jobs) - {aggregate[0]}
    if set(needs) != others:
        problems.append(
            f"{path}: the aggregate must need every other job; missing {sorted(others - set(needs))}, "
            f"unknown {sorted(set(needs) - others)}"
        )
    if set(needs) != set(expected):
        problems.append(
            f"{path}: needs {sorted(needs)} differ from scripts/check_needs.py EXPECTED {sorted(expected)}"
        )
    return problems


def main(argv: list[str] | None = None) -> int:
    """Check every workflow and action in the repository."""
    args = sys.argv[1:] if argv is None else argv
    root = Path(args[0]).resolve() if args else Path.cwd()
    problems: list[str] = []
    workflows = sorted((root / ".github" / "workflows").glob("*.yml"))
    actions = sorted((root / ".github" / "actions").glob("*/action.yml"))
    if not workflows:
        print("::error::no workflows found under .github/workflows")  # noqa: T201
        return 1
    for workflow in workflows:
        rel = workflow.relative_to(root).as_posix()
        problems.extend(check_workflow(rel, workflow.read_text(encoding="utf-8")))
    for action in actions:
        rel = action.relative_to(root).as_posix()
        problems.extend(check_action(rel, action.read_text(encoding="utf-8")))
    ci = root / ".github" / "workflows" / "ci.yml"
    if ci.exists():
        expected = load_check_needs(root).EXPECTED
        problems.extend(check_aggregate(".github/workflows/ci.yml", ci.read_text(encoding="utf-8"), expected))
    for problem in problems:
        print(f"::error::{problem}")  # noqa: T201
    if problems:
        print(f"{len(problems)} workflow policy problem(s)")  # noqa: T201
        return 1
    print(f"{len(workflows)} workflows and {len(actions)} actions follow the policy")  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())
