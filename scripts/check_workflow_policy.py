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
* No job can start while the variable is off. The check evaluates each ``if``
  expression with the gate false, so ``gate || other`` is refused. The one exception
  is the aggregate job, which may also start when ``vars.FD_CI_REQUIRED_CHECK`` is
  ``'true'``: it then fails with "CI disabled" instead of letting a required check
  pass by being skipped.
* In ci.yml, the aggregate job is named "All checks passed", always runs, is
  gated, and waits for exactly the jobs that scripts/check_needs.py expects.
* In ci.yml, no job (the aggregate included) can start on a scheduled run unless
  ``vars.FD_CI_NIGHTLY_ENABLED`` is ``'true'``, so the schedule costs nothing on a
  private repository until the owner asks for it.
* In ci.yml, the ``deep`` input exists on both ``workflow_dispatch`` and
  ``workflow_call`` (so ``inputs.deep`` is always defined) and reaches the aggregate
  as ``DEEP``, next to ``NIGHTLY_ENABLED``, so a requested deep run cannot pass with
  its deep jobs skipped.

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


REQUIRED_CHECK_SWITCH = "vars.FD_CI_REQUIRED_CHECK == 'true'"
"""The one other condition that may start the aggregate job while CI is disabled."""

_OPERATORS = ("&&", "||")


def _tokens(condition: str) -> list[str] | None:
    """Split a workflow expression into atoms, '&&', '||', '!', '(' and ')'. None if malformed."""
    out: list[str] = []
    i, n = 0, len(condition)
    atom = ""

    def flush() -> None:
        nonlocal atom
        if atom.strip():
            out.append(atom.strip())
        atom = ""

    while i < n:
        c = condition[i]
        if c == "'":
            j = i + 1
            while j < n:
                if condition[j] == "'" and condition[j + 1 : j + 2] == "'":
                    j += 2
                    continue
                if condition[j] == "'":
                    break
                j += 1
            else:
                return None
            atom += condition[i : j + 1]
            i = j + 1
        elif condition[i : i + 2] in _OPERATORS:
            flush()
            out.append(condition[i : i + 2])
            i += 2
        elif c == "(":
            if atom and (atom[-1].isalnum() or atom[-1] in "_."):  # a function call such as always()
                depth, j = 0, i
                while j < n:
                    depth += condition[j] == "("
                    depth -= condition[j] == ")"
                    j += 1
                    if depth == 0:
                        break
                if depth != 0:
                    return None
                atom += condition[i:j]
                i = j
            else:
                flush()
                out.append("(")
                i += 1
        elif c == ")":
            flush()
            out.append(")")
            i += 1
        elif c == "!" and condition[i + 1 : i + 2] != "=" and not atom.strip():
            out.append("!")
            i += 1
        else:
            atom += c
            i += 1
    flush()
    return out


def can_run_while_disabled(condition: str, extra_off: tuple[str, ...] = ()) -> bool | None:
    """Return True if the 'if' expression can be true while FD_CI_ENABLED is not 'true'.

    The gate atom (and any ``extra_off`` atoms) are set to false; every other atom is
    tried both ways. None means the expression could not be parsed.
    """
    return can_run_with(condition, {GATE: False, **dict.fromkeys(extra_off, False)})


def can_run_with(condition: str, forced: dict[str, bool]) -> bool | None:
    """Return True if the 'if' expression can be true with the ``forced`` atoms fixed.

    Every atom not in ``forced`` is tried both ways (including combinations that could
    not happen together, which only makes the answer more cautious). None means the
    expression could not be parsed.
    """
    tokens = _tokens(" ".join(condition.split()))
    if not tokens:
        return None
    atoms = sorted({t for t in tokens if t not in {"&&", "||", "!", "(", ")"}})
    off = {a: v for a, v in forced.items() if a in atoms}
    free = [a for a in atoms if a not in off]
    if len(free) > 12:
        return None

    def evaluate(values: dict[str, bool]) -> bool | None:
        pos = 0

        def parse_or() -> bool | None:
            nonlocal pos
            left = parse_and()
            while left is not None and pos < len(tokens) and tokens[pos] == "||":
                pos += 1
                right = parse_and()
                left = None if right is None else (left or right)
            return left

        def parse_and() -> bool | None:
            nonlocal pos
            left = parse_not()
            while left is not None and pos < len(tokens) and tokens[pos] == "&&":
                pos += 1
                right = parse_not()
                left = None if right is None else (left and right)
            return left

        def parse_not() -> bool | None:
            nonlocal pos
            if pos < len(tokens) and tokens[pos] == "!":
                pos += 1
                inner = parse_not()
                return None if inner is None else not inner
            if pos < len(tokens) and tokens[pos] == "(":
                pos += 1
                inner = parse_or()
                if inner is None or pos >= len(tokens) or tokens[pos] != ")":
                    return None
                pos += 1
                return inner
            if pos < len(tokens) and tokens[pos] not in {"&&", "||", ")"}:
                pos += 1
                return values[tokens[pos - 1]]
            return None

        result = parse_or()
        return result if pos == len(tokens) else None

    for mask in range(2 ** len(free)):
        values = off | {a: bool(mask >> i & 1) for i, a in enumerate(free)}
        result = evaluate(values)
        if result is None:
            return None
        if result:
            return True
    return False


def check_gate(where: str, condition: object, *, aggregate: bool = False) -> list[str]:
    """A job must be impossible to start while FD_CI_ENABLED is not 'true'.

    The aggregate job alone may also start when FD_CI_REQUIRED_CHECK is 'true'; it
    then fails with "CI disabled" (see check_needs.py), so a required check can never
    pass because CI was switched off.
    """
    if not isinstance(condition, str) or GATE not in condition:
        return [f"{where}: needs 'if' containing {GATE}"]
    extra = (REQUIRED_CHECK_SWITCH,) if aggregate else ()
    verdict = can_run_while_disabled(condition, extra)
    if verdict is None:
        return [f"{where}: cannot parse the 'if' expression; keep it to &&, ||, ! and parentheses"]
    if verdict:
        return [f"{where}: its 'if' can be true while FD_CI_ENABLED is not 'true'; combine the gate with &&"]
    if aggregate and can_run_while_disabled(condition) is not True:
        return [f"{where}: the aggregate must start when {REQUIRED_CHECK_SWITCH}, so it can report 'CI disabled'"]
    return []


NOT_SCHEDULE = "github.event_name != 'schedule'"
NIGHTLY_SWITCH = "vars.FD_CI_NIGHTLY_ENABLED == 'true'"
"""A job's condition must contain ``(NOT_SCHEDULE || NIGHTLY_SWITCH)`` joined with ``&&``."""


def check_schedule_gate(path: str, text: str) -> list[str]:
    """Every job of ci.yml must be unable to start on a scheduled run while FD_CI_NIGHTLY_ENABLED is off."""
    doc = yaml.safe_load(text)
    jobs = doc.get("jobs", {}) if isinstance(doc, dict) else {}
    problems: list[str] = []
    for name, job in jobs.items():
        condition = job.get("if") if isinstance(job, dict) else None
        where = f"{path}: job '{name}'"
        if not isinstance(condition, str) or NOT_SCHEDULE not in condition or NIGHTLY_SWITCH not in condition:
            problems.append(f"{where}: its 'if' must contain ({NOT_SCHEDULE} || {NIGHTLY_SWITCH})")
            continue
        # The gate is on and the run is a scheduled one with the nightly switch off.
        verdict = can_run_with(condition, {GATE: True, NOT_SCHEDULE: False, NIGHTLY_SWITCH: False})
        if verdict is None:
            problems.append(f"{where}: cannot parse the 'if' expression")
        elif verdict:
            problems.append(
                f"{where}: its 'if' can be true on a scheduled run while FD_CI_NIGHTLY_ENABLED is not 'true'; "
                f"combine ({NOT_SCHEDULE} || {NIGHTLY_SWITCH}) with &&"
            )
    return problems


def check_deep_wiring(path: str, text: str) -> list[str]:
    """The deep flag must be declared for manual and reusable runs and handed to the aggregate."""
    doc = yaml.safe_load(text)
    if not isinstance(doc, dict):
        return [f"{path}: not a workflow mapping"]
    triggers = doc.get("on", doc.get(True))
    problems: list[str] = []
    for trigger in ("workflow_dispatch", "workflow_call"):
        body = triggers.get(trigger) if isinstance(triggers, dict) else None
        deep = ((body or {}).get("inputs") or {}).get("deep") if isinstance(body, dict) else None
        if not isinstance(deep, dict) or deep.get("type") != "boolean" or deep.get("default") is not False:
            problems.append(
                f"{path}: on.{trigger}.inputs.deep must be a boolean input with default false, so that "
                "inputs.deep is always defined for the aggregate"
            )
    jobs = doc.get("jobs", {})
    aggregate = [j for j in jobs.values() if isinstance(j, dict) and j.get("name") == AGGREGATE_NAME]
    envs: dict[str, Any] = {}
    for job in aggregate:
        for step in _steps(job):
            envs |= step.get("env") or {}
    wanted = {"DEEP": "${{ inputs.deep }}", "NIGHTLY_ENABLED": "${{ vars.FD_CI_NIGHTLY_ENABLED }}"}
    for key, value in wanted.items():
        if envs.get(key) != value:
            problems.append(f"{path}: the aggregate step must set {key}: {value}")
    return problems


def check_job(path: str, name: str, job: dict[str, Any]) -> list[str]:
    """Check one job's gate, permissions, timeout and steps."""
    where = f"{path}: job '{name}'"
    problems: list[str] = []
    problems.extend(check_gate(where, job.get("if"), aggregate=job.get("name") == AGGREGATE_NAME))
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
        ci_text = ci.read_text(encoding="utf-8")
        problems.extend(check_aggregate(".github/workflows/ci.yml", ci_text, expected))
        problems.extend(check_schedule_gate(".github/workflows/ci.yml", ci_text))
        problems.extend(check_deep_wiring(".github/workflows/ci.yml", ci_text))
    for problem in problems:
        print(f"::error::{problem}")  # noqa: T201
    if problems:
        print(f"{len(problems)} workflow policy problem(s)")  # noqa: T201
        return 1
    print(f"{len(workflows)} workflows and {len(actions)} actions follow the policy")  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())
