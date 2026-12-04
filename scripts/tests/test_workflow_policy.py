# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for the workflow policy check, and the policy applied to this repository's workflows."""

from __future__ import annotations

import unittest

from support import ROOT, SCRIPTS, load_module

policy = load_module("check_workflow_policy", SCRIPTS / "check_workflow_policy.py")
check_needs = load_module("check_needs_for_policy", SCRIPTS / "check_needs.py")

SHA = "3d3c42e5aac5ba805825da76410c181273ba90b1"

GOOD = f"""\
name: T
on:
  pull_request:
permissions: {{}}
jobs:
  a:
    if: vars.FD_CI_ENABLED == 'true'
    runs-on: ubuntu-24.04
    timeout-minutes: 5
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@{SHA} # v7.0.1
        with:
          persist-credentials: false
      - run: echo hi
"""


def problems(text: str) -> list[str]:
    return policy.check_workflow(".github/workflows/t.yml", text)


class WorkflowPolicy(unittest.TestCase):
    def test_a_good_workflow_passes(self) -> None:
        self.assertEqual(problems(GOOD), [])

    def test_missing_gate(self) -> None:
        bad = GOOD.replace("    if: vars.FD_CI_ENABLED == 'true'\n", "")
        self.assertTrue(any("needs 'if' containing" in p for p in problems(bad)))

    def test_gate_must_be_combined_not_replaced(self) -> None:
        bad = GOOD.replace("vars.FD_CI_ENABLED == 'true'", "github.event_name == 'push'")
        self.assertTrue(any("needs 'if' containing" in p for p in problems(bad)))

    def test_gate_with_other_conditions_is_fine(self) -> None:
        good = GOOD.replace("vars.FD_CI_ENABLED == 'true'", "vars.FD_CI_ENABLED == 'true' && github.event_name == 'push'")
        self.assertEqual(problems(good), [])

    def test_a_gate_that_can_be_bypassed_with_or_is_refused(self) -> None:
        for condition in (
            "vars.FD_CI_ENABLED == 'true' || github.event_name == 'push'",
            "github.event_name == 'push' || vars.FD_CI_ENABLED == 'true'",
            "always() && (vars.FD_CI_ENABLED == 'true' || github.event_name == 'push')",
            "github.event_name == 'push' && !(vars.FD_CI_ENABLED == 'true')",
            "vars.FD_CI_ENABLED == 'true' || vars.FD_CI_REQUIRED_CHECK == 'true'",
        ):
            bad = GOOD.replace("vars.FD_CI_ENABLED == 'true'", condition, 1)
            self.assertTrue(any("can be true while FD_CI_ENABLED" in p for p in problems(bad)), condition)

    def test_good_gates_with_parentheses_and_functions(self) -> None:
        for condition in (
            "vars.FD_CI_ENABLED == 'true' && (github.event_name == 'push' || github.event_name == 'schedule')",
            "always() && vars.FD_CI_ENABLED == 'true'",
            "vars.FD_CI_ENABLED == 'true' && !contains(github.ref, 'x')",
            ">-\n      vars.FD_CI_ENABLED == 'true'\n      && (github.event_name == 'schedule'\n      || inputs.deep)",
        ):
            good = GOOD.replace("if: vars.FD_CI_ENABLED == 'true'", f"if: {condition}", 1)
            self.assertEqual(problems(good), [], condition)

    def test_an_unparseable_gate_is_refused(self) -> None:
        bad = GOOD.replace("vars.FD_CI_ENABLED == 'true'", "vars.FD_CI_ENABLED == 'true' && (github.ref == 'x'", 1)
        self.assertTrue(any("cannot parse" in p for p in problems(bad)))

    def test_only_the_aggregate_may_start_while_disabled(self) -> None:
        job = "    name: All checks passed\n    if: always() && (vars.FD_CI_ENABLED == 'true' || vars.FD_CI_REQUIRED_CHECK == 'true')\n"
        text = GOOD.replace("  a:\n    if: vars.FD_CI_ENABLED == 'true'\n", "  a:\n" + job)
        self.assertEqual(problems(text), [])
        other = GOOD.replace("vars.FD_CI_ENABLED == 'true'", "vars.FD_CI_ENABLED == 'true' || vars.FD_CI_REQUIRED_CHECK == 'true'")
        self.assertTrue(any("can be true while FD_CI_ENABLED" in p for p in problems(other)))
        # the aggregate must not be able to start on some other condition while disabled
        sneaky = text.replace("vars.FD_CI_REQUIRED_CHECK == 'true'", "github.event_name == 'push'")
        self.assertTrue(problems(sneaky))
        # and it must actually start when the switch is on, or it cannot report "CI disabled"
        dead = text.replace("(vars.FD_CI_ENABLED == 'true' || vars.FD_CI_REQUIRED_CHECK == 'true')", "vars.FD_CI_ENABLED == 'true'")
        self.assertTrue(any("must start when" in p for p in problems(dead)))

    def test_top_level_permissions(self) -> None:
        bad = GOOD.replace("permissions: {}\n", "permissions:\n  contents: read\n")
        self.assertTrue(any("top-level 'permissions: {}'" in p for p in problems(bad)))
        missing = GOOD.replace("permissions: {}\n", "")
        self.assertTrue(any("top-level 'permissions: {}'" in p for p in problems(missing)))

    def test_job_permissions_and_timeout(self) -> None:
        bad = GOOD.replace("    permissions:\n      contents: read\n", "").replace("    timeout-minutes: 5\n", "")
        found = problems(bad)
        self.assertTrue(any("own permissions block" in p for p in found))
        self.assertTrue(any("timeout-minutes" in p for p in found))

    def test_reusable_workflow_jobs_need_no_timeout(self) -> None:
        text = GOOD.split("jobs:")[0] + (
            "jobs:\n  a:\n    if: vars.FD_CI_ENABLED == 'true'\n    permissions:\n      contents: read\n"
            "    uses: ./.github/workflows/ci.yml\n"
        )
        self.assertEqual(problems(text), [])

    def test_unpinned_action(self) -> None:
        for ref in ("actions/checkout@v4", "actions/checkout@main", "actions/checkout@" + SHA[:12]):
            bad = GOOD.replace(f"actions/checkout@{SHA}", ref)
            self.assertTrue(any("not pinned" in p for p in problems(bad)), ref)

    def test_missing_version_comment(self) -> None:
        bad = GOOD.replace(" # v7.0.1", "")
        self.assertTrue(any("version comment" in p for p in problems(bad)))

    def test_third_party_action_is_refused(self) -> None:
        bad = GOOD.replace(f"actions/checkout@{SHA}", f"astral-sh/setup-uv@{SHA}")
        self.assertTrue(any("not an allowed action" in p for p in problems(bad)))

    def test_checkout_must_not_persist_credentials(self) -> None:
        bad = GOOD.replace("persist-credentials: false", "persist-credentials: true")
        self.assertTrue(any("persist-credentials" in p for p in problems(bad)))
        missing = GOOD.replace("        with:\n          persist-credentials: false\n", "")
        self.assertTrue(any("persist-credentials" in p for p in problems(missing)))

    def test_pull_request_target_is_refused(self) -> None:
        bad = GOOD.replace("  pull_request:\n", "  pull_request_target:\n")
        self.assertTrue(any("pull_request_target" in p for p in problems(bad)))

    def test_expressions_in_scripts_are_refused(self) -> None:
        bad = GOOD.replace("echo hi", "echo ${{ github.event.pull_request.title }}")
        self.assertTrue(any("run script contains" in p for p in problems(bad)))

    def test_secrets_inherit_is_refused(self) -> None:
        text = GOOD.split("jobs:")[0] + (
            "jobs:\n  a:\n    if: vars.FD_CI_ENABLED == 'true'\n    permissions: {}\n"
            "    uses: ./.github/workflows/ci.yml\n    secrets: inherit\n"
        )
        self.assertTrue(any("secrets: inherit" in p for p in problems(text)))

    def test_invalid_yaml(self) -> None:
        self.assertTrue(any("not valid YAML" in p for p in problems("a: [")))
        self.assertTrue(any("not a workflow" in p for p in problems("- 1\n")))
        self.assertTrue(any("no jobs" in p for p in problems("on: push\npermissions: {}\n")))

    def test_actions_are_checked_too(self) -> None:
        good = f"runs:\n  using: composite\n  steps:\n    - uses: actions/cache@{SHA} # v6.1.0\n    - run: echo hi\n    - run: echo ${{{{ inputs.x }}}}\n"
        found = policy.check_action("a/action.yml", good)
        self.assertEqual(len(found), 1)
        self.assertIn("run script contains", found[0])
        self.assertTrue(policy.check_action("a/action.yml", "name: x\n"))

    def test_aggregate(self) -> None:
        expected = frozenset({"a", "b"})
        good = (
            "jobs:\n  a:\n    name: A\n  b:\n    name: B\n  z:\n    name: All checks passed\n"
            "    if: always() && vars.FD_CI_ENABLED == 'true'\n    needs: [a, b]\n"
        )
        self.assertEqual(policy.check_aggregate("ci.yml", good, expected), [])
        no_always = good.replace("always() && ", "")
        self.assertTrue(policy.check_aggregate("ci.yml", no_always, expected))
        missing = good.replace("needs: [a, b]", "needs: [a]")
        self.assertTrue(any("must need every other job" in p for p in policy.check_aggregate("ci.yml", missing, expected)))
        renamed = good.replace("All checks passed", "Done")
        self.assertTrue(any("exactly one job" in p for p in policy.check_aggregate("ci.yml", renamed, expected)))
        self.assertTrue(policy.check_aggregate("ci.yml", good, frozenset({"a"})))
        scalar = good.replace("needs: [a, b]", "needs: a")
        self.assertTrue(policy.check_aggregate("ci.yml", scalar, expected))


SCHEDULE_OK = (
    "jobs:\n  a:\n    if: >-\n      vars.FD_CI_ENABLED == 'true'\n"
    "      && (github.event_name != 'schedule' || vars.FD_CI_NIGHTLY_ENABLED == 'true')\n"
)
DEEP_OK = """\
on:
  workflow_call:
    inputs:
      deep:
        type: boolean
        default: false
  workflow_dispatch:
    inputs:
      deep:
        type: boolean
        default: false
jobs:
  z:
    name: All checks passed
    steps:
      - run: x
        env:
          DEEP: ${{ inputs.deep }}
          NIGHTLY_ENABLED: ${{ vars.FD_CI_NIGHTLY_ENABLED }}
"""


class NightlyGate(unittest.TestCase):
    """FD_CI_NIGHTLY_ENABLED keeps the scheduled run from starting while it is off."""

    def test_a_job_with_the_schedule_clause_passes(self) -> None:
        self.assertEqual(policy.check_schedule_gate("ci.yml", SCHEDULE_OK), [])

    def test_a_job_without_the_clause_is_refused(self) -> None:
        bad = "jobs:\n  a:\n    if: vars.FD_CI_ENABLED == 'true'\n"
        self.assertTrue(any("must contain" in p for p in policy.check_schedule_gate("ci.yml", bad)))

    def test_a_clause_that_can_be_bypassed_is_refused(self) -> None:
        for condition in (
            "vars.FD_CI_ENABLED == 'true' && (github.event_name != 'schedule' || vars.FD_CI_NIGHTLY_ENABLED == 'true') || github.event_name == 'push'",
            "(vars.FD_CI_ENABLED == 'true' && github.event_name != 'schedule') || vars.FD_CI_NIGHTLY_ENABLED == 'true' || github.event_name == 'schedule'",
            "vars.FD_CI_ENABLED == 'true' && (github.event_name != 'schedule' || vars.FD_CI_NIGHTLY_ENABLED == 'true' || github.event_name == 'schedule')",
        ):
            found = policy.check_schedule_gate("ci.yml", f"jobs:\n  a:\n    if: {condition}\n")
            self.assertTrue(found, condition)

    def test_the_aggregate_condition_is_covered_too(self) -> None:
        good = (
            "jobs:\n  z:\n    if: >-\n      always()\n      && (vars.FD_CI_ENABLED == 'true' || vars.FD_CI_REQUIRED_CHECK == 'true')\n"
            "      && (github.event_name != 'schedule' || vars.FD_CI_NIGHTLY_ENABLED == 'true')\n"
        )
        self.assertEqual(policy.check_schedule_gate("ci.yml", good), [])
        self.assertTrue(policy.check_schedule_gate("ci.yml", good.replace("      && (github.event_name != 'schedule' || vars.FD_CI_NIGHTLY_ENABLED == 'true')\n", "")))

    def test_the_deep_wiring_passes_and_each_part_is_required(self) -> None:
        self.assertEqual(policy.check_deep_wiring("ci.yml", DEEP_OK), [])
        no_call = DEEP_OK.replace("  workflow_call:\n    inputs:\n      deep:\n        type: boolean\n        default: false\n", "  workflow_call:\n")
        self.assertTrue(any("workflow_call" in p for p in policy.check_deep_wiring("ci.yml", no_call)))
        wrong_default = DEEP_OK.replace("default: false", "default: true", 1)
        self.assertTrue(policy.check_deep_wiring("ci.yml", wrong_default))
        no_deep_env = DEEP_OK.replace("          DEEP: ${{ inputs.deep }}\n", "")
        self.assertTrue(any("DEEP" in p for p in policy.check_deep_wiring("ci.yml", no_deep_env)))
        no_nightly_env = DEEP_OK.replace("          NIGHTLY_ENABLED: ${{ vars.FD_CI_NIGHTLY_ENABLED }}\n", "")
        self.assertTrue(any("NIGHTLY_ENABLED" in p for p in policy.check_deep_wiring("ci.yml", no_nightly_env)))

    def test_the_real_deep_jobs_are_wired_to_the_flag(self) -> None:
        import yaml  # noqa: PLC0415

        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
        for name in ("nightly-deep", "nightly-fuzz", "nightly-mutation"):
            condition = " ".join(doc["jobs"][name]["if"].split())
            self.assertIn("github.event_name == 'workflow_dispatch' && inputs.deep", condition, name)
            self.assertIn("vars.FD_CI_NIGHTLY_ENABLED == 'true'", condition, name)
        # A manual deep run does not need the nightly switch; a scheduled run does.
        deep = " ".join(doc["jobs"]["nightly-deep"]["if"].split())
        self.assertIn("(github.event_name != 'schedule' || vars.FD_CI_NIGHTLY_ENABLED == 'true')", deep)


class RepositoryWorkflows(unittest.TestCase):
    """The rules above, applied to the real files."""

    def test_the_repository_follows_its_own_policy(self) -> None:
        self.assertEqual(policy.main([str(ROOT)]), 0)

    def test_check_needs_matches_ci_jobs(self) -> None:
        import yaml  # noqa: PLC0415 - only needed here

        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
        jobs = {name for name, job in doc["jobs"].items() if job.get("name") != "All checks passed"}
        self.assertEqual(jobs, set(check_needs.EXPECTED))

    def test_aggregate_job_has_the_required_name(self) -> None:
        import yaml  # noqa: PLC0415

        doc = yaml.safe_load((ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
        names = [job.get("name") for job in doc["jobs"].values()]
        self.assertEqual(names.count("All checks passed"), 1)

    def test_every_workflow_is_gated_on_the_variable(self) -> None:
        for path in (ROOT / ".github" / "workflows").glob("*.yml"):
            self.assertIn("vars.FD_CI_ENABLED == 'true'", path.read_text(encoding="utf-8"), path.name)


if __name__ == "__main__":
    unittest.main()
