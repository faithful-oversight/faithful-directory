# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for the CI aggregate decision."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest

from support import SCRIPTS, load_module

check_needs = load_module("check_needs", SCRIPTS / "check_needs.py")

NON_PR = ("push", "merge_group", "schedule", "workflow_dispatch")


def needs(**overrides: str) -> dict[str, dict[str, str]]:
    results = dict.fromkeys(check_needs.EXPECTED, "success")
    results |= {k.replace("_", "-"): v for k, v in overrides.items()}
    return {job: {"result": result} for job, result in results.items()}


class CheckNeeds(unittest.TestCase):
    def test_all_success_passes_everywhere(self) -> None:
        for event in ("pull_request", *NON_PR):
            for private in ("true", "false"):
                self.assertEqual(check_needs.failures(needs(), event, private), [])

    def test_a_failed_core_job_blocks(self) -> None:
        for job in sorted(check_needs.CORE):
            bad = check_needs.failures(needs(**{job: "failure"}), "push", "true")
            self.assertEqual(bad, [f"{job} (failure)"])

    def test_core_jobs_may_never_be_skipped(self) -> None:
        for job in sorted(check_needs.CORE):
            for event in ("pull_request", *NON_PR):
                bad = check_needs.failures(needs(**{job: "skipped"}), event, "true")
                self.assertEqual(bad, [f"{job} (skipped)"], f"{job} on {event}")

    def test_a_missing_job_blocks(self) -> None:
        partial = needs()
        del partial["lint"]
        self.assertEqual(check_needs.failures(partial, "push", "true"), ["lint (missing from needs)"])

    def test_cancelled_blocks(self) -> None:
        self.assertEqual(check_needs.failures(needs(test="cancelled"), "push", "true"), ["test (cancelled)"])

    def test_pr_checks_skip_only_off_pull_requests(self) -> None:
        for event in NON_PR:
            self.assertEqual(check_needs.failures(needs(pr_checks="skipped"), event, "true"), [])
        for event in ("pull_request", "", "unknown"):
            self.assertEqual(
                check_needs.failures(needs(pr_checks="skipped"), event, "false"), ["pr-checks (skipped)"]
            )

    def test_dependency_review_skips_only_when_private_or_off_pull_requests(self) -> None:
        skipped = needs(dependency_review="skipped")
        self.assertEqual(check_needs.failures(skipped, "pull_request", "true"), [])
        for event in NON_PR:
            self.assertEqual(check_needs.failures(skipped, event, "false"), [])
        for private in ("false", "", "unknown"):
            self.assertEqual(
                check_needs.failures(skipped, "pull_request", private), ["dependency-review (skipped)"]
            )

    def test_windows_may_be_skipped_only_on_private_pull_requests_and_queue(self) -> None:
        skipped = needs(test_windows="skipped")
        for event in ("pull_request", "merge_group"):
            self.assertEqual(check_needs.failures(skipped, event, "true"), [])
            for private in ("false", "", "unknown"):
                self.assertEqual(check_needs.failures(skipped, event, private), ["test-windows (skipped)"])
        for event in ("push", "schedule", "workflow_dispatch", "", "unknown"):
            for private in ("true", "false"):
                self.assertEqual(check_needs.failures(skipped, event, private), ["test-windows (skipped)"])

    def test_deep_jobs_are_skippable_only_on_events_that_do_not_ask_for_them(self) -> None:
        for job in sorted(check_needs.DEEP_JOBS):
            skipped = needs(**{job: "skipped"})
            for event in ("pull_request", "push", "merge_group"):
                self.assertEqual(check_needs.failures(skipped, event, "true"), [], f"{job} on {event}")
                self.assertEqual(check_needs.failures(skipped, event, "true", "true"), [], f"{job} on {event}")
            # unknown or empty events never excuse a skip
            for event in ("", "unknown"):
                self.assertEqual(check_needs.failures(skipped, event, "true"), [f"{job} (skipped)"])
            self.assertEqual(check_needs.failures(needs(**{job: "failure"}), "push", "true"), [f"{job} (failure)"])

    def test_scheduled_run_requires_the_deep_jobs(self) -> None:
        for job in sorted(check_needs.DEEP_JOBS):
            skipped = needs(**{job: "skipped"})
            for deep in ("", "false", "true"):
                self.assertEqual(check_needs.failures(skipped, "schedule", "true", deep), [f"{job} (skipped)"], deep)
            self.assertEqual(check_needs.failures(needs(**{job: "failure"}), "schedule", "true"), [f"{job} (failure)"])
            self.assertEqual(check_needs.failures(needs(**{job: "cancelled"}), "schedule", "true"), [f"{job} (cancelled)"])
        self.assertEqual(check_needs.failures(needs(), "schedule", "true"), [])

    def test_manual_deep_true_requires_the_deep_jobs(self) -> None:
        # FD-PR1-R7-01: a requested deep run must not pass with its deep jobs skipped.
        for job in sorted(check_needs.DEEP_JOBS):
            self.assertEqual(
                check_needs.failures(needs(**{job: "skipped"}), "workflow_dispatch", "true", "true"), [f"{job} (skipped)"]
            )
            self.assertEqual(
                check_needs.failures(needs(**{job: "failure"}), "workflow_dispatch", "true", "true"), [f"{job} (failure)"]
            )
        both = needs(nightly_deep="skipped", nightly_fuzz="skipped")
        self.assertEqual(
            check_needs.failures(both, "workflow_dispatch", "true", "true"),
            ["nightly-deep (skipped)", "nightly-fuzz (skipped)"],
        )
        self.assertEqual(check_needs.failures(needs(), "workflow_dispatch", "true", "true"), [])

    def test_manual_deep_false_and_the_release_invocation_may_skip_the_deep_jobs(self) -> None:
        # The release workflow calls ci.yml as a reusable workflow. The event is its caller's
        # (workflow_dispatch) and ci.yml's workflow_call input `deep` defaults to false.
        both = needs(nightly_deep="skipped", nightly_fuzz="skipped")
        self.assertEqual(check_needs.failures(both, "workflow_dispatch", "true", "false"), [])
        # Mutation stays advisory either way.
        self.assertEqual(check_needs.failures(needs(nightly_mutation="skipped"), "workflow_dispatch", "true", "true"), [])
        # Core jobs are still mandatory in that run.
        self.assertEqual(
            check_needs.failures(needs(nightly_deep="skipped", test="skipped"), "workflow_dispatch", "true", "false"),
            ["test (skipped)"],
        )

    def test_a_missing_or_garbled_deep_flag_fails_closed_on_a_manual_run(self) -> None:
        both = needs(nightly_deep="skipped", nightly_fuzz="skipped")
        for deep in ("", "False", "FALSE", "0", "no", "null", "unknown"):
            self.assertEqual(
                check_needs.failures(both, "workflow_dispatch", "true", deep),
                ["nightly-deep (skipped)", "nightly-fuzz (skipped)"],
                repr(deep),
            )

    def test_advisory_jobs_never_block_but_are_reported(self) -> None:
        for result in ("failure", "cancelled", "skipped", "success"):
            self.assertEqual(check_needs.failures(needs(nightly_mutation=result), "schedule", "true"), [])
        self.assertEqual(check_needs.advisories(needs(nightly_mutation="failure")), ["nightly-mutation (failure)"])
        self.assertEqual(check_needs.advisories(needs(nightly_mutation="skipped")), [])
        self.assertEqual(check_needs.advisories(needs()), [])

    def test_sets_are_disjoint_and_cover_expected(self) -> None:
        groups = [
            check_needs.CORE,
            check_needs.PULL_REQUEST_ONLY,
            check_needs.PUBLIC_PULL_REQUEST_ONLY,
            check_needs.MAIN_AND_NIGHTLY,
            check_needs.DEEP_JOBS,
            check_needs.ADVISORY,
        ]
        self.assertEqual(sum(len(g) for g in groups), len(check_needs.EXPECTED))

    def run_main(self, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
        base = {k: v for k, v in os.environ.items() if k not in {"NEEDS", "EVENT", "REPO_PRIVATE", "DEEP", "NIGHTLY_ENABLED", "CI_ENABLED"}}
        return subprocess.run(  # noqa: S603 - fixed script path
            [sys.executable, "-I", str(SCRIPTS / "check_needs.py")],
            env=base | env,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_main_passes_and_fails(self) -> None:
        ok = self.run_main({"NEEDS": json.dumps(needs()), "EVENT": "push", "REPO_PRIVATE": "true"})
        self.assertEqual(ok.returncode, 0, ok.stdout)
        bad = self.run_main({"NEEDS": json.dumps(needs(lint="failure")), "EVENT": "push"})
        self.assertEqual(bad.returncode, 1)
        self.assertIn("lint (failure)", bad.stdout)
        warned = self.run_main({"NEEDS": json.dumps(needs(nightly_mutation="failure")), "EVENT": "schedule"})
        self.assertEqual(warned.returncode, 0, warned.stdout)
        self.assertIn("::warning::advisory job did not succeed: nightly-mutation (failure)", warned.stdout)

    def test_a_disabled_ci_never_passes(self) -> None:
        # Even with every job "successful" or skipped, a disabled CI must not pass.
        for value in ("", "false", "TRUE", "1"):
            result = self.run_main({"NEEDS": json.dumps(needs()), "EVENT": "push", "CI_ENABLED": value})
            self.assertEqual(result.returncode, 1, value)
            self.assertIn("CI disabled", result.stdout)
        all_skipped = {job: {"result": "skipped"} for job in check_needs.EXPECTED}
        result = self.run_main({"NEEDS": json.dumps(all_skipped), "EVENT": "pull_request", "CI_ENABLED": ""})
        self.assertEqual(result.returncode, 1)
        self.assertIn("CI disabled", result.stdout)

    def test_the_message_names_the_exact_value_expected(self) -> None:
        wrong = self.run_main({"NEEDS": json.dumps(needs()), "EVENT": "push", "CI_ENABLED": "TRUE"})
        self.assertIn("is set to 'TRUE'", wrong.stdout)
        self.assertIn("exactly: true (lowercase", wrong.stdout)
        unset = self.run_main({"NEEDS": json.dumps(needs()), "EVENT": "push", "CI_ENABLED": ""})
        self.assertIn("is not set", unset.stdout)
        self.assertIn("exactly: true", unset.stdout)

    def test_an_enabled_ci_still_works(self) -> None:
        result = self.run_main({"NEEDS": json.dumps(needs()), "EVENT": "push", "CI_ENABLED": "true"})
        self.assertEqual(result.returncode, 0, result.stdout)

    def test_main_applies_the_deep_flag(self) -> None:
        both = json.dumps(needs(nightly_deep="skipped", nightly_fuzz="skipped"))
        cases = (
            # event, deep, expected return code
            ("workflow_dispatch", "true", 1),
            ("workflow_dispatch", "false", 0),
            ("workflow_dispatch", "", 1),
            ("schedule", "", 1),
            ("push", "", 0),
            ("pull_request", "", 0),
        )
        for event, deep, code in cases:
            result = self.run_main(
                {"NEEDS": both, "EVENT": event, "DEEP": deep, "CI_ENABLED": "true", "NIGHTLY_ENABLED": "true"}
            )
            self.assertEqual(result.returncode, code, f"{event} deep={deep!r}: {result.stdout}")
        blocked = self.run_main({"NEEDS": both, "EVENT": "workflow_dispatch", "DEEP": "true"})
        self.assertIn("nightly-deep (skipped)", blocked.stdout)
        self.assertIn("nightly-fuzz (skipped)", blocked.stdout)

    def test_a_scheduled_run_fails_when_nightly_is_not_enabled(self) -> None:
        for value in ("", "false", "TRUE", "1"):
            result = self.run_main(
                {"NEEDS": json.dumps(needs()), "EVENT": "schedule", "CI_ENABLED": "true", "NIGHTLY_ENABLED": value}
            )
            self.assertEqual(result.returncode, 1, value)
            self.assertIn("nightly disabled", result.stdout)
        ok = self.run_main(
            {"NEEDS": json.dumps(needs()), "EVENT": "schedule", "CI_ENABLED": "true", "NIGHTLY_ENABLED": "true"}
        )
        self.assertEqual(ok.returncode, 0, ok.stdout)
        # The nightly switch matters only to a scheduled run.
        other = self.run_main(
            {"NEEDS": json.dumps(needs()), "EVENT": "push", "CI_ENABLED": "true", "NIGHTLY_ENABLED": ""}
        )
        self.assertEqual(other.returncode, 0, other.stdout)

    def test_main_rejects_bad_input(self) -> None:
        self.assertEqual(self.run_main({}).returncode, 1)
        self.assertEqual(self.run_main({"NEEDS": "not json"}).returncode, 1)
        self.assertEqual(self.run_main({"NEEDS": "[1]"}).returncode, 1)


if __name__ == "__main__":
    unittest.main()
