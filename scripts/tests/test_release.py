# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for the release preflight, the release publishing script and the artifact verifier."""

from __future__ import annotations

import contextlib
import hashlib
import io
import os
import sys
import unittest
from pathlib import Path
from typing import Any

from support import SCRIPTS, TempDirCase, needs_bash, run

sys.dont_write_bytecode = True
from support import load_module  # noqa: E402

preflight = load_module("release_preflight", SCRIPTS / "release_preflight.py")
pr = load_module("publish_release", SCRIPTS / "publish_release.py")
cr = load_module("check_ci_runs", SCRIPTS / "check_ci_runs.py")

CHANGELOG = """# Changelog

## [Unreleased]

### Added

- Next thing.

## [1.2.3] - 2026-12-01

### Added

- The thing.

## [1.2.2] - 2026-11-01

- Older.
"""


class ChangelogSection(unittest.TestCase):
    def test_returns_the_dated_section_only(self) -> None:
        section = preflight.changelog_section(CHANGELOG, "1.2.3")
        self.assertEqual(section, "### Added\n\n- The thing.")

    def test_the_last_section_runs_to_the_end(self) -> None:
        self.assertIn("Older", preflight.changelog_section(CHANGELOG, "1.2.2"))

    def test_undated_or_missing_sections_are_refused(self) -> None:
        self.assertIsNone(preflight.changelog_section(CHANGELOG, "1.2.4"))
        self.assertIsNone(preflight.changelog_section("## [1.2.3]\n\n- x\n", "1.2.3"))
        self.assertIsNone(preflight.changelog_section("## [1.2.3] - soon\n\n- x\n", "1.2.3"))
        self.assertIsNone(preflight.changelog_section(CHANGELOG, "1.2"))


@needs_bash
class Preflight(TempDirCase):
    def preflight(self, repo: Path, version: str):
        notes = self.tmp / "notes.md"
        return run(
            [sys.executable, "-I", str(SCRIPTS / "release_preflight.py"), "--version", version, str(notes)],
            repo,
            self.env,
        ), notes

    def release_repo(self) -> Path:
        repo = self.make_repo()
        self.commit(repo, "docs: changelog", files={"CHANGELOG.md": CHANGELOG})
        return repo

    def test_a_ready_release_passes_and_writes_notes(self) -> None:
        repo = self.release_repo()
        result, notes = self.preflight(repo, "1.2.3")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "1.2.3")
        self.assertIn("The thing.", notes.read_text(encoding="utf-8"))

    def test_a_leading_v_is_accepted(self) -> None:
        result, _ = self.preflight(self.release_repo(), "v1.2.3")
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_bad_versions_are_refused(self) -> None:
        repo = self.release_repo()
        for version in ("", "1.2", "1.2.3-rc1", "0.0.0", "01.2.3", "latest"):
            result, _ = self.preflight(repo, version)
            self.assertEqual(result.returncode, 1, version)

    def test_a_missing_changelog_section_is_refused(self) -> None:
        result, _ = self.preflight(self.release_repo(), "1.2.4")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no dated section", result.stderr)

    def test_a_taken_tag_is_refused_unless_it_points_here(self) -> None:
        repo = self.release_repo()
        self.git(repo, "tag", "v1.2.3")
        result, _ = self.preflight(repo, "1.2.3")
        self.assertEqual(result.returncode, 0, "the tag points at HEAD, so a rerun is allowed")
        self.commit(repo, "feat: later", a="1")
        result, _ = self.preflight(repo, "1.2.3")
        self.assertEqual(result.returncode, 1)
        self.assertIn("already exists on a different commit", result.stderr)


class FakeGitHub:
    """An in-memory GitHub with just enough behavior for publish_release.py."""

    def __init__(self) -> None:
        self.release_list: list[dict[str, Any]] = []
        self.tags: dict[str, str] = {}
        self.uploads: list[str] = []

    def releases(self, repo: str) -> list[dict[str, Any]]:
        return self.release_list

    def create_draft(self, repo: str, tag: str, target: str, notes: str) -> dict[str, Any]:
        release = {"id": 1, "tag_name": tag, "target_commitish": target, "draft": True, "body": notes, "assets": []}
        self.release_list.append(release)
        return release

    def upload(self, repo: str, tag: str, path: Path) -> None:
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        self.release_list[0]["assets"].append({"name": path.name, "digest": f"sha256:{digest}"})
        self.uploads.append(path.name)

    def publish(self, repo: str, release_id: int) -> None:
        self.release_list[0]["draft"] = False
        self.tags[self.release_list[0]["tag_name"]] = self.release_list[0]["target_commitish"]

    def tag_commit(self, repo: str, tag: str) -> str | None:
        return self.tags.get(tag)


class PublishRelease(TempDirCase):
    ref = pr.ReleaseRef("faithful-oversight/faithful-directory", "v1.0.0", "a" * 40)

    def setUp(self) -> None:
        super().setUp()
        quiet = contextlib.redirect_stdout(io.StringIO())  # the script narrates; keep test output clean
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def assets(self, **files: bytes) -> list[Path]:
        out = []
        for name, data in (files or {"app": b"binary", "SHA256SUMS": b"sums"}).items():
            path = self.tmp / name
            path.write_bytes(data)
            out.append(path)
        return out

    def test_stage_creates_a_draft_and_uploads_everything(self) -> None:
        api = FakeGitHub()
        pr.stage(api, self.ref, "notes", self.assets())
        self.assertEqual(sorted(api.uploads), ["SHA256SUMS", "app"])
        self.assertTrue(api.release_list[0]["draft"])

    def test_stage_resumes_without_reuploading(self) -> None:
        api = FakeGitHub()
        assets = self.assets()
        pr.stage(api, self.ref, "notes", assets)
        api.uploads.clear()
        pr.stage(api, self.ref, "notes", assets)
        self.assertEqual(api.uploads, [])

    def test_stage_stops_on_different_bytes(self) -> None:
        api = FakeGitHub()
        pr.stage(api, self.ref, "notes", self.assets())
        with self.assertRaises(pr.ReleaseError):
            pr.stage(api, self.ref, "notes", self.assets(app=b"changed", SHA256SUMS=b"sums"))

    def test_stage_stops_on_an_unexpected_asset(self) -> None:
        api = FakeGitHub()
        pr.stage(api, self.ref, "notes", self.assets())
        with self.assertRaises(pr.ReleaseError):
            pr.stage(api, self.ref, "notes", self.assets(app=b"binary"))

    def test_stage_stops_when_the_draft_targets_another_commit(self) -> None:
        api = FakeGitHub()
        pr.stage(api, self.ref, "notes", self.assets())
        other = pr.ReleaseRef(self.ref.repo, self.ref.tag, "b" * 40)
        with self.assertRaises(pr.ReleaseError):
            pr.stage(api, other, "notes", self.assets())

    def test_publish_needs_a_staged_release(self) -> None:
        with self.assertRaises(pr.ReleaseError):
            pr.publish(FakeGitHub(), self.ref, self.assets())

    def test_publish_publishes_a_complete_draft_once(self) -> None:
        api = FakeGitHub()
        assets = self.assets()
        pr.stage(api, self.ref, "notes", assets)
        pr.publish(api, self.ref, assets)
        self.assertFalse(api.release_list[0]["draft"])
        pr.publish(api, self.ref, assets)  # already published and complete

    def test_publish_refuses_an_incomplete_draft(self) -> None:
        api = FakeGitHub()
        assets = self.assets()
        pr.stage(api, self.ref, "notes", assets)
        api.release_list[0]["assets"].pop()
        with self.assertRaises(pr.ReleaseError):
            pr.publish(api, self.ref, assets)

    def test_two_releases_for_one_tag_stop_the_run(self) -> None:
        api = FakeGitHub()
        api.release_list = [{"tag_name": "v1.0.0"}, {"tag_name": "v1.0.0"}]
        with self.assertRaises(pr.ReleaseError):
            pr.find_release(api, "r", "v1.0.0")

    def test_main_reports_errors_with_an_exit_code(self) -> None:
        notes = self.tmp / "notes.md"
        notes.write_text("n", encoding="utf-8")
        asset = self.assets(app=b"x")[0]
        api = FakeGitHub()
        argv = ["stage", "--repo", "o/r", "--tag", "v1.0.0", "--target", "a" * 40, "--notes", str(notes), str(asset)]
        self.assertEqual(pr.main(argv, api), 0)
        asset.write_bytes(b"changed")
        self.assertEqual(pr.main(argv, api), 1)
        publish = ["publish", "--repo", "o/r", "--tag", "v9.9.9", "--target", "a" * 40, str(asset)]
        self.assertEqual(pr.main(publish, api), 1)


SHA = "a" * 40


def run_record(number: int, conclusion: str | None, *, event: str = "push", branch: str = "main", sha: str = SHA, attempt: int = 1) -> dict[str, Any]:
    """A ci.yml run as the GitHub API returns it. conclusion None means not finished."""
    return {
        "id": 1000 + number,
        "run_number": number,
        "run_attempt": attempt,
        "head_sha": sha,
        "head_branch": branch,
        "event": event,
        "path": ".github/workflows/ci.yml@refs/heads/main",
        "status": "completed" if conclusion else "in_progress",
        "conclusion": conclusion,
    }


class FakeRuns:
    def __init__(self, runs: list[dict[str, Any]], gate: str | None = "success") -> None:
        self.run_list = runs
        self.gate = gate

    def runs(self, repo: str, sha: str) -> list[dict[str, Any]]:
        return self.run_list

    def jobs(self, repo: str, run_id: int) -> list[dict[str, Any]]:
        jobs = [{"name": "Lint (golangci-lint)", "conclusion": "success"}]
        if self.gate is not None:
            jobs.append({"name": "All checks passed", "conclusion": self.gate})
        return jobs


class CiRuns(unittest.TestCase):
    def judge(self, runs: list[dict[str, Any]], gate: str | None = "success") -> int:
        return cr.judge(FakeRuns(runs, gate), "o/r", SHA)[0]

    def test_a_single_green_run_passes(self) -> None:
        self.assertEqual(self.judge([run_record(1, "success")]), cr.GREEN)

    def test_an_older_success_does_not_hide_a_newer_failure(self) -> None:
        self.assertEqual(self.judge([run_record(1, "success"), run_record(2, "failure")]), cr.FAILED)

    def test_a_newer_success_after_an_older_failure_passes(self) -> None:
        self.assertEqual(self.judge([run_record(1, "failure"), run_record(2, "success")]), cr.GREEN)

    def test_order_comes_from_the_run_number_not_the_list_order(self) -> None:
        self.assertEqual(self.judge([run_record(2, "failure"), run_record(1, "success")]), cr.FAILED)

    def test_a_rerun_attempt_counts_as_newer(self) -> None:
        runs = [run_record(1, "success"), run_record(1, "failure", attempt=2)]
        self.assertEqual(self.judge(runs), cr.FAILED)

    def test_a_newer_run_in_progress_means_wait(self) -> None:
        self.assertEqual(self.judge([run_record(1, "success"), run_record(2, None)]), cr.WAITING)

    def test_cancelled_and_timed_out_are_not_success(self) -> None:
        for conclusion in ("cancelled", "timed_out", "skipped", "neutral", "startup_failure"):
            self.assertEqual(self.judge([run_record(1, conclusion)]), cr.FAILED, conclusion)

    def test_no_runs_or_only_unfinished_runs_wait(self) -> None:
        self.assertEqual(self.judge([]), cr.WAITING)
        self.assertEqual(self.judge([run_record(1, None)]), cr.WAITING)

    def test_runs_from_pull_requests_other_branches_or_other_commits_are_ignored(self) -> None:
        others = [
            run_record(5, "success", event="pull_request"),
            run_record(6, "success", branch="feature"),
            run_record(7, "success", sha="b" * 40),
            run_record(8, "success", event="merge_group"),
        ]
        self.assertEqual(self.judge(others), cr.WAITING)
        # they cannot rescue a red main run, nor break a green one
        self.assertEqual(self.judge([run_record(1, "failure"), *others]), cr.FAILED)
        self.assertEqual(self.judge([run_record(1, "success"), run_record(9, "failure", event="pull_request")]), cr.GREEN)

    def test_a_run_of_another_workflow_is_ignored(self) -> None:
        other = run_record(3, "success") | {"path": ".github/workflows/evil.yml@refs/heads/main"}
        self.assertEqual(self.judge([other]), cr.WAITING)

    def test_the_aggregate_job_must_have_succeeded(self) -> None:
        self.assertEqual(self.judge([run_record(1, "success")], gate="skipped"), cr.FAILED)
        self.assertEqual(self.judge([run_record(1, "success")], gate="failure"), cr.FAILED)
        self.assertEqual(self.judge([run_record(1, "success")], gate=None), cr.FAILED)

    def test_wait_polls_until_the_run_finishes(self) -> None:
        states = [[], [run_record(1, None)], [run_record(1, "success")]]
        api = FakeRuns([])
        slept: list[float] = []

        def sleep(seconds: float) -> None:
            slept.append(seconds)
            api.run_list = states.pop(0)

        status, _ = cr.wait_for_ci(api, "o/r", SHA, 600, sleep=sleep, clock=lambda: 0.0)
        self.assertEqual(status, cr.GREEN)
        self.assertEqual(len(slept), 3)

    def test_wait_gives_up_at_the_deadline(self) -> None:
        ticks = iter(range(0, 10_000, 100))
        status, message = cr.wait_for_ci(FakeRuns([]), "o/r", SHA, 250, sleep=lambda _: None, clock=lambda: float(next(ticks)))
        self.assertEqual(status, cr.FAILED)
        self.assertIn("after waiting 250 seconds", message)

    def test_wait_stops_at_once_on_a_failure(self) -> None:
        slept: list[float] = []
        status, _ = cr.wait_for_ci(FakeRuns([run_record(1, "failure")]), "o/r", SHA, 600, sleep=slept.append, clock=lambda: 0.0)
        self.assertEqual(status, cr.FAILED)
        self.assertEqual(slept, [])

    def test_main_validates_the_sha_and_reports_the_exit_code(self) -> None:
        self.assertEqual(cr.main(["--repo", "o/r", "--sha", "main"], FakeRuns([])), 1)
        self.assertEqual(cr.main(["--repo", "o/r", "--sha", SHA], FakeRuns([run_record(1, "success")])), 0)
        self.assertEqual(cr.main(["--repo", "o/r", "--sha", SHA], FakeRuns([run_record(1, "failure")])), 1)

        class Broken(FakeRuns):
            def runs(self, repo: str, sha: str) -> list[dict[str, Any]]:
                raise RuntimeError("gh api failed")

        self.assertEqual(cr.main(["--repo", "o/r", "--sha", SHA], Broken([])), 1)


@needs_bash
class VerifyArtifacts(TempDirCase):
    def verify(self, directory: Path):
        return run(["bash", str(SCRIPTS / "verify_artifacts.sh"), str(directory)], self.tmp, self.env)

    def dist(self) -> Path:
        d = self.tmp / "dist"
        d.mkdir()
        (d / "a").write_bytes(b"1")
        (d / "b").write_bytes(b"2")
        sums = "".join(f"{hashlib.sha256((d / n).read_bytes()).hexdigest()}  {n}\n" for n in ("a", "b"))
        (d / "SHA256SUMS").write_text(sums, encoding="utf-8")
        return d

    def test_matching_files_pass(self) -> None:
        result = self.verify(self.dist())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("verified 2 files", result.stdout)

    def test_a_changed_file_fails(self) -> None:
        d = self.dist()
        (d / "a").write_bytes(b"tampered")
        self.assertEqual(self.verify(d).returncode, 1)

    def test_an_extra_file_fails(self) -> None:
        d = self.dist()
        (d / "extra").write_bytes(b"x")
        self.assertEqual(self.verify(d).returncode, 1)

    def test_a_missing_sums_file_fails(self) -> None:
        d = self.dist()
        (d / "SHA256SUMS").unlink()
        self.assertEqual(self.verify(d).returncode, 1)


@needs_bash
class Visibility(TempDirCase):
    def gh(self, answer: str, status: int = 0) -> dict[str, str]:
        shim = self.tmp / "shim"
        shim.mkdir(exist_ok=True)
        gh = shim / "gh"
        gh.write_text(f"#!/usr/bin/env bash\necho '{answer}'\nexit {status}\n", encoding="utf-8")
        gh.chmod(0o755)
        return {"PATH": f"{shim}:{os.environ['PATH']}"}

    def visibility(self, answer: str, status: int = 0):
        out = self.tmp / "out"
        out.write_text("", encoding="utf-8")
        env = self.env | self.gh(answer, status) | {"GITHUB_OUTPUT": str(out)}
        result = run(["bash", str(SCRIPTS / "check_visibility.sh"), "o/r"], self.tmp, env)
        return result, out.read_text(encoding="utf-8")

    def test_private_and_public(self) -> None:
        self.assertEqual(self.visibility("true")[1].strip(), "public=false")
        self.assertEqual(self.visibility("false")[1].strip(), "public=true")

    def test_an_unreadable_or_odd_answer_fails(self) -> None:
        self.assertEqual(self.visibility("x", status=1)[0].returncode, 1)
        result, written = self.visibility("maybe")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(written, "")


if __name__ == "__main__":
    unittest.main()
