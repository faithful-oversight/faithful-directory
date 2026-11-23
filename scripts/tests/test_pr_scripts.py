# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for the pull request scripts: title, DCO sign-off, changelog and size."""

from __future__ import annotations

import json

from support import SCRIPTS, TempDirCase, needs_bash, run


@needs_bash
class PrTitle(TempDirCase):
    def title(self, text: str) -> int:
        return run(["bash", str(SCRIPTS / "check_pr_title.sh"), text], self.tmp, self.env).returncode

    def test_valid_titles(self) -> None:
        for text in (
            "feat: add the ledger",
            "fix(audit): reject empty events",
            "feat(ldapx)!: change the escaping API",
            "docs: explain the pipeline",
            "ci: pin actions",
            "chore(deps): bump go",
            "security: refuse weak keys",
            "revert: undo the ledger change",
            "perf(server): cache the policy",
        ):
            self.assertEqual(self.title(text), 0, text)

    def test_invalid_titles(self) -> None:
        for text in (
            "",
            "add the ledger",
            "feature: add the ledger",
            "feat add the ledger",
            "feat:add the ledger",
            "feat: ",
            "feat(): empty scope",
            "feat(Scope): uppercase scope",
            "Feat: capital type",
            "feat: ends with a period.",
            "feat: " + "x" * 100,
            "feat: first line\nsecond line",
        ):
            self.assertEqual(self.title(text), 1, repr(text))

    def test_missing_argument_is_an_empty_title(self) -> None:
        result = run(["bash", str(SCRIPTS / "check_pr_title.sh")], self.tmp, self.env)
        self.assertEqual(result.returncode, 1)


@needs_bash
class Dco(TempDirCase):
    def dco(self, repo, base: str, head: str, **env: str):
        return run(["bash", str(SCRIPTS / "check_dco.sh"), base, head], repo, self.env | env)

    def test_signed_commits_pass(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "feat: one", a="1")
        result = self.dco(repo, base, head)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_unsigned_commit_fails(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "feat: one", sign=False, a="1")
        result = self.dco(repo, base, head)
        self.assertEqual(result.returncode, 1)
        self.assertIn("has no 'Signed-off-by", result.stdout)

    def test_every_commit_is_checked(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        self.commit(repo, "feat: one", sign=False, a="1")
        head = self.commit(repo, "feat: two", a="2")
        self.assertEqual(self.dco(repo, base, head).returncode, 1)

    def test_signoff_must_match_the_author(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "feat: one\n\nSigned-off-by: Someone Else <else@example.com>", sign=False, a="1")
        self.assertEqual(self.dco(repo, base, head).returncode, 1)

    def test_empty_range_passes(self) -> None:
        repo = self.make_repo()
        head = self.git(repo, "rev-parse", "HEAD")
        self.assertEqual(self.dco(repo, head, head).returncode, 0)

    def test_unreadable_range_fails(self) -> None:
        repo = self.make_repo()
        self.assertEqual(self.dco(repo, "0" * 40, "HEAD").returncode, 1)

    def test_dependabot_is_exempt_only_on_its_own_pull_request(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        author = "dependabot[bot] <49699333+dependabot[bot]@users.noreply.github.com>"
        (repo / "a").write_text("1", encoding="utf-8")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-m", "build: bump", "--author", author)
        head = self.git(repo, "rev-parse", "HEAD")
        self.assertEqual(self.dco(repo, base, head, PR_AUTHOR="dependabot[bot]").returncode, 0)
        self.assertEqual(self.dco(repo, base, head, PR_AUTHOR="someone").returncode, 1)
        self.assertEqual(self.dco(repo, base, head).returncode, 1)


@needs_bash
class Changelog(TempDirCase):
    def changelog(self, repo, base: str, head: str, **env: str):
        return run(["bash", str(SCRIPTS / "check_changelog.sh"), base, head], repo, self.env | env)

    def test_an_added_entry_passes(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "feat: x", files={"CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n\n- Added x.\n"})
        self.assertEqual(self.changelog(repo, base, head).returncode, 0)

    def test_no_entry_fails(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "feat: x", a="1")
        result = self.changelog(repo, base, head)
        self.assertEqual(result.returncode, 1)
        self.assertIn("no-changelog", result.stderr)

    def test_only_deletions_fail(self) -> None:
        repo = self.make_repo()
        self.commit(repo, "docs: add", files={"CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n\n- Old entry.\n"})
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "docs: drop", files={"CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n"})
        self.assertEqual(self.changelog(repo, base, head).returncode, 1)

    def test_label_exempts(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "ci: x", a="1")
        labels = json.dumps(["bug", "no-changelog"])
        self.assertEqual(self.changelog(repo, base, head, PR_LABELS=labels).returncode, 0)
        self.assertEqual(self.changelog(repo, base, head, PR_LABELS=json.dumps(["no-changelog-ish"])).returncode, 1)

    def test_dependabot_pull_request_is_exempt(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "build: bump", a="1")
        self.assertEqual(self.changelog(repo, base, head, PR_AUTHOR="dependabot[bot]").returncode, 0)
        self.assertEqual(self.changelog(repo, base, head, PR_AUTHOR="someone").returncode, 1)

    def test_unreadable_range_fails(self) -> None:
        repo = self.make_repo()
        self.assertEqual(self.changelog(repo, "0" * 40, "HEAD").returncode, 1)


@needs_bash
class PrSize(TempDirCase):
    def size(self, repo, base: str, head: str, **env: str):
        return run(["bash", str(SCRIPTS / "check_pr_size.sh"), base, head], repo, self.env | env)

    def test_small_change_has_no_warning(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "feat: x", a="1\n" * 10)
        result = self.size(repo, base, head)
        self.assertEqual(result.returncode, 0)
        self.assertNotIn("::warning::", result.stdout)
        self.assertIn("changed lines (excluding lock files and generated files): 10", result.stdout)

    def test_large_change_warns_but_passes(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "feat: x", a="1\n" * 30)
        result = self.size(repo, base, head, FD_PR_SIZE_WARN="20")
        self.assertEqual(result.returncode, 0)
        self.assertIn("::warning::", result.stdout)
        huge = self.size(repo, base, head, FD_PR_SIZE_WARN="20", FD_PR_SIZE_HUGE="25")
        self.assertIn("Split it", huge.stdout)

    def test_lock_files_do_not_count(self) -> None:
        repo = self.make_repo()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "build: deps", files={"go.sum": "x\n" * 500}, a="1\n")
        result = self.size(repo, base, head, FD_PR_SIZE_WARN="20")
        self.assertNotIn("::warning::", result.stdout)
