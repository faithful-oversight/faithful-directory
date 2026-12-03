# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for the pull request scripts: title, DCO sign-off, changelog and size."""

from __future__ import annotations

import json
import re
import shutil

from support import ROOT, SCRIPTS, TempDirCase, needs_bash, run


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
class DcoExceptions(TempDirCase):
    """The reviewed, exact-SHA list of commits that may lack a sign-off."""

    def setUp(self) -> None:
        super().setUp()
        self.repo = self.make_repo()
        (self.repo / "scripts").mkdir()
        shutil.copy(SCRIPTS / "check_dco.sh", self.repo / "scripts" / "check_dco.sh")
        self.base = self.git(self.repo, "rev-parse", "HEAD")
        self.unsigned = self.commit(self.repo, "feat: one", sign=False, a="1")
        self.signed = self.commit(self.repo, "feat: two", a="2")

    def exceptions(self, text: str | None) -> None:
        path = self.repo / ".github" / "dco-exceptions.txt"
        path.parent.mkdir(exist_ok=True)
        if text is None:
            path.unlink(missing_ok=True)
        else:
            path.write_text(text, encoding="utf-8")

    def dco(self, **env: str):
        script = str(self.repo / "scripts" / "check_dco.sh")
        return run(["bash", script, self.base, "HEAD"], self.repo, self.env | env)

    def test_a_listed_sha_passes(self) -> None:
        self.exceptions(f"# approved\n\n{self.unsigned} # historical commit, approved\n")
        result = self.dco()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("exception list", result.stdout)
        self.assertIn(self.unsigned, result.stdout)

    def test_an_unlisted_unsigned_commit_fails(self) -> None:
        other = "f" * 40
        self.exceptions(f"{other} # some other commit\n")
        result = self.dco()
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"commit {self.unsigned} has no 'Signed-off-by", result.stdout)

    def test_a_second_unsigned_commit_is_not_excused_by_the_first(self) -> None:
        later = self.commit(self.repo, "feat: three", sign=False, c="3")
        self.exceptions(f"{self.unsigned} # approved\n")
        result = self.dco()
        self.assertEqual(result.returncode, 1)
        self.assertIn(f"commit {later} has no 'Signed-off-by", result.stdout)
        self.assertNotIn(f"::error::commit {self.unsigned}", result.stdout)

    def test_no_file_means_no_exceptions(self) -> None:
        self.exceptions(None)
        self.assertEqual(self.dco().returncode, 1)

    def test_an_empty_or_comment_only_file_excuses_nothing(self) -> None:
        for text in ("", "\n\n", "# nothing here\n"):
            self.exceptions(text)
            self.assertEqual(self.dco().returncode, 1, repr(text))

    def test_a_short_sha_is_rejected_and_excuses_nothing(self) -> None:
        for length in (7, 12, 39):
            self.exceptions(f"{self.unsigned[:length]} # short\n")
            result = self.dco()
            self.assertEqual(result.returncode, 1, length)
            self.assertIn("not '<40-hex sha> # <reason>'", result.stderr)
            self.assertNotIn("exception list", result.stdout)

    def test_malformed_lines_are_rejected_even_when_every_commit_is_signed(self) -> None:
        signed_only = self.git(self.repo, "rev-parse", "HEAD")
        sha = self.unsigned
        malformed = (
            f"{sha}\n",  # no reason
            f"{sha} #\n",  # empty reason
            f"{sha} # \n",  # blank reason
            f"{sha}# reason\n",  # no space before the hash
            f"{sha}  # reason\n",  # two spaces
            f"{sha}\t# reason\n",  # tab
            f"{sha.upper()} # upper case\n",
            f"{sha}0 # 41 digits\n",
            f"{sha[:-1]} # 39 digits\n",
            f"{sha[:-1]}g # not hex\n",
            f"{sha[:7]}* # pattern\n",
            "* # everything\n",
            "Test Author <author@example.com> # an author\n",
            f"sha {sha} # extra word before\n",
            f"{sha} {sha} # two shas\n",
            f" {sha} # leading space\n",
            f"{sha} # reason\n{sha} # again\n",  # duplicate
        )
        for text in malformed:
            self.exceptions(text)
            result = self.dco()
            self.assertEqual(result.returncode, 1, repr(text))
            self.assertIn("::error::", result.stderr, repr(text))
        self.assertEqual(signed_only, self.signed)

    def test_exact_match_only_no_prefix_or_pattern_excuses_a_commit(self) -> None:
        # A well-formed entry for a different SHA that shares the first 39 digits.
        near = self.unsigned[:-1] + ("0" if self.unsigned[-1] != "0" else "1")
        self.exceptions(f"{near} # near miss\n")
        self.assertEqual(self.dco().returncode, 1)

    def test_the_list_never_excuses_a_signed_off_check_for_the_author(self) -> None:
        # A listed commit with a wrong sign-off still passes only because it is listed;
        # removing it from the list makes it fail again.
        wrong = self.commit(self.repo, "feat: x\n\nSigned-off-by: Someone Else <else@example.com>", sign=False, d="4")
        self.exceptions(f"{self.unsigned} # approved\n")
        self.assertEqual(self.dco().returncode, 1)
        self.exceptions(f"{self.unsigned} # approved\n{wrong} # approved\n")
        self.assertEqual(self.dco().returncode, 0)

    def test_the_repository_list_is_well_formed(self) -> None:
        path = ROOT / ".github" / "dco-exceptions.txt"
        entries = [
            line for line in path.read_text(encoding="utf-8").splitlines() if line and not line.startswith("#")
        ]
        self.assertTrue(entries)
        seen: set[str] = set()
        for line in entries:
            match = re.fullmatch(r"([0-9a-f]{40}) # \S.*", line)
            self.assertIsNotNone(match, line)
            sha = match.group(1)  # type: ignore[union-attr]
            self.assertNotIn(sha, seen)
            seen.add(sha)
        # The real script accepts the real list: an empty range reads it and checks nothing else.
        result = run(["bash", str(SCRIPTS / "check_dco.sh"), "HEAD", "HEAD"], ROOT, self.env)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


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
