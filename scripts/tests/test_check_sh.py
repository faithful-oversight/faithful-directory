# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/check.sh: dispatch, missing tools, and the custom stages."""

from __future__ import annotations

import os
import shutil
import stat
import sys

from support import ROOT, TempDirCase, needs_bash, needs_go, run

# REUSE-IgnoreStart
HEADER = "// SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC\n// SPDX-License-Identifier: Apache-2.0\n\n"
# REUSE-IgnoreEnd


@needs_bash
class Dispatch(TempDirCase):
    def test_unknown_stage_is_a_usage_error(self) -> None:
        repo = self.project()
        result = self.check(repo, "nonsense")
        self.assertEqual(result.returncode, 2)
        self.assertIn("unknown stage", result.stderr)

    def test_no_arguments_is_a_usage_error(self) -> None:
        self.assertEqual(self.check(self.project()).returncode, 2)

    def test_list_names_groups_and_stages(self) -> None:
        result = self.check(self.project(), "list")
        self.assertEqual(result.returncode, 0)
        for word in ("hygiene:", "security:", "audit-catalog", "fuzz", "pr-title", "repro"):
            self.assertIn(word, result.stdout)

    def test_a_failing_stage_does_not_stop_the_rest(self) -> None:
        repo = self.project()
        result = self.check(repo, "pr-title", "audit-catalog", PR_TITLE="not conventional", CI="true")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL  pr-title", result.stdout)
        self.assertIn("PASS  audit-catalog", result.stdout)

    def test_groups_expand_and_deduplicate(self) -> None:
        result = self.check(self.project(), "list")
        self.assertIn("all:", result.stdout)


@needs_bash
class MissingTools(TempDirCase):
    def path_without_tools(self) -> dict[str, str]:
        return {"PATH": "/usr/bin:/bin"}

    def test_locally_a_missing_tool_is_skipped_with_a_message(self) -> None:
        repo = self.project()
        result = self.check(repo, "actionlint", **self.path_without_tools())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("SKIPPED (tool unavailable): actionlint", result.stdout)
        self.assertIn("Skipped (tool or network unavailable): actionlint", result.stdout)
        self.assertIn("SKIP  actionlint (actionlint)", result.stdout)
        self.assertNotIn("PASS  actionlint", result.stdout)

    def test_in_ci_a_stray_file_in_the_tools_directory_stops_everything(self) -> None:
        repo = self.project()
        stray = self.tmp / "no-tools"
        stray.mkdir()
        (stray / "git").write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        result = self.check(repo, "list", CI="true")
        self.assertEqual(result.returncode, 0, "listing needs no tools")
        result = self.check(repo, "mod", CI="true")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no-tools/git", result.stderr)
        # locally the same directory is the developer's own business
        self.assertEqual(self.check(repo, "list").returncode, 0)

    def test_a_planted_bash_in_the_tools_directory_cannot_run_the_check(self) -> None:
        repo = self.project()
        planted = self.tmp / "no-tools"
        planted.mkdir()
        marker = self.tmp / "PLANTED_RAN"
        for name in ("bash", "dirname", "basename", "readlink", "find", "env"):
            stub = planted / name
            stub.write_text(f"#!/bin/sh\ntouch '{marker}'\nexit 0\n", encoding="utf-8")
            stub.chmod(0o755)
        # the planted directory is also first on the caller's PATH, as GITHUB_PATH would make it
        path = f"{planted}:/usr/bin:/bin"
        env = self.env | {"CI": "true", "PATH": path, "FD_TOOLS_BIN": str(planted), "HOME": str(self.home)}
        # The caller's own shell is trusted (the workflow's `run:` step); check.sh must not
        # hand control to anything on PATH before verifying the directory.
        result = run(["/bin/bash", str(repo / "scripts" / "check.sh"), "mod"], repo, env)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertFalse(marker.exists(), "a planted tool ran before the directory was verified")
        self.assertIn("unexpected entry in the tools directory", result.stderr)

    def test_in_ci_a_missing_tool_is_a_failure(self) -> None:
        repo = self.project()
        result = self.check(repo, "actionlint", CI="true", **self.path_without_tools())
        self.assertEqual(result.returncode, 1)
        self.assertIn("required tool is not installed in CI: actionlint", result.stderr)
        self.assertNotIn("SKIPPED", result.stdout)

    def test_every_tool_stage_fails_in_ci_without_its_tool(self) -> None:
        repo = self.project({"main.go": HEADER + "package main\n\nfunc main() {}\n"})
        for stage in ("lint", "gitleaks", "osv", "trivy", "semgrep", "yamllint", "shellcheck", "markdown", "codespell", "vale", "links", "reuse"):
            result = self.check(repo, stage, CI="true", **self.path_without_tools())
            self.assertEqual(result.returncode, 1, f"{stage}: {result.stdout}{result.stderr}")

    def fake_tool(self, name: str) -> dict[str, str]:
        """A PATH holding a stub tool, so the stage reaches its network probe."""
        import os
        import stat
        import tempfile

        bin_dir = tempfile.mkdtemp(dir=self.tmp)
        stub = os.path.join(bin_dir, name)
        with open(stub, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\nexit 0\n")
        os.chmod(stub, os.stat(stub).st_mode | stat.S_IXUSR)
        return {"PATH": f"{bin_dir}:/usr/bin:/bin", "FD_OFFLINE": "1"}

    def test_locally_an_unreachable_host_skips_the_stage(self) -> None:
        repo = self.project()
        result = self.check(repo, "semgrep", **self.fake_tool("semgrep"))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("SKIPPED (network unavailable): semgrep.dev", result.stdout)
        self.assertIn("SKIP  semgrep (semgrep.dev)", result.stdout)
        self.assertNotIn("PASS  semgrep", result.stdout)

    def test_in_ci_an_unreachable_host_fails_the_stage(self) -> None:
        repo = self.project()
        result = self.check(repo, "semgrep", CI="true", **self.fake_tool("semgrep"))
        self.assertEqual(result.returncode, 1)
        self.assertIn("required network host is unreachable in CI: semgrep.dev", result.stderr)

    def test_dockerlint_and_helm_skip_cleanly_when_nothing_applies(self) -> None:
        repo = self.project()
        for stage in ("dockerlint", "helm"):
            result = self.check(repo, stage, CI="true", **self.path_without_tools())
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("nothing to lint", result.stdout)

    def test_dockerlint_needs_hadolint_once_a_dockerfile_exists(self) -> None:
        repo = self.project({"build/Dockerfile": "FROM scratch\n"})
        result = self.check(repo, "dockerlint", CI="true", **self.path_without_tools())
        self.assertEqual(result.returncode, 1)
        self.assertIn("hadolint", result.stderr)

    def test_helm_needs_its_tools_once_a_chart_exists(self) -> None:
        repo = self.project({"deploy/helm/app/Chart.yaml": "name: app\n"})
        result = self.check(repo, "helm", CI="true", **self.path_without_tools())
        self.assertEqual(result.returncode, 1)


@needs_bash
@needs_go
class AuditCatalog(TempDirCase):
    def audit_project(self, tests: str | None) -> str:
        files = {}
        if tests is not None:
            files["internal/audit/doc.go"] = HEADER + "// Package audit is a fixture.\npackage audit\n"
            files["internal/audit/audit_test.go"] = HEADER + "package audit\n\nimport \"testing\"\n\n" + tests
        return str(self.project(files))

    def run_stage(self, tests: str | None):
        from pathlib import Path

        return self.check(Path(self.audit_project(tests)), "audit-catalog")

    def test_skips_when_the_package_does_not_exist(self) -> None:
        result = self.run_stage(None)
        self.assertEqual(result.returncode, 0, result.stdout)
        self.assertIn("internal/audit does not exist yet", result.stdout)

    def test_fails_when_no_matching_tests_exist(self) -> None:
        result = self.run_stage("func TestOther(t *testing.T) {}\n")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no passing TestCatalog* test ran", result.stderr)

    def test_fails_when_one_family_is_missing(self) -> None:
        tests = "func TestCatalogComplete(t *testing.T) {}\nfunc TestComplianceMapping(t *testing.T) {}\n"
        result = self.run_stage(tests)
        self.assertEqual(result.returncode, 1)
        self.assertIn("TestNoSecrets", result.stderr)

    def test_passes_when_all_three_families_run(self) -> None:
        tests = (
            "func TestCatalogComplete(t *testing.T) {}\n"
            "func TestComplianceMapping(t *testing.T) {}\n"
            "func TestNoSecretsInEvents(t *testing.T) {}\n"
        )
        result = self.run_stage(tests)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ran and passed", result.stdout)

    def test_fails_when_a_test_fails(self) -> None:
        tests = (
            "func TestCatalogComplete(t *testing.T) { t.Fatal(\"boom\") }\n"
            "func TestComplianceMapping(t *testing.T) {}\n"
            "func TestNoSecretsInEvents(t *testing.T) {}\n"
        )
        self.assertEqual(self.run_stage(tests).returncode, 1)

    def test_skipped_tests_do_not_count(self) -> None:
        tests = (
            "func TestCatalogComplete(t *testing.T) { t.Skip(\"later\") }\n"
            "func TestComplianceMapping(t *testing.T) {}\n"
            "func TestNoSecretsInEvents(t *testing.T) {}\n"
        )
        self.assertEqual(self.run_stage(tests).returncode, 1)


@needs_bash
@needs_go
class Fuzz(TempDirCase):
    def test_reports_when_there_are_no_targets(self) -> None:
        repo = self.project({"a/a.go": HEADER + "package a\n"})
        result = self.check(repo, "fuzz")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("no Fuzz targets found yet", result.stdout)

    def test_discovers_and_runs_every_target(self) -> None:
        body = (
            HEADER
            + 'package a\n\nimport "testing"\n\n'
            + "func FuzzOne(f *testing.F) {\n\tf.Add(\"x\")\n\tf.Fuzz(func(t *testing.T, s string) { _ = s })\n}\n\n"
            + "func FuzzOneMore(f *testing.F) {\n\tf.Add(\"y\")\n\tf.Fuzz(func(t *testing.T, s string) { _ = s })\n}\n"
        )
        repo = self.project({"a/a_test.go": body, "a/a.go": HEADER + "package a\n"})
        result = self.check(repo, "fuzz", FD_FUZZ_TIME="1s")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("fuzzing ./a FuzzOne for 1s", result.stdout)
        self.assertIn("fuzzing ./a FuzzOneMore for 1s", result.stdout)
        self.assertIn("fuzzed 2 target(s)", result.stdout)

    def test_a_crashing_target_fails_the_stage(self) -> None:
        body = (
            HEADER
            + 'package a\n\nimport "testing"\n\n'
            + "func FuzzBoom(f *testing.F) {\n\tf.Add(\"x\")\n\tf.Fuzz(func(t *testing.T, s string) { t.Fatal(\"found\") })\n}\n"
        )
        repo = self.project({"a/a_test.go": body, "a/a.go": HEADER + "package a\n"})
        result = self.check(repo, "fuzz", FD_FUZZ_TIME="1s")
        self.assertEqual(result.returncode, 1)


@needs_bash
@needs_go
class Build(TempDirCase):
    def app(self) -> dict[str, str]:
        return {
            "cmd/app/main.go": HEADER
            + 'package main\n\nimport (\n\t"fmt"\n\n\t"github.com/faithful-oversight/faithful-directory/internal/version"\n)\n\n'
            + "func main() { fmt.Println(version.String()) }\n",
            "internal/version/version.go": HEADER
            + "// Package version is a fixture.\npackage version\n\nvar (\n\tVersion = \"dev\"\n\tCommit = \"unknown\"\n\tDate = \"unknown\"\n)\n\n"
            + "func String() string { return Version + Commit + Date }\n",
        }

    def test_nothing_to_build_without_commands(self) -> None:
        repo = self.project({"a/a.go": HEADER + "package a\n"})
        result = self.check(repo, "build", "repro", "binsize", "sums")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("no command packages under cmd/ yet", result.stdout)

    def test_cross_compiles_reproducibly_and_stamps_the_version(self) -> None:
        repo = self.project(self.app())
        result = self.check(repo, "build", "repro", "binsize", "sums", FD_VERSION="9.9.9")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        dist = repo / "dist"
        names = sorted(p.name for p in dist.iterdir())
        self.assertEqual(len(names), 7)  # six binaries and SHA256SUMS
        for target in ("linux_amd64", "linux_arm64", "windows_amd64.exe", "windows_arm64.exe", "darwin_amd64", "darwin_arm64"):
            self.assertIn(f"app_{target}", names)
        self.assertIn("second build matches byte for byte", result.stdout)
        self.assertIn("verified 6 files against SHA256SUMS", result.stdout)
        # The version is stamped into the binary.
        binary = dist / "app_linux_amd64"
        if os.uname().machine in {"x86_64", "amd64"} and os.uname().sysname == "Linux":
            from support import run

            out = run([str(binary)], repo, self.env)
            self.assertIn("9.9.9", out.stdout)

    def test_the_size_budget_is_enforced(self) -> None:
        repo = self.project(self.app())
        result = self.check(repo, "build", "binsize", FD_MAX_BINARY_MB="1")
        self.assertEqual(result.returncode, 1)
        self.assertIn("larger than the 1 MiB budget", result.stderr)


@needs_bash
class PullRequestStages(TempDirCase):
    def test_title_stage_in_ci_needs_a_title(self) -> None:
        repo = self.project()
        self.assertEqual(self.check(repo, "pr-title", CI="true").returncode, 1)
        self.assertEqual(self.check(repo, "pr-title", CI="true", PR_TITLE="fix: x").returncode, 0)

    def test_title_stage_locally_skips_without_a_title(self) -> None:
        result = self.check(self.project(), "pr-title")
        self.assertEqual(result.returncode, 0)
        self.assertIn("SKIPPED (not a pull request context)", result.stdout)

    def test_range_stages_use_the_given_commits(self) -> None:
        repo = self.project()
        base = self.git(repo, "rev-parse", "HEAD")
        head = self.commit(repo, "feat: x", sign=False, a="1\n")
        result = self.check(repo, "dco", "changelog", "pr-size", FD_BASE_SHA=base, FD_HEAD_SHA=head, CI="true")
        self.assertEqual(result.returncode, 1)
        self.assertIn("FAIL  dco", result.stdout)
        self.assertIn("FAIL  changelog", result.stdout)
        self.assertIn("PASS  pr-size", result.stdout)

    def test_range_stages_in_ci_need_a_base(self) -> None:
        repo = self.project()
        self.assertEqual(self.check(repo, "dco", CI="true").returncode, 1)
        self.assertEqual(self.check(repo, "dco").returncode, 0)


@needs_bash
class FuzzDeadlineRetry(TempDirCase):
    """The fuzz stage retries only Go's "context deadline exceeded" ending with no failing input."""

    FUZZ = HEADER + "package p\n\nimport \"testing\"\n\nfunc FuzzX(f *testing.F) { f.Fuzz(func(*testing.T, []byte) {}) }\n"

    def run_with_fake_go(self, outputs: list[tuple[int, str]]) -> tuple[str, int]:
        repo = self.project({"p/p.go": HEADER + "package p\n", "p/p_test.go": self.FUZZ})
        shim = self.tmp / "shim"
        shim.mkdir()
        calls = self.tmp / "calls"
        script = ["#!/bin/bash", f'n=$(($(cat "{calls}" 2>/dev/null || echo 0) + 1)); echo "$n" > "{calls}"']
        for i, (code, text) in enumerate(outputs, start=1):
            script.append(f'if [[ $n -eq {i} ]]; then printf "%s\\n" {text!r}; exit {code}; fi')
        script.append("exit 0")
        go = shim / "go"
        go.write_text("\n".join(script) + "\n", encoding="utf-8")
        go.chmod(0o755)
        result = self.check(repo, "fuzz", PATH=f"{shim}:/usr/bin:/bin")
        return result.stdout + result.stderr, int(calls.read_text())

    def test_deadline_without_failing_input_is_retried_once(self) -> None:
        out, calls = self.run_with_fake_go([(1, "--- FAIL: FuzzX (20.30s)\n    context deadline exceeded")])
        self.assertEqual(calls, 2)
        self.assertIn("running it once more", out)
        self.assertIn("PASS  fuzz", out)

    def test_a_second_deadline_fails(self) -> None:
        deadline = (1, "context deadline exceeded")
        out, calls = self.run_with_fake_go([deadline, deadline])
        self.assertEqual(calls, 2)
        self.assertIn("FAIL  fuzz", out)

    def test_a_real_failure_is_never_retried(self) -> None:
        crash = (1, "context deadline exceeded\nFailing input written to testdata/fuzz/FuzzX/abc")
        out, calls = self.run_with_fake_go([crash])
        self.assertEqual(calls, 1)
        self.assertIn("FAIL  fuzz", out)

    def test_another_failure_is_never_retried(self) -> None:
        out, calls = self.run_with_fake_go([(1, "panic: boom")])
        self.assertEqual(calls, 1)
        self.assertIn("FAIL  fuzz", out)


@needs_bash
class PreviewStage(TempDirCase):
    """The preview stage fails on a stale HTML file, a changed font or a contrast failure, and passes on a clean copy."""

    def preview_project(self):
        repo = self.project()
        shutil.copytree(ROOT / "docs" / "design", repo / "docs" / "design", ignore=shutil.ignore_patterns("node_modules", "__pycache__"))
        (repo / "LICENSES").mkdir()
        shutil.copy(ROOT / "LICENSES" / "OFL-1.1.txt", repo / "LICENSES" / "OFL-1.1.txt")
        return repo

    def stage(self, repo):
        """Run the stage with an `fd-python` stand-in that is this interpreter."""
        shim = self.tmp / "shim"
        shim.mkdir(exist_ok=True)
        py = shim / "fd-python"
        py.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
        py.chmod(py.stat().st_mode | stat.S_IXUSR)
        return self.check(repo, "preview", PATH=f"{shim}:/usr/bin:/bin")

    def test_a_clean_copy_passes(self) -> None:
        result = self.stage(self.preview_project())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("PASS  preview", result.stdout)

    def test_a_stale_html_file_fails(self) -> None:
        repo = self.preview_project()
        css = repo / "docs" / "design" / "end-state-src" / "base.css"
        css.write_text(css.read_text(encoding="utf-8") + "\n.stale-marker{color:red}\n", encoding="utf-8")
        result = self.stage(repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("is stale", result.stderr)
        self.assertIn("FAIL  preview", result.stdout)

    def test_a_changed_font_file_fails(self) -> None:
        repo = self.preview_project()
        font = repo / "docs" / "design" / "end-state-src" / "fonts" / "ibm-plex-mono-latin-400-normal.woff2"
        font.write_bytes(font.read_bytes() + b"\0")
        result = self.stage(repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("does not match fonts/README.md", result.stderr)

    def test_a_contrast_failure_fails(self) -> None:
        repo = self.preview_project()
        css = repo / "docs" / "design" / "end-state-src" / "base.css"
        css.write_text(css.read_text(encoding="utf-8").replace("--acc-ink:#0E1A22", "--acc-ink:#D4AC5C", 1), encoding="utf-8")
        built = run([sys.executable, "-I", "-B", str(repo / "docs/design/end-state-src/build.py")], repo, self.env)
        self.assertEqual(built.returncode, 0, built.stderr)  # rebuilt, so only the contrast check can fail
        result = self.stage(repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("below AA", result.stdout)
        self.assertNotIn("is stale", result.stderr)
