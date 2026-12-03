# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Tests for the tool installers and the pinned versions they read."""

from __future__ import annotations

import hashlib
import io
import os
import re
import stat
import tarfile
from pathlib import Path

from support import ROOT, SCRIPTS, TempDirCase, needs_bash, run

ENV_LINE = re.compile(r"^([A-Z0-9_]+)=(\S*)$")


def versions() -> dict[str, str]:
    result: dict[str, str] = {}
    for line in (ROOT / "tools" / "versions.env").read_text(encoding="utf-8").splitlines():
        if line.strip() and not line.startswith("#"):
            match = ENV_LINE.match(line)
            assert match, f"bad line in versions.env: {line!r}"
            result[match.group(1)] = match.group(2)
    return result


class PinnedVersions(TempDirCase):
    def test_every_version_has_a_sha256_except_the_source_built_tool(self) -> None:
        pins = versions()
        for key in pins:
            if key.endswith("_VERSION") and key != "GOVULNCHECK_VERSION":
                digest = pins.get(key.replace("_VERSION", "_SHA256"), "")
                self.assertRegex(digest, r"^[0-9a-f]{64}$", key)
        for key in pins:
            if key.endswith("_SHA256"):
                self.assertIn(key.replace("_SHA256", "_VERSION"), pins, key)

    def test_versions_look_like_versions(self) -> None:
        for key, value in versions().items():
            if key.endswith("_VERSION"):
                self.assertRegex(value, r"^\d+\.\d+\.\d+$", key)

    def test_go_version_file_is_a_bare_version(self) -> None:
        text = (ROOT / "tools" / "go-version").read_text(encoding="utf-8")
        self.assertRegex(text, r"^\d+\.\d+\.\d+\n$")

    def test_every_installer_reads_variables_that_exist(self) -> None:
        pins = versions()
        installers = sorted(SCRIPTS.glob("install_*.sh"))
        self.assertGreaterEqual(len(installers), 14)
        for script in installers:
            if script.name in {"install_lib.sh", "install_all.sh", "install_pytools.sh", "install_vale_styles.sh"}:
                continue
            text = script.read_text(encoding="utf-8")
            for name in re.findall(r"\$\{?([A-Z0-9_]+_(?:VERSION|SHA256))\}?", text):
                self.assertIn(name, pins, f"{script.name} uses {name}")
            self.assertTrue(os.access(script, os.X_OK), f"{script.name} is not executable")

    def test_install_all_installs_every_installer(self) -> None:
        text = (SCRIPTS / "install_all.sh").read_text(encoding="utf-8")
        for script in SCRIPTS.glob("install_*.sh"):
            tool = script.stem.removeprefix("install_")
            if tool in {"lib", "all", "pytools", "vale_styles", "govulncheck"}:
                continue
            self.assertIn(tool, text, f"install_all.sh skips {tool}")

    def test_requirement_files_pin_every_package_with_hashes(self) -> None:
        for name in ("lint", "semgrep"):
            text = (ROOT / "tools" / "requirements" / f"{name}.txt").read_text(encoding="utf-8")
            packages = re.findall(r"^[A-Za-z0-9_.-]+==\S+ \\$", text, re.MULTILINE)
            self.assertGreater(len(packages), 3, name)
            self.assertEqual(text.count("--hash=sha256:") > 0, True)
            for block in re.split(r"\n(?=[A-Za-z0-9_.-]+==)", text.split("\n", 2)[2]):
                self.assertIn("--hash=sha256:", block, f"{name}: package without hashes: {block[:40]}")


FAKE_CURL = """#!/usr/bin/env bash
# Copies a prepared file instead of downloading: the file name is the last part of the URL.
out=""
url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --output|--retry|--retry-delay|--proto) [[ "$1" == "--output" ]] && out="$2"; shift 2 ;;
    -*) shift ;;
    *) url="$1"; shift ;;
  esac
done
src="$FAKE_DOWNLOADS/$(basename "$url")"
[[ -f "$src" ]] || { echo "curl: (22) not found: $url" >&2; exit 22; }
cp "$src" "$out"
"""


@needs_bash
class InstallLib(TempDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.downloads = self.tmp / "downloads"
        self.downloads.mkdir()
        self.bin = self.tmp / "bin"
        shim = self.tmp / "shim"
        shim.mkdir()
        curl = shim / "curl"
        curl.write_text(FAKE_CURL, encoding="utf-8")
        curl.chmod(curl.stat().st_mode | stat.S_IXUSR)
        self.env = self.env | {
            "PATH": f"{shim}:{os.environ['PATH']}",
            "FAKE_DOWNLOADS": str(self.downloads),
            "FD_TOOLS_BIN": str(self.bin),
        }

    def archive(self, name: str = "tool.tar.gz", members: tuple[str, ...] = ("dir/mytool",)) -> str:
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tar:
            for member in members:
                data = b"#!/bin/sh\necho mytool 1.0\n"
                info = tarfile.TarInfo(member)
                info.size = len(data)
                info.mode = 0o755
                tar.addfile(info, io.BytesIO(data))
        (self.downloads / name).write_bytes(buf.getvalue())
        return hashlib.sha256(buf.getvalue()).hexdigest()

    def sums(self, digest: str, name: str = "tool.tar.gz") -> None:
        (self.downloads / "sums.txt").write_text(f"{digest}  {name}\n", encoding="utf-8")

    def install(self, pinned: str, sums: str = "https://example.com/sums.txt", kind: str = "archive"):
        script = (
            f'. "{SCRIPTS}/install_lib.sh"; '
            f'fd_install mytool 1.0 "{pinned}" https://example.com/tool.tar.gz tool.tar.gz "{sums}" mytool {kind}'
        )
        return run(["bash", "-c", script], self.tmp, self.env)

    def test_installs_when_both_checksums_match(self) -> None:
        digest = self.archive()
        self.sums(digest)
        result = self.install(digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((self.bin / "mytool").exists())
        self.assertTrue(os.access(self.bin / "mytool", os.X_OK))
        self.assertIn("installed mytool 1.0", result.stdout)

    def test_a_repeat_run_downloads_nothing(self) -> None:
        digest = self.archive()
        self.sums(digest)
        self.assertEqual(self.install(digest).returncode, 0)
        (self.downloads / "tool.tar.gz").unlink()  # a repeat run must not need it
        result = self.install(digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("already installed", result.stdout)

    def test_a_tampered_cached_binary_is_replaced_by_a_verified_download(self) -> None:
        digest = self.archive()
        self.sums(digest)
        self.assertEqual(self.install(digest).returncode, 0)
        good = (self.bin / "mytool").read_bytes()
        (self.bin / "mytool").write_text("#!/bin/sh\necho evil\n", encoding="utf-8")
        result = self.install(digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("does not match the pinned SHA-256", result.stderr)
        self.assertEqual((self.bin / "mytool").read_bytes(), good)

    def test_a_tampered_cache_is_never_trusted_without_a_download(self) -> None:
        digest = self.archive()
        self.sums(digest)
        self.assertEqual(self.install(digest).returncode, 0)
        (self.bin / "mytool").write_text("#!/bin/sh\necho evil\n", encoding="utf-8")
        (self.downloads / "tool.tar.gz").unlink()
        result = self.install(digest)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("already installed", result.stdout)

    def test_a_tampered_kept_asset_forces_a_fresh_verified_install(self) -> None:
        digest = self.archive()
        self.sums(digest)
        self.assertEqual(self.install(digest).returncode, 0)
        kept = next((self.bin / ".assets").iterdir())
        kept.write_bytes(b"not the release")
        result = self.install(digest)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("does not match the pinned SHA-256", result.stderr)
        self.assertEqual(hashlib.sha256(kept.read_bytes()).hexdigest(), digest)

    def test_a_marker_alone_proves_nothing(self) -> None:
        digest = self.archive()
        self.sums(digest)
        self.assertEqual(self.install(digest).returncode, 0)
        for kept in (self.bin / ".assets").iterdir():
            kept.unlink()  # a cache from before assets were kept, or a forged marker
        (self.downloads / "tool.tar.gz").unlink()
        result = self.install(digest)
        self.assertEqual(result.returncode, 1)
        self.assertNotIn("already installed", result.stdout)

    def test_a_pin_that_differs_from_the_download_is_refused(self) -> None:
        digest = self.archive()
        self.sums(digest)
        result = self.install("0" * 64)
        self.assertEqual(result.returncode, 1)
        self.assertIn("tools/versions.env pins", result.stderr)
        self.assertFalse((self.bin / "mytool").exists())

    def test_a_checksums_file_that_disagrees_is_refused(self) -> None:
        digest = self.archive()
        self.sums("f" * 64)
        result = self.install(digest)
        self.assertEqual(result.returncode, 1)
        self.assertIn("the release checksums file says", result.stderr)
        self.assertFalse((self.bin / "mytool").exists())

    def test_an_asset_missing_from_the_checksums_file_is_refused(self) -> None:
        digest = self.archive()
        self.sums(digest, name="other.tar.gz")
        result = self.install(digest)
        self.assertEqual(result.returncode, 1)
        self.assertIn("is not listed in the release checksums file", result.stderr)

    def test_a_missing_checksums_file_is_refused(self) -> None:
        digest = self.archive()
        result = self.install(digest, sums="https://example.com/absent.txt")
        self.assertEqual(result.returncode, 1)
        self.assertIn("cannot download", result.stderr)

    def test_a_tool_without_a_checksums_file_uses_the_pin_alone(self) -> None:
        digest = self.archive()
        self.assertEqual(self.install(digest, sums="-").returncode, 0)
        self.assertEqual(self.install("1" * 64, sums="-").returncode, 1)

    def test_a_malformed_pin_is_refused(self) -> None:
        self.archive()
        result = self.install("not-a-digest", sums="-")
        self.assertEqual(result.returncode, 1)
        self.assertIn("no valid pinned SHA-256", result.stderr)

    def test_an_archive_with_two_matching_files_is_refused(self) -> None:
        digest = self.archive(members=("a/mytool", "b/mytool"))
        result = self.install(digest, sums="-")
        self.assertEqual(result.returncode, 1)
        self.assertIn("expected exactly one file named mytool", result.stderr)

    def test_an_archive_without_the_binary_is_refused(self) -> None:
        digest = self.archive(members=("a/other",))
        self.assertEqual(self.install(digest, sums="-").returncode, 1)

    def test_a_raw_binary_installs_directly(self) -> None:
        data = b"#!/bin/sh\necho raw\n"
        (self.downloads / "tool.tar.gz").write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(self.install(digest, sums="-", kind="raw").returncode, 0)
        self.assertEqual((self.bin / "mytool").read_bytes(), data)

    def test_checksum_lookup_accepts_the_star_form(self) -> None:
        sums = self.tmp / "s.txt"
        sums.write_text(f"{'a' * 64} *file.bin\n{'b' * 64}  other.bin\n", encoding="utf-8")
        script = f'. "{SCRIPTS}/install_lib.sh"; fd_checksum_for "{sums}" file.bin; fd_checksum_for "{sums}" other.bin; fd_checksum_for "{sums}" nope'
        out = run(["bash", "-c", script], self.tmp, self.env).stdout.split()
        self.assertEqual(out, ["a" * 64, "b" * 64])

    def test_the_linux_amd64_guard_names_the_tool(self) -> None:
        script = f'. "{SCRIPTS}/install_lib.sh"; uname() {{ echo Darwin; }}; fd_require_linux_amd64 sometool'
        result = run(["bash", "-c", script], self.tmp, self.env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("install sometool yourself", result.stderr)

    def test_versions_file_loads(self) -> None:
        script = f'. "{SCRIPTS}/install_lib.sh"; fd_load_versions; echo "$GOLANGCI_LINT_VERSION"'
        result = run(["bash", "-c", script], self.tmp, self.env)
        self.assertEqual(result.stdout.strip(), versions()["GOLANGCI_LINT_VERSION"])
        missing = run(["bash", "-c", script], self.tmp, self.env | {"FD_VERSIONS": str(self.tmp / "none.env")})
        self.assertEqual(missing.returncode, 1)

    def test_a_real_installer_refuses_a_download_with_the_wrong_bytes(self) -> None:
        """install_gitleaks.sh with a fake download: the pinned digest must reject it."""
        version = versions()["GITLEAKS_VERSION"]
        asset = f"gitleaks_{version}_linux_x64.tar.gz"
        (self.downloads / asset).write_bytes(b"not the real archive")
        (self.downloads / f"gitleaks_{version}_checksums.txt").write_text("", encoding="utf-8")
        if os.uname().sysname != "Linux" or os.uname().machine not in {"x86_64", "amd64"}:
            self.skipTest("the installers support Linux amd64 only")
        result = run(["bash", str(SCRIPTS / "install_gitleaks.sh")], self.tmp, self.env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("tools/versions.env pins", result.stderr)
        self.assertFalse((self.bin / "gitleaks").exists())


@needs_bash
class Pytools(TempDirCase):
    def test_unknown_group_is_refused(self) -> None:
        env = self.env | {"FD_TOOLS_BIN": str(self.tmp / "bin")}
        result = run(["bash", str(SCRIPTS / "install_pytools.sh"), "nonsense"], self.tmp, env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("unknown tool group", result.stderr)


@needs_bash
class CacheIsNotTrustedInCi(TempDirCase):
    """Installers that cannot re-check a cached result against a digest rebuild in CI."""

    def prepare(self) -> dict[str, str]:
        bin_dir = self.tmp / "bin"
        (bin_dir / ".installed").mkdir(parents=True)
        shim = self.tmp / "shim"
        shim.mkdir()
        fake = shim / "python3"
        fake.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
        fake.chmod(fake.stat().st_mode | stat.S_IXUSR)
        return {"FD_TOOLS_BIN": str(bin_dir), "PATH": f"{shim}:/usr/bin:/bin"}

    def test_pytools_rebuilds_in_ci_even_with_a_marker(self) -> None:
        env = self.env | self.prepare() | {"CI": "true"}
        bin_dir = Path(env["FD_TOOLS_BIN"])
        venv = bin_dir.parent / "venv-lint" / "bin"
        venv.mkdir(parents=True)
        (venv / "python").write_text("#!/bin/sh\n", encoding="utf-8")
        (venv / "python").chmod(0o755)
        digest = hashlib.sha256((SCRIPTS.parent / "tools/requirements/lint.txt").read_bytes()).hexdigest()
        (bin_dir / ".installed" / f"py-lint-{digest}").touch()
        local = run(["bash", str(SCRIPTS / "install_pytools.sh"), "lint"], self.tmp, env | {"CI": "", "GITHUB_ACTIONS": ""})
        self.assertIn("already installed", local.stdout)
        in_ci = run(["bash", str(SCRIPTS / "install_pytools.sh"), "lint"], self.tmp, env)
        self.assertNotIn("already installed", in_ci.stdout)

    def test_govulncheck_rebuilds_in_ci_even_with_a_marker(self) -> None:
        env = self.env | self.prepare() | {"CI": "true"}
        bin_dir = Path(env["FD_TOOLS_BIN"])
        version = next(
            line.split("=", 1)[1].strip()
            for line in (SCRIPTS.parent / "tools/versions.env").read_text(encoding="utf-8").splitlines()
            if line.startswith("GOVULNCHECK_VERSION=")
        )
        (bin_dir / "govulncheck").write_text("#!/bin/sh\n", encoding="utf-8")
        (bin_dir / "govulncheck").chmod(0o755)
        (bin_dir / ".installed" / f"govulncheck-{version}").touch()
        local = run(["bash", str(SCRIPTS / "install_govulncheck.sh")], self.tmp, env | {"CI": "", "GITHUB_ACTIONS": ""})
        self.assertIn("already installed", local.stdout)
        in_ci = run(["bash", str(SCRIPTS / "install_govulncheck.sh")], self.tmp, env | {"PATH": "/usr/bin:/bin"})
        self.assertEqual(in_ci.returncode, 1)
        self.assertNotIn("already installed", in_ci.stdout)


@needs_bash
class ToolsDirManifest(TempDirCase):
    def setUp(self) -> None:
        super().setUp()
        self.root = self.tmp / "fd"
        (self.root / "bin" / ".installed").mkdir(parents=True)
        (self.root / "venv-lint" / "bin").mkdir(parents=True)
        (self.root / "venv-lint" / "bin" / "yamllint").write_text("x", encoding="utf-8")
        self.env = self.env | {"FD_TOOLS_BIN": str(self.root / "bin")}

    def verify(self):
        return run(["bash", str(SCRIPTS / "verify_tools_dir.sh")], self.tmp, self.env)

    def test_expected_files_pass(self) -> None:
        (self.root / "bin" / "gitleaks").write_text("x", encoding="utf-8")
        (self.root / "bin" / "yamllint").symlink_to(self.root / "venv-lint" / "bin" / "yamllint")
        result = self.verify()
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_a_missing_directory_passes(self) -> None:
        self.env = self.env | {"FD_TOOLS_BIN": str(self.tmp / "none" / "bin")}
        self.assertEqual(self.verify().returncode, 0)

    def test_a_shadowing_binary_fails(self) -> None:
        for name in ("git", "curl", "sha256sum", "python3"):
            (self.root / "bin" / name).write_text("#!/bin/sh\n", encoding="utf-8")
            result = self.verify()
            self.assertEqual(result.returncode, 1, name)
            self.assertIn(f"unexpected entry in the tools directory: {self.root}/bin/{name}", result.stderr)
            (self.root / "bin" / name).unlink()

    def test_a_hidden_file_fails(self) -> None:
        (self.root / "bin" / ".git").write_text("x", encoding="utf-8")
        self.assertEqual(self.verify().returncode, 1)

    def test_an_unexpected_root_entry_fails(self) -> None:
        (self.root / "extra").mkdir()
        self.assertEqual(self.verify().returncode, 1)

    def test_a_symlink_out_of_the_virtual_environments_fails(self) -> None:
        (self.root / "bin" / "yamllint").symlink_to("/usr/bin/env")
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("outside the virtual environments", result.stderr)

    def test_dotdot_in_a_link_target_fails(self) -> None:
        venv_bin = self.root / "venv-lint" / "bin"
        (self.root / "bin" / "yamllint").symlink_to(f"{venv_bin}/../../../../usr/bin/env")
        result = self.verify()
        self.assertEqual(result.returncode, 1)
        self.assertIn("'.' or '..' component", result.stderr)

    def test_a_relative_link_target_fails(self) -> None:
        (self.root / "bin" / "yamllint").symlink_to("../venv-lint/bin/yamllint")
        self.assertEqual(self.verify().returncode, 1)

    def test_a_link_through_a_symlinked_venv_directory_fails(self) -> None:
        elsewhere = self.tmp / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "evil").write_text("x", encoding="utf-8")
        (self.root / "venv-semgrep").symlink_to(elsewhere)
        (elsewhere / "bin").mkdir()
        (elsewhere / "bin" / "semgrep").write_text("x", encoding="utf-8")
        (self.root / "bin" / "semgrep").symlink_to(self.root / "venv-semgrep" / "bin" / "semgrep")
        self.assertEqual(self.verify().returncode, 1)

    def test_a_setuid_file_fails(self) -> None:
        tool = self.root / "bin" / "gitleaks"
        tool.write_text("x", encoding="utf-8")
        tool.chmod(0o4755)
        self.assertEqual(self.verify().returncode, 1)

    def test_a_directory_in_bin_fails(self) -> None:
        (self.root / "bin" / "gitleaks").mkdir()
        self.assertEqual(self.verify().returncode, 1)

    def test_every_installer_binary_is_in_the_manifest(self) -> None:
        manifest = (ROOT / "tools" / "tools-manifest.txt").read_text(encoding="utf-8")
        listed = {line.split()[1] for line in manifest.splitlines() if line.startswith("bin ")}
        for script in sorted(SCRIPTS.glob("install_*.sh")):
            for found in re.findall(r'fd_install\s+"([^"]+)"', script.read_text(encoding="utf-8")):
                self.assertIn(found, listed, script.name)
        self.assertIn("govulncheck", listed)


@needs_bash
class ValeStyles(TempDirCase):
    def test_a_bad_lock_line_is_refused(self) -> None:
        lock = self.tmp / "lock"
        lock.write_text("Google https://example.com/x.zip nothex\n", encoding="utf-8")
        result = run(["bash", str(SCRIPTS / "install_vale_styles.sh"), str(lock), str(self.tmp / "styles")], self.tmp, self.env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("bad line", result.stderr)

    def test_the_real_lock_file_pins_every_package(self) -> None:
        lines = [
            line
            for line in (SCRIPTS / "vale-styles.lock").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ]
        self.assertGreaterEqual(len(lines), 2)
        for line in lines:
            name, url, digest = line.split()
            self.assertTrue(url.startswith("https://github.com/errata-ai/"), name)
            self.assertRegex(digest, r"^[0-9a-f]{64}$")
            self.assertIn("/releases/download/v", url)

    def test_a_package_that_does_not_match_its_digest_is_refused(self) -> None:
        zip_path = self.tmp / "Pkg.zip"
        zip_path.write_bytes(b"PK not really a zip")
        lock = self.tmp / "lock"
        lock.write_text(f"Pkg file://{zip_path} {'0' * 64}\n", encoding="utf-8")
        result = run(["bash", str(SCRIPTS / "install_vale_styles.sh"), str(lock), str(self.tmp / "styles")], self.tmp, self.env)
        self.assertEqual(result.returncode, 1)
        self.assertIn("does not match its pinned SHA-256", result.stderr)


@needs_bash
class GitleaksPolicy(TempDirCase):
    """The ignore list lets known synthetic history through and nothing else."""

    def gitleaks(self) -> str:
        import shutil

        local = Path.home() / ".local/share/faithful-directory/bin/gitleaks"
        found = shutil.which("gitleaks") or (str(local) if local.exists() else None)
        if not found:
            self.skipTest("gitleaks is not installed")
        return found

    def scan(self, repo: Path):
        return run(
            [self.gitleaks(), "git", "--redact", "--no-banner", "--exit-code", "1", str(repo)],
            repo,
            self.env,
        )

    def repo_with_config(self) -> Path:
        repo = self.make_repo("scan")
        for name in (".gitleaks.toml", ".gitleaksignore"):
            (repo / name).write_text((ROOT / name).read_text(encoding="utf-8"), encoding="utf-8")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-s", "-m", "config")
        return repo

    def test_a_clean_repository_passes(self) -> None:
        self.assertEqual(self.scan(self.repo_with_config()).returncode, 0)

    def test_a_new_real_looking_secret_fails(self) -> None:
        repo = self.repo_with_config()
        token = "ghp_" + "R7kQ2mZ9xT4vB1nC8wL5pY3dF6hJ0sA2eU9g"
        (repo / "deploy.env").write_text(f"GITHUB_TOKEN={token}\n", encoding="utf-8")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-s", "-m", "oops")
        result = self.scan(repo)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)

    def test_a_synthetic_sample_that_is_not_listed_still_fails(self) -> None:
        # The same text as a listed fixture, in a new place, is a new finding.
        repo = self.repo_with_config()
        begin = "-----BEGIN RSA " + "PRIVATE KEY-----"  # built at run time so this file holds no key text
        end = "-----END RSA " + "PRIVATE KEY-----"
        pem = f"{begin}\\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\\n{end}\\n"
        (repo / "other_test.go").write_text(f'package p\nvar k = `{pem}`\n', encoding="utf-8")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-s", "-m", "again")
        self.assertEqual(self.scan(repo).returncode, 1)

    def test_every_ignore_entry_is_an_exact_fingerprint(self) -> None:
        pattern = re.compile(r"^[0-9a-f]{40}:[^:*?\s]+:[a-z0-9-]+:\d+$")
        entries = [
            line
            for line in (ROOT / ".gitleaksignore").read_text(encoding="utf-8").splitlines()
            if line and not line.startswith("#")
        ]
        self.assertTrue(entries)
        for entry in entries:
            self.assertRegex(entry, pattern)
