# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Helpers shared by the pipeline tests."""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from types import ModuleType

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS = ROOT / "scripts"
HAVE_BASH = shutil.which("bash") is not None and shutil.which("git") is not None
needs_bash = unittest.skipUnless(HAVE_BASH, "the check scripts run under bash with git")
needs_go = unittest.skipUnless(shutil.which("go") is not None, "needs the Go toolchain")


def load_module(name: str, path: Path) -> ModuleType:
    """Import a script by path, without putting its directory on sys.path."""
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module  # dataclasses look their module up here
    spec.loader.exec_module(module)
    return module


def clean_env(home: Path, **extra: str) -> dict[str, str]:
    """An environment with no user or system git configuration and no CI variables."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("GIT_", "GITHUB_", "FD_", "PR_")) and k not in {"CI", "SOURCE_DATE_EPOCH"}
    }
    env |= {
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "author@example.com",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "author@example.com",
    }
    return env | extra


def run(cmd: list[str], cwd: Path, env: dict[str, str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run a command and capture its output."""
    return subprocess.run(  # noqa: S603 - fixed commands in a temporary directory
        cmd, cwd=cwd, env=env, input=stdin, check=False, capture_output=True, text=True
    )


class TempDirCase(unittest.TestCase):
    """A test case with a private temporary directory and a clean environment."""

    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = Path(tmp.name)
        self.home = self.tmp / "home"
        self.home.mkdir()
        self.env = clean_env(self.home)

    def git(self, repo: Path, *args: str) -> str:
        result = run(["git", *args], repo, self.env)
        if result.returncode != 0:
            self.fail(f"git {' '.join(args)} failed: {result.stderr}")
        return result.stdout.strip()

    def make_repo(self, name: str = "repo") -> Path:
        """A git repository with one signed-off commit on main."""
        path = self.tmp / name
        path.mkdir()
        self.git(path, "init", "-q", "-b", "main")
        (path / "CHANGELOG.md").write_text("# Changelog\n\n## [Unreleased]\n", encoding="utf-8")
        self.git(path, "add", "-A")
        self.git(path, "commit", "-q", "-s", "-m", "base")
        return path

    def commit(
        self, repo: Path, message: str, *, sign: bool = True, files: dict[str, str] | None = None, **named: str
    ) -> str:
        for name, content in ({**(files or {}), **named}).items():
            target = repo / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", *(["-s"] if sign else []), "-m", message)
        return self.git(repo, "rev-parse", "HEAD")

    def project(self, files: dict[str, str] | None = None) -> Path:
        """A copy of the scripts in a throwaway Go module under git, to run check.sh in."""
        repo = self.make_repo("project")
        shutil.copytree(SCRIPTS, repo / "scripts", ignore=shutil.ignore_patterns("tests", "__pycache__"))
        (repo / "tools").mkdir()
        shutil.copy(ROOT / "tools" / "versions.env", repo / "tools" / "versions.env")
        shutil.copy(ROOT / "tools" / "tools-manifest.txt", repo / "tools" / "tools-manifest.txt")
        (repo / "go.mod").write_text("module github.com/faithful-oversight/faithful-directory\n\ngo 1.24\n", encoding="utf-8")
        for name, content in (files or {}).items():
            target = repo / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
        self.git(repo, "add", "-A")
        self.git(repo, "commit", "-q", "-s", "-m", "project")
        return repo

    def check(self, repo: Path, *stages: str, **env: str) -> subprocess.CompletedProcess[str]:
        # Keep the real Go caches so the throwaway modules build offline and fast.
        go_env = {k: v for k, v in os.environ.items() if k.startswith("GO") or k == "PATH"}
        full = self.env | go_env | {"HOME": os.environ.get("HOME", str(self.home))} | env
        full["FD_TOOLS_BIN"] = str(self.tmp / "no-tools")
        return run(["bash", str(repo / "scripts" / "check.sh"), *stages], repo, full)
