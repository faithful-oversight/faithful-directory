# SPDX-FileCopyrightText: 2026 Faithful Oversight, LLC
# SPDX-License-Identifier: Apache-2.0
"""Validate release preconditions and write the release notes.

Checks, in order: the version is a releasable ``X.Y.Z``, CHANGELOG.md has a dated
section for it, and the tag ``vX.Y.Z`` is free (or already points at HEAD, so a
release that failed partway can run again). Prints the version on success and
exits non-zero with a reason on failure.

Usage: python scripts/release_preflight.py --version X.Y.Z <notes-output-path>
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

SEMVER = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")


def fail(message: str) -> int:
    """Report a failed precondition."""
    print(f"::error::{message}", file=sys.stderr)  # noqa: T201
    return 1


def changelog_section(text: str, version: str) -> str | None:
    """Return the body of the changelog section for a version, if it is dated."""
    heading = re.compile(rf"^## \[{re.escape(version)}\] - \d{{4}}-\d{{2}}-\d{{2}}$", re.MULTILINE)
    match = heading.search(text)
    if not match:
        return None
    rest = text[match.end() :]
    following = re.search(r"^## ", rest, re.MULTILINE)
    return (rest[: following.start()] if following else rest).strip()


def git(*args: str) -> str:
    """Run a fixed git command and return its output."""
    return subprocess.run(  # noqa: S603 - arguments are fixed, not user input
        ["git", *args],  # noqa: S607 - git is resolved from PATH by design
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def tag_is_free_or_here(tag: str) -> bool:
    """Return True if the tag does not exist or already points at HEAD."""
    if not git("tag", "--list", tag):
        return True
    return git("rev-list", "-n", "1", tag) == git("rev-parse", "HEAD")


def main(argv: list[str] | None = None) -> int:
    """Check the version, the changelog, and the tag, then write release notes."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--version", required=True)
    parser.add_argument("notes", type=Path)
    args = parser.parse_args(argv)
    version = args.version.removeprefix("v")
    if not SEMVER.match(version) or version == "0.0.0":
        return fail(f"version {args.version!r} is not a releasable X.Y.Z version")
    changelog = Path("CHANGELOG.md").read_text(encoding="utf-8")
    notes = changelog_section(changelog, version)
    if not notes:
        return fail(f"CHANGELOG.md has no dated section '## [{version}] - YYYY-MM-DD' with content")
    if not tag_is_free_or_here(f"v{version}"):
        return fail(f"tag v{version} already exists on a different commit")
    args.notes.write_text(notes + "\n", encoding="utf-8")
    print(version)  # noqa: T201
    return 0


if __name__ == "__main__":
    sys.exit(main())
