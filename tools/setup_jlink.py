"""Verify a manually installed macOS SEGGER J-Link Commander without installing it."""

from __future__ import annotations

import argparse
import os
import platform
import re
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

MIN_VERSION = (9, 80)
PACKAGE_ID = "com.segger.pkg.JLink"
SEGGER_ROOT = Path("/Applications/SEGGER")
_VERSION_RE = re.compile(r"^(\d+)\.(\d+)(?:\.[0-9A-Za-z]+)*$")


def _parse_version(raw: str) -> tuple[int, int] | None:
    match = _VERSION_RE.match(raw.strip().rstrip("."))
    if not match:
        return None
    return (int(match.group(1)), int(match.group(2)))


def _install_dir_for(version_str: str) -> Path:
    parsed = _parse_version(version_str)
    if parsed is None:
        raise RuntimeError(f"unrecognized SEGGER J-Link version: {version_str!r}")
    major, minor = parsed
    return SEGGER_ROOT / f"JLink_V{major}{minor:02d}"


def _pkgutil(*args: str) -> dict[str, str]:
    result = subprocess.run(
        ["pkgutil", *args], capture_output=True, text=True, check=True, timeout=10
    )
    return dict(line.split(": ", 1) for line in result.stdout.splitlines() if ": " in line)


def verify() -> Path:
    """Check the official PKG receipt (>= MIN_VERSION) and its owned Commander binary."""
    if platform.system() != "Darwin":
        raise RuntimeError("SEGGER J-Link PKG verification requires macOS")
    receipt = _pkgutil("--pkg-info", PACKAGE_ID)
    installed_version = receipt.get("version", "").rstrip(".")
    parsed = _parse_version(installed_version)
    if receipt.get("package-id") != PACKAGE_ID or parsed is None or parsed < MIN_VERSION:
        min_text = f"{MIN_VERSION[0]}.{MIN_VERSION[1]:02d}"
        raise RuntimeError(
            f"expected installed SEGGER {PACKAGE_ID} version >= {min_text} "
            f"(got {installed_version!r})"
        )
    expected = _install_dir_for(installed_version) / "JLinkExe"
    executable = shutil.which("JLinkExe")
    candidate = Path(executable) if executable else expected
    if not candidate.is_file() or candidate.resolve() != expected.resolve():
        raise RuntimeError(f"expected JLinkExe from official PKG at {expected}")
    if not os.access(expected, os.X_OK):
        raise RuntimeError(f"JLinkExe is not executable: {expected}")
    owner = _pkgutil("--file-info", str(expected))
    if (
        owner.get("pkgid") != PACKAGE_ID
        or owner.get("pkg-version", "").rstrip(".") != installed_version
    ):
        raise RuntimeError("JLinkExe is not owned by the installed SEGGER PKG receipt")
    print(f"jlink_executable={expected}")
    print(f"jlink_pkg_version={installed_version}")
    return expected


def main(argv: Sequence[str] | None = None) -> None:
    """Run only the non-installing vendor PKG verification."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args(argv)
    try:
        verify()
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"J-Link tool error: {error}\n")


if __name__ == "__main__":
    main()
