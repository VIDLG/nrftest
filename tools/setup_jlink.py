"""Verify a manually installed macOS SEGGER J-Link Commander without installing it."""

from __future__ import annotations

import argparse
import os
import platform
import shutil
import subprocess
from collections.abc import Sequence
from pathlib import Path

VERSION = "9.80"
PACKAGE_ID = "com.segger.pkg.JLink"
INSTALL_DIR = Path("/Applications/SEGGER/JLink_V980")


def _pkgutil(*args: str) -> dict[str, str]:
    result = subprocess.run(
        ["pkgutil", *args], capture_output=True, text=True, check=True, timeout=10
    )
    return dict(line.split(": ", 1) for line in result.stdout.splitlines() if ": " in line)


def verify() -> Path:
    """Check the official PKG receipt and its owned, executable Commander binary."""
    if platform.system() != "Darwin":
        raise RuntimeError("SEGGER J-Link PKG verification requires macOS")
    receipt = _pkgutil("--pkg-info", PACKAGE_ID)
    if receipt.get("package-id") != PACKAGE_ID or receipt.get("version", "").rstrip(".") != VERSION:
        raise RuntimeError(f"expected installed SEGGER {PACKAGE_ID} version {VERSION}")
    expected = INSTALL_DIR / "JLinkExe"
    executable = shutil.which("JLinkExe")
    candidate = Path(executable) if executable else expected
    if not candidate.is_file() or candidate.resolve() != expected:
        raise RuntimeError(f"expected JLinkExe from official PKG at {expected}")
    if not os.access(expected, os.X_OK):
        raise RuntimeError(f"JLinkExe is not executable: {expected}")
    owner = _pkgutil("--file-info", str(expected))
    if owner.get("pkgid") != PACKAGE_ID or owner.get("pkg-version", "").rstrip(".") != VERSION:
        raise RuntimeError("JLinkExe is not owned by the pinned SEGGER PKG receipt")
    print(f"jlink_executable={expected}")
    print(f"jlink_pkg_version={VERSION}")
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
