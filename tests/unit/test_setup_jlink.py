"""Require the exact vendor PKG receipt and its owned J-Link executable."""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import setup_jlink as jlink


class JLinkToolchainTests(unittest.TestCase):
    def test_manual_pkg_receipt_and_binary_owner_are_both_required(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "JLink_V980"
            directory.mkdir()
            executable = directory / "JLinkExe"
            executable.write_bytes(b"test commander")
            executable.chmod(0o755)
            receipt = {"package-id": jlink.PACKAGE_ID, "version": "9.80."}
            owner = {"pkgid": jlink.PACKAGE_ID, "pkg-version": "9.80."}

            def pkgutil(*args: str) -> dict[str, str]:
                if args == ("--pkg-info", jlink.PACKAGE_ID):
                    return receipt
                self.assertEqual(args, ("--file-info", str(executable)))
                return owner

            with (
                patch.object(jlink.platform, "system", return_value="Darwin"),
                patch.object(jlink, "SEGGER_ROOT", Path(temporary)),
                patch.object(jlink, "_pkgutil", side_effect=pkgutil),
                patch.object(jlink.shutil, "which", return_value=str(executable)),
            ):
                self.assertEqual(jlink.verify(), executable)
                for key, invalid in (("version", "9.79."), ("package-id", "other")):
                    with self.subTest(receipt=key):
                        previous = receipt[key]
                        receipt[key] = invalid
                        with self.assertRaisesRegex(RuntimeError, "expected installed"):
                            jlink.verify()
                        receipt[key] = previous
                for key, invalid in (("pkg-version", "9.79."), ("pkgid", "other")):
                    with self.subTest(owner=key):
                        previous = owner[key]
                        owner[key] = invalid
                        with self.assertRaisesRegex(RuntimeError, "not owned"):
                            jlink.verify()
                        owner[key] = previous
                executable.chmod(0o644)
                with self.assertRaisesRegex(RuntimeError, "not executable"):
                    jlink.verify()

    def test_newer_official_pkg_version_resolves_dynamically(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "JLink_V986"
            directory.mkdir()
            executable = directory / "JLinkExe"
            executable.write_bytes(b"test commander")
            executable.chmod(0o755)
            receipt = {"package-id": jlink.PACKAGE_ID, "version": "9.86."}
            owner = {"pkgid": jlink.PACKAGE_ID, "pkg-version": "9.86."}

            def pkgutil(*args: str) -> dict[str, str]:
                if args == ("--pkg-info", jlink.PACKAGE_ID):
                    return receipt
                return owner

            with (
                patch.object(jlink.platform, "system", return_value="Darwin"),
                patch.object(jlink, "SEGGER_ROOT", Path(temporary)),
                patch.object(jlink, "_pkgutil", side_effect=pkgutil),
                patch.object(jlink.shutil, "which", return_value=str(executable)),
            ):
                self.assertEqual(jlink.verify(), executable)

    def test_unrelated_path_binary_is_not_accepted_even_with_vendor_receipt(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary) / "JLink_V980"
            directory.mkdir()
            executable = directory / "JLinkExe"
            executable.touch(mode=0o755)
            unrelated = Path(temporary) / "JLinkExe"
            unrelated.touch(mode=0o755)
            with (
                patch.object(jlink.platform, "system", return_value="Darwin"),
                patch.object(jlink, "SEGGER_ROOT", Path(temporary)),
                patch.object(
                    jlink,
                    "_pkgutil",
                    return_value={"package-id": jlink.PACKAGE_ID, "version": "9.80."},
                ),
                patch.object(jlink.shutil, "which", return_value=str(unrelated)),
                self.assertRaisesRegex(RuntimeError, "expected JLinkExe"),
            ):
                jlink.verify()


if __name__ == "__main__":
    unittest.main()
