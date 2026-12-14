"""Export or check the offline Python fixture runtime. This does not release firmware."""

from __future__ import annotations

import argparse
import hashlib
import io
import os
import sys
import tempfile
import zipfile
from pathlib import Path

PACKAGE_ROOT = Path(__file__).absolute().parents[1] / "host" / "nrftest_fixture"


class FixtureRuntimeError(ValueError):
    """The source package or its offline copy cannot be used safely."""


def _check_path(path: Path) -> None:
    # Resolving first would hide links, including ones above the package or output directory.
    absolute = path.absolute()
    for part in (*reversed(absolute.parents), absolute):
        if part.name == "__pycache__" or part.is_symlink() or part.is_junction():
            raise FixtureRuntimeError(f"cache or linked path is not allowed: {part}")


def _direct_files(directory: Path, suffix: str) -> list[Path]:
    _check_path(directory)
    paths = [path for path in directory.iterdir() if path.suffix == suffix]
    if not paths:
        raise FixtureRuntimeError(f"missing *{suffix} files in {directory}")
    return paths


def _source_members() -> dict[str, bytes]:
    paths = _direct_files(PACKAGE_ROOT, ".py")
    if not any(path.name == "__init__.py" for path in paths):
        raise FixtureRuntimeError("missing nrftest_fixture/__init__.py")
    firmware = PACKAGE_ROOT / "firmware"
    for group in ("profiles", "images", "contracts"):
        paths.extend(_direct_files(firmware / group, ".json"))

    members: dict[str, bytes] = {}
    for path in paths:
        _check_path(path)
        if not path.is_file() or "\\" in path.name or ":" in path.name:
            raise FixtureRuntimeError(f"missing or unsafe runtime file: {path}")
        members[path.relative_to(PACKAGE_ROOT.parent).as_posix()] = path.read_bytes()
    return dict(sorted(members.items()))


def _archive(members: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", allowZip64=False) as archive:
        for name, content in members.items():
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, content)
    return buffer.getvalue()


def _check_archive(content: bytes, members: dict[str, bytes]) -> None:
    with zipfile.ZipFile(io.BytesIO(content)) as archive:
        if archive.namelist() != list(members):
            raise FixtureRuntimeError("runtime ZIP member paths mismatch")
        for name, expected in members.items():
            if archive.read(name) != expected:
                raise FixtureRuntimeError(f"runtime ZIP member content mismatch: {name}")


def export_fixture_runtime(output_path: Path, *, check: bool = False) -> str:
    """Refresh the explicit ZIP and its digest, or verify both without writing."""
    if output_path.suffix != ".zip" or ":" in output_path.name or "\\" in output_path.name:
        raise FixtureRuntimeError("output must be a .zip file")
    # Check links before collapsing '..', then validate both normalized destinations.
    if ".." in output_path.parts:
        _check_path(output_path)
    output_path = Path(os.path.abspath(output_path))
    if output_path.is_relative_to(PACKAGE_ROOT):
        raise FixtureRuntimeError("output must be outside nrftest_fixture")
    checksum_path = output_path.with_suffix(".zip.sha256")
    for path in (output_path, checksum_path):
        _check_path(path)
        if path.exists() and not path.is_file():
            raise FixtureRuntimeError(f"output is not a regular file: {path}")

    members = _source_members()
    content = _archive(members)
    digest = hashlib.sha256(content).hexdigest()
    checksum = (digest + "\n").encode("ascii")
    if check:
        actual = output_path.read_bytes()
        if actual != content:
            raise FixtureRuntimeError(f"runtime ZIP mismatch: {output_path}")
        if checksum_path.read_bytes() != checksum:
            raise FixtureRuntimeError(f"SHA-256 mismatch: {checksum_path}")
        # Only parse an archive whose bytes already match the local source build.
        _check_archive(actual, members)
    else:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        # Stage both files on the destination filesystem and replace the digest last.
        with tempfile.TemporaryDirectory(dir=output_path.parent) as staging:
            staged_zip = Path(staging) / output_path.name
            staged_checksum = Path(staging) / checksum_path.name
            _ = staged_zip.write_bytes(content)
            _ = staged_checksum.write_bytes(checksum)
            _ = staged_zip.replace(output_path)
            _ = staged_checksum.replace(checksum_path)
    return digest


class _Arguments(argparse.Namespace):
    output: Path = Path()
    check: bool = False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    _ = parser.add_argument("--output", type=Path, required=True, help="destination runtime .zip")
    _ = parser.add_argument("--check", action="store_true", help="verify without writing")
    args = parser.parse_args(argv, namespace=_Arguments())
    try:
        digest = export_fixture_runtime(args.output, check=args.check)
    except (OSError, ValueError, zipfile.BadZipFile, zipfile.LargeZipFile) as error:
        print(f"Fixture runtime error: {error}", file=sys.stderr)
        return 2
    action = "checked" if args.check else "exported"
    print(f"Fixture runtime sources {action}: {args.output} (SHA-256 {digest})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
