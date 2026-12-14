from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from tools import export_fixture_runtime as exporter

SOURCES = {
    "fixture.py": b"""from importlib.resources import files

def resource(*parts):
    return files(__package__).joinpath('firmware', *parts).read_bytes()
""",
    "__init__.py": b"from .fixture import resource\n",
    "firmware/profiles/basic.json": b'{"profile": 1}\r\n',
    "firmware/images/test.json": b'{"image": 2}',
    "firmware/contracts/test.json": b'{"contract": 3}',
}


@pytest.fixture
def package(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = tmp_path / "host" / "nrftest_fixture"
    for name, content in SOURCES.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        _ = path.write_bytes(content)
    monkeypatch.setattr(exporter, "PACKAGE_ROOT", root)
    return root


def test_reproducible_zipimport_and_nested_resources(package: Path, tmp_path: Path) -> None:
    for name in (
        "__pycache__/unwanted.py",
        "nested/other.py",
        "fixture.pyc",
        "local.json",
        "firmware/other.json",
        "firmware/images/firmware.bin",
        "firmware/contracts/nested/private.json",
    ):
        path = package / name
        path.parent.mkdir(parents=True, exist_ok=True)
        _ = path.write_bytes(b"private")

    output = tmp_path / "vendor" / "runtime.zip"
    assert exporter.main(["--output", str(output)]) == 0
    content = output.read_bytes()
    digest = hashlib.sha256(content).hexdigest()
    checksum = output.with_suffix(".zip.sha256")
    assert checksum.read_bytes() == (digest + "\n").encode("ascii")
    with zipfile.ZipFile(output) as archive:
        expected = {f"nrftest_fixture/{name}": data for name, data in SOURCES.items()}
        assert archive.namelist() == sorted(expected)
        for info in archive.infolist():
            assert archive.read(info) == expected[info.filename]
            assert info.compress_type == zipfile.ZIP_STORED
            assert info.date_time == (1980, 1, 1, 0, 0, 0)
            assert info.external_attr == 0o100644 << 16

    os.utime(package / "fixture.py", (1_000_000_000, 1_000_000_000))
    other = tmp_path / "other.zip"
    assert exporter.export_fixture_runtime(other) == digest
    assert other.read_bytes() == content
    assert exporter.main(["--output", str(output), "--check"]) == 0

    # Isolate zipimport from pytest's host/ path, site packages and already imported modules.
    script = """
import sys
sys.path.insert(0, sys.argv[1])
from nrftest_fixture import resource
assert resource('profiles', 'basic.json') == b'{"profile": 1}\\r\\n'
assert resource('images', 'test.json') == b'{"image": 2}'
assert resource('contracts', 'test.json') == b'{"contract": 3}'
"""
    _ = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, str(output)], check=True, timeout=15
    )


def test_real_fixture_runtime_zipimport_with_only_stdlib(tmp_path: Path) -> None:
    output = tmp_path / "runtime.zip"
    _ = exporter.export_fixture_runtime(output)
    work = tmp_path / "empty"
    work.mkdir()
    script = """
import json
import sys
from importlib.resources import files
from zipimport import zipimporter

archive = sys.argv[1]
sys.path.insert(0, archive)
from nrftest_fixture.direct_fixture import DirectFixture
from nrftest_fixture.fixture_attestation import assert_attestation, parse_attestation
from nrftest_fixture.fixture_attestation_wire import decode_attestation, encode_attestation
from nrftest_fixture.fixture_contract import (
    load_contract, reviewed_image_contracts, validate_profile_contract,
)
from nrftest_fixture.profile import multifunction_profile

assert DirectFixture.__module__ == "nrftest_fixture.direct_fixture"
firmware = files("nrftest_fixture") / "firmware"
for slot in ("a", "b"):
    filename = f"multifunction-rf-v2-{slot}.json"
    profile = multifunction_profile(slot)
    image = json.loads((firmware / "images" / filename).read_bytes())
    assert profile.profile_id == image["profile_id"]
    contract_path = firmware / "contracts" / filename
    contract = load_contract(contract_path)
    assert contract.image_id == image["image_id"] == f"nrf-multifunction-rf-v2-{slot}"
    assert contract in reviewed_image_contracts(contract.image_sha256)
    validate_profile_contract(contract, profile)

    # Replay the contract's wire identity offline, preserving firmware capability order.
    identity = json.loads(contract_path.read_bytes())
    del identity["fixture_role"]
    assert identity["capabilities"] == image["capabilities"]
    attestation = parse_attestation(identity)
    assert_attestation(contract, decode_attestation(encode_attestation(attestation)))

# Reject transitive dependencies on host.nrftest, tools, AutoPTS or a source checkout.
for name, module in sys.modules.copy().items():
    root = name.partition(".")[0]
    if root == "nrftest_fixture":
        assert isinstance(module.__loader__, zipimporter), name
        assert module.__loader__.archive == archive, name
    else:
        assert root == "__main__" or root in sys.stdlib_module_names, name
"""
    _ = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", script, str(output)],
        cwd=work,
        check=True,
        timeout=15,
    )


@pytest.mark.usefixtures("package")
def test_module_cli_with_only_stdlib_and_no_checkout(tmp_path: Path) -> None:
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "__init__.py").touch()
    _ = shutil.copyfile(exporter.__file__, tools / "export_fixture_runtime.py")
    command = [sys.executable, "-E", "-B", "-S", "-m", "tools.export_fixture_runtime"]
    command.extend(["--output", "vendor/runtime.zip"])
    _ = subprocess.run(command, cwd=tmp_path, check=True, timeout=15)
    _ = subprocess.run([*command, "--check"], cwd=tmp_path, check=True, timeout=15)


def test_check_is_read_only_and_refresh_uses_current_source(package: Path, tmp_path: Path) -> None:
    output = tmp_path / "vendor" / "runtime.zip"
    checksum = output.with_suffix(".zip.sha256")
    args = ["--output", str(output), "--check"]
    assert exporter.main(args) == 2
    assert not output.parent.exists()
    first = exporter.export_fixture_runtime(output)
    for path in (output, checksum):
        os.utime(path, (1_000_000_000, 1_000_000_000))
    before = [path.stat().st_mtime_ns for path in (output, checksum)]
    assert exporter.main(args) == 0
    _ = (package / "fixture.py").write_bytes(b"changed = True\n")
    assert exporter.main(args) == 2
    assert [path.stat().st_mtime_ns for path in (output, checksum)] == before
    assert exporter.export_fixture_runtime(output) != first
    assert exporter.main(args) == 0
    assert set(output.parent.iterdir()) == {output, checksum}


@pytest.mark.usefixtures("package")
@pytest.mark.parametrize("change", ["comment", "path", "content", "invalid"])
def test_check_rejects_even_rehashed_zip(tmp_path: Path, change: str) -> None:
    output = tmp_path / "runtime.zip"
    checksum = output.with_suffix(".zip.sha256")
    _ = exporter.export_fixture_runtime(output)
    if change == "invalid":
        _ = output.write_bytes(b"invalid ZIP")
    elif change == "comment":
        with zipfile.ZipFile(output, "a") as archive:
            archive.comment = b"metadata only"
    else:
        with zipfile.ZipFile(output) as archive:
            entries = [(info, archive.read(info)) for info in archive.infolist()]
        with zipfile.ZipFile(output, "w") as archive:
            for info, data in entries:
                if info.filename == "nrftest_fixture/fixture.py":
                    if change == "path":
                        info.filename = "../outside.py"
                    else:
                        data = b"changed = True\n"
                archive.writestr(info, data)
    content = output.read_bytes()
    digest = (hashlib.sha256(content).hexdigest() + "\n").encode("ascii")
    _ = checksum.write_bytes(digest)
    assert exporter.main(["--output", str(output), "--check"]) == 2
    assert output.read_bytes() == content
    assert checksum.read_bytes() == digest
    assert not (tmp_path / "outside.py").exists()


@pytest.mark.usefixtures("package")
def test_check_requires_exact_digest_bytes(tmp_path: Path) -> None:
    output = tmp_path / "runtime.zip"
    checksum = output.with_suffix(".zip.sha256")
    digest = exporter.export_fixture_runtime(output).encode("ascii")
    args = ["--output", str(output), "--check"]
    for wrong in (digest, digest + b"\r\n", digest.upper() + b"\n", b"0" * 64 + b"\n"):
        _ = checksum.write_bytes(wrong)
        assert exporter.main(args) == 2
        assert checksum.read_bytes() == wrong
    checksum.unlink()
    assert exporter.main(args) == 2
    assert not checksum.exists()


def test_staging_failure_preserves_both_files(
    package: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    output = tmp_path / "vendor" / "runtime.zip"
    _ = exporter.export_fixture_runtime(output)
    previous = {path: path.read_bytes() for path in output.parent.iterdir()}
    _ = (package / "fixture.py").write_bytes(b"changed = True\n")
    write = Path.write_bytes

    def fail_checksum(path: Path, data: bytes) -> int:
        if path.suffix == ".sha256":
            raise OSError("checksum write failed")
        return write(path, data)

    monkeypatch.setattr(Path, "write_bytes", fail_checksum)
    assert exporter.main(["--output", str(output)]) == 2
    assert {path: path.read_bytes() for path in output.parent.iterdir()} == previous


@pytest.mark.parametrize("missing", ["__init__.py", "firmware/images/test.json"])
def test_missing_source_does_not_replace_output(
    package: Path, tmp_path: Path, missing: str
) -> None:
    output = tmp_path / "runtime.zip"
    _ = output.write_bytes(b"previous")
    (package / missing).unlink()
    assert exporter.main(["--output", str(output)]) == 2
    assert output.read_bytes() == b"previous"
    assert not output.with_suffix(".zip.sha256").exists()


def _link(path: Path, target: Path) -> None:
    try:
        path.symlink_to(target, target_is_directory=target.is_dir())
    except OSError as error:
        pytest.skip(f"symlinks unavailable: {error}")


@pytest.mark.parametrize(
    "name",
    [".", "fixture.py", "firmware", "firmware/profiles", "firmware/contracts/test.json"],
)
def test_linked_sources_are_rejected(package: Path, tmp_path: Path, name: str) -> None:
    path = package / name
    target = path.rename(tmp_path / "linked-source")
    _link(path, target)
    output = tmp_path / "runtime.zip"
    with pytest.raises(exporter.FixtureRuntimeError, match="linked"):
        _ = exporter.export_fixture_runtime(output)
    assert not output.exists()


@pytest.mark.usefixtures("package")
@pytest.mark.parametrize("name", ["runtime.zip", "runtime.zip.sha256", "parent"])
@pytest.mark.parametrize("check", [False, True])
def test_linked_outputs_are_rejected_before_writing(tmp_path: Path, name: str, check: bool) -> None:
    target = tmp_path / "untouched"
    output = tmp_path / "runtime.zip"
    if name == "parent":
        target.mkdir()
        output = tmp_path / name / output.name
    elif name == "runtime.zip":
        _ = target.write_bytes(b"original")
    _link(tmp_path / name, target)
    with pytest.raises(exporter.FixtureRuntimeError, match="linked"):
        _ = exporter.export_fixture_runtime(output, check=check)
    assert (tmp_path / name).is_symlink()
    if name == "runtime.zip":
        assert target.read_bytes() == b"original"
    else:
        assert not output.exists()
    assert not output.with_suffix(".zip.sha256").exists()


def test_cli_requires_explicit_safe_zip(package: Path, tmp_path: Path) -> None:
    with pytest.raises(SystemExit) as error:
        _ = exporter.main([])
    assert error.value.code == 2
    other = tmp_path / "other.py"
    _ = other.write_bytes(b"preserve")
    for path in (
        other,
        package / "output.zip",
        tmp_path / "host/../host/nrftest_fixture/output.zip",
        tmp_path / "__pycache__/bad.zip",
    ):
        assert exporter.main(["--output", str(path)]) == 2
    assert other.read_bytes() == b"preserve"
    assert not (package / "output.zip").exists()
    assert not (tmp_path / "__pycache__").exists()
