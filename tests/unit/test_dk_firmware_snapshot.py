"""Hardware-free snapshot integrity and borrowed physical ownership regressions."""

import hashlib
import io
import json
import os
import stat
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import Mock

import pytest
from intelhex import IntelHex

from host.nrftest.target_reset import TargetResetError
from host.nrftest_fixture import resource_lease
from host.nrftest_fixture.resource_lease import DeviceLease, ResourceLeaseError
from tests.unit.test_firmware_image import multifunction_document
from tools import flash_dk_firmware as flash
from tools.build_firmware import ATTESTATION_SLOT_MARKER, ATTESTATION_ZERO_DIGEST, NRF52840DK_TARGET
from tools.config import ResolvedValue


def attested_hex(label: str) -> tuple[bytes, str]:
    prefix = label.encode("ascii") + b"\x00" + ATTESTATION_SLOT_MARKER
    suffix = b"\x00tail"
    digest = hashlib.sha256(prefix + ATTESTATION_ZERO_DIGEST.encode() + suffix).hexdigest()
    image = IntelHex()
    image.frombytes(prefix + digest.encode() + suffix, offset=NRF52840DK_TARGET.application_start)
    output = io.StringIO()
    image.write_hex_file(output)
    return output.getvalue().encode("ascii"), digest


@dataclass
class SnapshotCase:
    settings: dict[str, ResolvedValue]
    hex_path: Path
    manifest_path: Path
    hex_bytes: bytes
    digest: str


@pytest.fixture
def snapshot_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> SnapshotCase:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path / "leases")

    def forbidden_programmer(*args: object, **kwargs: object) -> None:
        pytest.fail("unit tests must never construct a hardware programmer")

    monkeypatch.setattr(flash, "PyLinkFirmwareProgrammer", forbidden_programmer)
    build_dir = tmp_path / "build"
    build_root = build_dir / NRF52840DK_TARGET.output_directory
    hex_path = build_root / "zephyr" / "zephyr.hex"
    hex_path.parent.mkdir(parents=True)
    hex_bytes, normalized = attested_hex("original")
    hex_path.write_bytes(hex_bytes)
    digest = hashlib.sha256(hex_bytes).hexdigest()
    manifest_path = build_root / "nrftest-build-manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "target": NRF52840DK_TARGET.name,
                "board": NRF52840DK_TARGET.board,
                "artifacts": [{"path": "zephyr/zephyr.hex", "sha256": digest}],
                "attestation": {
                    "normalized_image_sha256": normalized,
                    "installed_identity": {"image_id": "original", "image_sha256": normalized},
                },
            }
        ),
        encoding="utf-8",
    )
    return SnapshotCase(
        settings={
            "build_dir": ResolvedValue(str(build_dir), "test"),
            "reports_dir": ResolvedValue(str(tmp_path / "reports"), "test"),
            "debugger_serial": ResolvedValue("000123", "test"),
            "jlink_library": ResolvedValue(str(tmp_path / "mock-library"), "test"),
        },
        hex_path=hex_path,
        manifest_path=manifest_path,
        hex_bytes=hex_bytes,
        digest=digest,
    )


def test_snapshot_owns_readonly_bytes_and_defensive_manifest(snapshot_case: SnapshotCase) -> None:
    case = snapshot_case
    manifest_bytes = case.manifest_path.read_bytes()
    with flash.snapshot_dk_firmware(case.settings, case.digest) as snapshot:
        assert snapshot.hex_path != case.hex_path
        assert snapshot.manifest_path != case.manifest_path
        assert snapshot.hex_path.read_bytes() == case.hex_bytes
        assert snapshot.manifest_sha256 == hashlib.sha256(manifest_bytes).hexdigest()
        assert snapshot.manifest_path.read_bytes() == manifest_bytes
        if os.name != "nt":
            assert stat.S_IMODE(snapshot.hex_path.parent.stat().st_mode) == 0o700
            assert stat.S_IMODE(snapshot.hex_path.stat().st_mode) == 0o400
            assert stat.S_IMODE(snapshot.manifest_path.stat().st_mode) == 0o400
        manifest = snapshot.manifest
        manifest["attestation"]["installed_identity"]["image_id"] = "mutated"
        manifest["artifacts"][0]["sha256"] = "ff" * 32
        assert snapshot.manifest["attestation"]["installed_identity"]["image_id"] == "original"
        case.hex_path.unlink()
        case.manifest_path.unlink()
        snapshot.verify(case.digest)
    assert not snapshot.hex_path.parent.exists()
    with pytest.raises(flash.DkFlashError, match="unable to read artifact"):
        snapshot.verify(case.digest)


def test_multifunction_manifest_is_selected_and_snapshotted_without_hardware(
    snapshot_case: SnapshotCase,
) -> None:
    case = _write_image(snapshot_case, "multi-rf-v1-b")
    manifest = json.loads(case.manifest_path.read_bytes())
    manifest["image_request"] = multifunction_document()
    manifest["attestation"]["installed_identity"]["capabilities"] = multifunction_document()[
        "capabilities"
    ]
    manifest["zephyr"] = {"source_audit": {"dirty": True, "evidence": "development-local-changes"}}
    case.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with flash.snapshot_dk_firmware(
        {**case.settings, "build_dir": ResolvedValue(None, "unset")},
        case.digest,
        manifest_path=case.manifest_path,
    ) as snapshot:
        snapshot.verify(case.digest)
        assert snapshot.manifest["image_request"]["fixture_role"] == "multifunction-rf"
        assert (
            snapshot.manifest["attestation"]["installed_identity"]["capabilities"]
            == multifunction_document()["capabilities"]
        )
        assert snapshot.manifest["zephyr"]["source_audit"]["dirty"] is True


def test_snapshot_rejects_duplicate_nested_json_before_programming(
    snapshot_case: SnapshotCase,
) -> None:
    case = snapshot_case
    content = case.manifest_path.read_bytes().replace(b'"sha256":', b'"sha256":"wrong","sha256":')
    case.manifest_path.write_bytes(content)
    with pytest.raises(flash.DkFlashError, match="duplicate JSON field: sha256"):
        flash.flash_dk_firmware(case.settings, case.digest)


@pytest.mark.parametrize("mutation", ["data", "slot", "missing-digest", "malformed"])
def test_rehashed_hex_must_prove_attestation_before_programming(
    snapshot_case: SnapshotCase, mutation: str
) -> None:
    case = snapshot_case
    manifest = json.loads(case.manifest_path.read_bytes())
    if mutation == "missing-digest":
        del manifest["attestation"]["normalized_image_sha256"]
    elif mutation == "malformed":
        case.hex_path.write_bytes(b"invalid HEX")
    else:
        image = IntelHex(str(case.hex_path))
        offset = 0 if mutation == "data" else len(b"original\x00" + ATTESTATION_SLOT_MARKER)
        image[offset] ^= 1
        image.write_hex_file(str(case.hex_path))
    confirmed = hashlib.sha256(case.hex_path.read_bytes()).hexdigest()
    manifest["artifacts"][0]["sha256"] = confirmed
    case.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(flash.DkFlashError, match="attested DK HEX|normalized_image_sha256"):
        flash.flash_dk_firmware(case.settings, confirmed)


def test_unattested_transport_snapshot_does_not_require_an_attestation_slot(
    snapshot_case: SnapshotCase,
) -> None:
    case = snapshot_case
    image = IntelHex()
    image.frombytes(b"transport only")
    image.write_hex_file(str(case.hex_path))
    digest = hashlib.sha256(case.hex_path.read_bytes()).hexdigest()
    manifest = json.loads(case.manifest_path.read_bytes())
    manifest["artifacts"][0]["sha256"] = digest
    manifest["attestation"] = None
    case.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with flash.snapshot_dk_firmware(case.settings, digest) as snapshot:
        snapshot.verify(digest)


def test_snapshot_cleanup_on_consumer_error(snapshot_case: SnapshotCase) -> None:
    case = snapshot_case
    with (
        pytest.raises(RuntimeError, match="consumer failed"),
        flash.snapshot_dk_firmware(case.settings, case.digest) as snapshot,
    ):
        raise RuntimeError("consumer failed")
    assert not snapshot.hex_path.parent.exists()


@pytest.mark.parametrize("artifact", ["hex", "manifest"])
def test_private_snapshot_tampering_is_rejected(snapshot_case: SnapshotCase, artifact: str) -> None:
    case = snapshot_case
    with flash.snapshot_dk_firmware(case.settings, case.digest) as snapshot:
        path = snapshot.hex_path if artifact == "hex" else snapshot.manifest_path
        path.chmod(0o600)
        path.write_bytes(b"changed")
        with pytest.raises(flash.DkFlashError, match="bytes changed|HEX changed"):
            snapshot.verify(case.digest)
        with pytest.raises(flash.DkFlashError, match="bytes changed|HEX changed"):
            flash.flash_dk_firmware(case.settings, case.digest, snapshot=snapshot)
    with DeviceLease("jlink", "123", purpose="after-rejection"):
        pass


@pytest.mark.parametrize("artifact", ["hex", "manifest"])
def test_linked_source_artifact_is_rejected(snapshot_case: SnapshotCase, artifact: str) -> None:
    case = snapshot_case
    path = case.hex_path if artifact == "hex" else case.manifest_path
    target = path.with_suffix(".source")
    path.rename(target)
    path.symlink_to(target)
    with (
        pytest.raises(flash.DkFlashError, match="not a regular file"),
        flash.snapshot_dk_firmware(case.settings, case.digest),
    ):
        pytest.fail("linked artifact accepted")


@pytest.mark.parametrize("directory", ["build", "zephyr"])
def test_linked_build_directory_is_rejected(snapshot_case: SnapshotCase, directory: str) -> None:
    case = snapshot_case
    path = case.manifest_path.parent if directory == "build" else case.hex_path.parent
    target = path.with_name(path.name + "-source")
    path.rename(target)
    path.symlink_to(target, target_is_directory=True)
    with (
        pytest.raises(flash.DkFlashError, match="directories must not be symlinks"),
        flash.snapshot_dk_firmware(case.settings, case.digest),
    ):
        pytest.fail("linked directory accepted")


@pytest.mark.parametrize("replacement_kind", ["file", "symlink", "fifo"])
def test_replacement_at_open_is_rejected_without_reading(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replacement_kind: str
) -> None:
    if replacement_kind == "fifo" and not hasattr(os, "mkfifo"):
        pytest.skip("FIFO regression requires POSIX")
    path = tmp_path / "artifact"
    path.write_bytes(b"original")
    replacement = tmp_path / "replacement"
    replacement.write_bytes(b"replacement")
    open_file = os.open

    def replace_then_open(selected, flags, *args, **kwargs):
        assert Path(selected) == path
        path.unlink()
        if replacement_kind == "file":
            replacement.rename(path)
        elif replacement_kind == "symlink":
            path.symlink_to(replacement)
            if hasattr(os, "O_NOFOLLOW"):
                assert flags & os.O_NOFOLLOW
        else:
            assert flags & os.O_NONBLOCK
            os.mkfifo(path)
        return open_file(selected, flags, *args, **kwargs)

    monkeypatch.setattr(flash.os, "open", replace_then_open)
    with pytest.raises(flash.DkFlashError, match="changed during snapshot|unable to read artifact"):
        flash._read_stable_bytes(path)


@pytest.mark.parametrize("replacement", [False, True])
def test_change_after_read_is_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, replacement: bool
) -> None:
    path = tmp_path / "artifact"
    path.write_bytes(b"original")
    fstat = os.fstat
    calls = 0

    def change_before_finished_stat(descriptor):
        nonlocal calls
        calls += 1
        if calls == 2:
            if replacement:
                target = path.with_suffix(".replacement")
                target.write_bytes(b"original")
                target.replace(path)
            else:
                path.write_bytes(b"changed during read")
        return fstat(descriptor)

    monkeypatch.setattr(flash.os, "fstat", change_before_finished_stat)
    with pytest.raises(flash.DkFlashError, match="changed during snapshot"):
        flash._read_stable_bytes(path)


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("schema_version", True, "schema_version"),
        ("target", "other", "not for target"),
        ("board", "other", "not for target"),
        ("artifacts", [], "exactly one"),
        ("artifacts", [{"path": "zephyr/zephyr.hex", "sha256": "bad"}], "canonical"),
        ("artifacts", [{"path": "./zephyr/zephyr.hex", "sha256": "ab" * 32}], "exactly one"),
        ("artifacts", [{"path": "other/zephyr.hex", "sha256": "ab" * 32}], "exactly one"),
        (
            "artifacts",
            [{"path": "zephyr/zephyr.hex", "sha256": "ab" * 32}] * 2,
            "exactly one",
        ),
    ],
)
def test_invalid_manifest_rejects_before_hardware(
    snapshot_case: SnapshotCase, field: str, value: object, message: str
) -> None:
    case = snapshot_case
    manifest = json.loads(case.manifest_path.read_bytes())
    manifest[field] = value
    case.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(flash.DkFlashError, match=message):
        flash.flash_dk_firmware(case.settings, case.digest)
    with DeviceLease("jlink", "123", purpose="after-invalid-manifest"):
        pass


@pytest.mark.parametrize("borrowed_state", ["inactive", "released", "wrong-device"])
def test_invalid_borrowed_lease_rejects_before_snapshot_or_hardware(
    snapshot_case: SnapshotCase, monkeypatch: pytest.MonkeyPatch, borrowed_state: str
) -> None:
    case = snapshot_case
    lease = DeviceLease(
        "jlink", "124" if borrowed_state == "wrong-device" else "123", purpose="borrowed"
    )
    if borrowed_state != "inactive":
        lease.acquire()
    if borrowed_state == "released":
        lease.release()

    def forbidden_snapshot(*args, **kwargs):
        pytest.fail("invalid borrowed lease must reject before snapshot")

    monkeypatch.setattr(flash, "snapshot_dk_firmware", forbidden_snapshot)
    try:
        with pytest.raises(flash.DkFlashError, match="borrowed lease is not active"):
            flash.flash_dk_firmware(case.settings, case.digest, lease=lease)
        assert lease.active == (borrowed_state == "wrong-device")
    finally:
        lease.release()


def test_active_transport_blocks_flash_even_with_same_borrowed_lease(
    snapshot_case: SnapshotCase,
) -> None:
    case = snapshot_case
    with DeviceLease("jlink", "00123", purpose="BTP") as owner, owner.transport() as require:
        with pytest.raises(flash.DkFlashError, match="active transport"):
            flash.flash_dk_firmware(case.settings, case.digest, lease=owner)
        require()


@pytest.mark.skipif(os.name == "nt", reason="Windows locks open files against rename")
def test_programmer_close_cannot_certify_a_replaced_lock(
    snapshot_case: SnapshotCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = snapshot_case
    programmer = Mock()
    programmer.flash_hex.return_value = len(case.hex_bytes)
    monkeypatch.setattr(flash, "PyLinkFirmwareProgrammer", lambda *_: programmer)
    with DeviceLease("jlink", "123", purpose="borrowed") as owner:
        programmer.close.side_effect = lambda: owner.path.rename(owner.path.with_suffix(".old"))
        with pytest.raises(flash.DkFlashError) as caught:
            flash.flash_dk_firmware(case.settings, case.digest, lease=owner)
        assert caught.value.attempt.phase == "transport_release"
        assert "not active" in caught.value.attempt.cleanup_detail
    programmer.close.assert_called_once_with()
    reports = Path(str(case.settings["reports_dir"].value)) / "firmware-flash-dk"
    (report_path,) = reports.glob("*.json")
    assert json.loads(report_path.read_bytes())["outcome"] == "environment-failure"


@pytest.mark.parametrize("fail_close", [False, True])
def test_interrupted_programming_is_reported_and_propagated_after_cleanup(
    snapshot_case: SnapshotCase, monkeypatch: pytest.MonkeyPatch, fail_close: bool
) -> None:
    case = snapshot_case
    programmer = Mock()
    interrupted = KeyboardInterrupt("programming interrupted")
    close_error = OSError("programmer close failed")
    programmer.flash_hex.side_effect = interrupted
    if fail_close:
        programmer.close.side_effect = close_error
    monkeypatch.setattr(flash, "PyLinkFirmwareProgrammer", lambda *_: programmer)
    with pytest.raises(BaseExceptionGroup if fail_close else KeyboardInterrupt) as caught:
        flash.flash_dk_firmware(case.settings, case.digest)
    if fail_close:
        assert caught.value.exceptions == (interrupted, close_error)
    else:
        assert caught.value is interrupted
    programmer.close.assert_called_once_with()
    reports = Path(str(case.settings["reports_dir"].value)) / "firmware-flash-dk"
    (report_path,) = reports.glob("*.json")
    report = json.loads(report_path.read_bytes())
    assert report["outcome"] == "environment-failure"
    assert "programming interrupted" in report["primary_detail"]
    assert (report["cleanup_detail"] is not None) is fail_close
    with DeviceLease("jlink", "123", purpose="after interruption"):
        pass


@pytest.mark.parametrize("primary", [KeyboardInterrupt("stop"), TargetResetError("flash failed")])
def test_flash_report_failure_keeps_programmer_and_close_errors(
    snapshot_case: SnapshotCase, monkeypatch: pytest.MonkeyPatch, primary: BaseException
) -> None:
    case = snapshot_case
    programmer = Mock()
    close = OSError("close failed")
    reporting = flash.TelemetryError("report failed")
    programmer.flash_hex.side_effect = primary
    programmer.close.side_effect = close
    monkeypatch.setattr(flash, "PyLinkFirmwareProgrammer", lambda *_: programmer)
    monkeypatch.setattr(flash, "write_json_report", Mock(side_effect=reporting))
    with pytest.raises(BaseExceptionGroup) as caught:
        flash.flash_dk_firmware(case.settings, case.digest)
    assert caught.value.exceptions == (primary, close, reporting)
    programmer.close.assert_called_once()
    with DeviceLease("jlink", "123", purpose="after reporting failure"):
        pass


def fail_cleanup(monkeypatch: pytest.MonkeyPatch, phase: str) -> None:
    if phase == "lease_release":

        def fail_unlock(_stream):
            raise OSError("injected unlock failure")

        monkeypatch.setattr(
            resource_lease.InterprocessFileLock, "_unlock", staticmethod(fail_unlock)
        )
    else:
        assert phase == "snapshot_cleanup"

        class FailingDirectory(flash.TemporaryDirectory):
            def cleanup(self):
                super().cleanup()
                raise OSError("injected snapshot cleanup failure")

        monkeypatch.setattr(flash, "TemporaryDirectory", FailingDirectory)


@pytest.mark.parametrize("phase", ["snapshot_cleanup", "lease_release"])
def test_standalone_flash_waits_for_owned_cleanup_before_success(
    snapshot_case: SnapshotCase, monkeypatch: pytest.MonkeyPatch, capsys, phase: str
) -> None:
    case = snapshot_case
    programmer = Mock()
    programmer.flash_hex.return_value = 0
    monkeypatch.setattr(flash, "PyLinkFirmwareProgrammer", lambda *_: programmer)
    with monkeypatch.context() as faults:
        fail_cleanup(faults, phase)
        with pytest.raises(flash.DkFlashError, match="flash failed"):
            flash.flash_dk_firmware(case.settings, case.digest)
    programmer.close.assert_called_once_with()
    reports = Path(str(case.settings["reports_dir"].value)) / "firmware-flash-dk"
    (report_path,) = reports.glob("*.json")
    report = json.loads(report_path.read_bytes())
    assert report["outcome"] == "environment-failure"
    assert report["phase"] == phase
    assert report["primary_detail"] is None
    assert "injected" in report["cleanup_detail"]
    assert "command succeeded" not in capsys.readouterr().out
    with DeviceLease("jlink", "123", purpose="after failure"):
        pass


@pytest.mark.parametrize("failure_stage", [None, "open", "snapshot", "flash", "reset"])
@pytest.mark.parametrize("close_failure", [False, True])
def test_flash_uses_private_snapshot_and_preserves_borrowed_lease(
    snapshot_case: SnapshotCase,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure_stage: str | None,
    close_failure: bool,
) -> None:
    case = snapshot_case
    events: list[str] = []
    primary_error = TargetResetError(f"injected {failure_stage} failure")
    cleanup_error = TargetResetError("injected close failure")
    failed = failure_stage is not None or close_failure
    caught: flash.DkFlashError | None = None

    def assert_exclusive() -> None:
        lease.require("jlink", "000123")
        with pytest.raises(ResourceLeaseError, match="active transport"), lease.transport():
            pytest.fail("competing transport admitted while programming")

    class Programmer:
        def __init__(self, library_path: Path, debugger_serial: int) -> None:
            assert debugger_serial == 123
            assert_exclusive()

        def open(self) -> None:
            assert_exclusive()
            events.append("open")
            case.hex_path.write_bytes(b"concurrent rebuild")
            case.manifest_path.write_text("{}", encoding="utf-8")
            if failure_stage == "open":
                raise primary_error
            if failure_stage == "snapshot":
                snapshot.hex_path.chmod(0o600)
                snapshot.hex_path.write_bytes(b"private bytes changed during programmer open")

        def flash_hex(self, path: Path, address: int) -> int:
            assert_exclusive()
            events.append("flash")
            assert path == snapshot.hex_path
            assert path.read_bytes() == case.hex_bytes
            assert address == NRF52840DK_TARGET.application_start
            if failure_stage == "flash":
                raise primary_error
            events.append("reset")
            if failure_stage == "reset":
                raise primary_error
            return len(case.hex_bytes)

        def close(self) -> None:
            assert_exclusive()
            events.append("close")
            if close_failure:
                raise cleanup_error

    monkeypatch.setattr(flash, "PyLinkFirmwareProgrammer", Programmer)
    with DeviceLease("jlink", "00123", purpose="owner") as lease:
        with flash.snapshot_dk_firmware(case.settings, case.digest) as snapshot:
            if not failed:
                flash.flash_dk_firmware(case.settings, case.digest, lease=lease, snapshot=snapshot)
            else:
                with pytest.raises(flash.DkFlashError, match="firmware flash failed") as failure:
                    flash.flash_dk_firmware(
                        case.settings, case.digest, lease=lease, snapshot=snapshot
                    )
                caught = failure.value
            with lease.transport() as require:
                require()
            assert snapshot.hex_path.exists()
        assert not snapshot.hex_path.parent.exists()
    if failure_stage in {"open", "snapshot"}:
        assert events == ["open", "close"]
    elif failure_stage == "flash":
        assert events == ["open", "flash", "close"]
    else:
        assert events == ["open", "flash", "reset", "close"]
    report_paths = list(
        (Path(str(case.settings["reports_dir"].value)) / "firmware-flash-dk").glob("*.json")
    )
    assert len(report_paths) == 1
    report = json.loads(report_paths[0].read_bytes())
    assert report["hex"]["sha256"] == case.digest
    assert report["outcome"] == ("environment-failure" if failed else "command-succeeded")
    assert report["flashed_bytes"] == (len(case.hex_bytes) if failure_stage is None else None)
    assert report["cleanup_detail"] == (
        "TargetResetError: injected close failure" if close_failure else None
    )
    assert ("flash command succeeded" in capsys.readouterr().out) == (not failed)
    if failed:
        assert caught is not None
        assert report["detail"] == str(caught.__cause__)
        if failure_stage == "snapshot":
            assert isinstance(caught.__cause__, flash.DkFlashError)
            assert "HEX changed after validation" in report["detail"]
        else:
            assert caught.__cause__ is (
                primary_error if failure_stage is not None else cleanup_error
            )
        expected_phase = {
            None: "close",
            "open": "open",
            "snapshot": "snapshot_verify",
            "flash": "flash_and_reset",
            "reset": "flash_and_reset",
        }[failure_stage]
        assert report["phase"] == expected_phase
        proof = report["proof_boundary"]
        assert "accepted and reset" not in proof
        assert "returned successfully" not in proof
        assert "Device state is not established" in proof
        assert "missing flashed_bytes does not prove an unchanged target" in proof
        assert (
            "Installed-image identity, USB CDC/BTP readiness and Peripheral RF behavior "
            "remain unproven."
        ) in proof
    else:
        assert report["phase"] == "complete"
        assert report["detail"] is None
        proof = report["proof_boundary"]
        assert "programming API and target reset returned successfully" in proof
        assert "API-level evidence only, not installed-image verification" in proof
        assert "USB CDC/BTP readiness and Peripheral RF behavior remain separate gates" in proof


def test_borrowed_snapshot_must_match_build_and_confirmation(snapshot_case: SnapshotCase) -> None:
    case = snapshot_case
    with flash.snapshot_dk_firmware(case.settings, case.digest) as snapshot:
        with pytest.raises(flash.DkFlashError, match="HEX confirmation mismatch"):
            flash.flash_dk_firmware(case.settings, "ff" * 32, snapshot=snapshot)
        other_settings = {
            **case.settings,
            "build_dir": ResolvedValue(str(case.hex_path.parent / "other-build"), "test"),
        }
        with pytest.raises(flash.DkFlashError, match="not for the configured build"):
            flash.flash_dk_firmware(other_settings, case.digest, snapshot=snapshot)


def _write_image(case: SnapshotCase, image_id: str, *, same_hex: bool = False) -> SnapshotCase:
    build_dir = Path(str(case.settings["build_dir"].value))
    root = build_dir / "images" / image_id
    hex_path = root / "zephyr" / "zephyr.hex"
    hex_path.parent.mkdir(parents=True)
    manifest = json.loads(case.manifest_path.read_bytes())
    hex_bytes = case.hex_bytes
    if not same_hex:
        hex_bytes, normalized = attested_hex(image_id)
        manifest["attestation"]["normalized_image_sha256"] = normalized
        manifest["attestation"]["installed_identity"]["image_sha256"] = normalized
    hex_path.write_bytes(hex_bytes)
    digest = hashlib.sha256(hex_bytes).hexdigest()
    manifest["artifacts"][0]["sha256"] = digest
    manifest["attestation"]["installed_identity"]["image_id"] = image_id
    manifest_path = root / "nrftest-build-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return SnapshotCase(case.settings, hex_path, manifest_path, hex_bytes, digest)


@pytest.mark.parametrize("image_id", ["image-a", "image-b"])
@pytest.mark.parametrize("borrow_snapshot", [False, True])
def test_explicit_image_selection_flashes_only_selected_private_bytes(
    snapshot_case: SnapshotCase,
    monkeypatch: pytest.MonkeyPatch,
    image_id: str,
    borrow_snapshot: bool,
) -> None:
    images = {name: _write_image(snapshot_case, name) for name in ("image-a", "image-b")}
    case = images[image_id]
    # Explicit selection does not consult the configured legacy output at all.
    settings = {**case.settings, "build_dir": ResolvedValue(None, "test")}
    events: list[str] = []

    class Programmer:
        def __init__(self, library_path: Path, debugger_serial: int) -> None:
            assert debugger_serial == 123

        def open(self) -> None:
            lease.require("jlink", "123")
            events.append("open")
            case.hex_path.write_bytes(b"concurrent selected-image rebuild")
            case.manifest_path.write_text("{}", encoding="utf-8")
            snapshot_case.hex_path.write_bytes(b"concurrent legacy rebuild")

        def flash_hex(self, path: Path, address: int) -> int:
            lease.require("jlink", "123")
            events.append("flash")
            assert path != case.hex_path
            assert path.read_bytes() == case.hex_bytes
            assert address == NRF52840DK_TARGET.application_start
            return len(case.hex_bytes)

        def close(self) -> None:
            lease.require("jlink", "123")
            events.append("close")

    monkeypatch.setattr(flash, "PyLinkFirmwareProgrammer", Programmer)
    with (
        DeviceLease("jlink", "123", purpose="explicit-image") as lease,
        flash.snapshot_dk_firmware(
            settings, case.digest, manifest_path=case.manifest_path
        ) as snapshot,
    ):
        assert snapshot.original_manifest_path == case.manifest_path
        assert snapshot.original_hex_path == case.hex_path
        assert snapshot.manifest["attestation"]["installed_identity"]["image_id"] == image_id
        flash.flash_dk_firmware(
            settings,
            case.digest,
            lease=lease,
            snapshot=snapshot if borrow_snapshot else None,
            manifest_path=case.manifest_path,
        )
        lease.require("jlink", "123")
        snapshot.verify(case.digest)
    assert events == ["open", "flash", "close"]
    reports = Path(str(case.settings["reports_dir"].value)) / "firmware-flash-dk"
    report = json.loads(next(reports.glob("*.json")).read_bytes())
    assert report["manifest"]["path"] == str(case.manifest_path)
    assert report["hex"] == {"path": str(case.hex_path), "sha256": case.digest}


@pytest.mark.parametrize("missing_artifact", ["manifest", "hex"])
def test_missing_selected_artifact_never_falls_back_to_legacy_or_another_hex(
    snapshot_case: SnapshotCase, missing_artifact: str
) -> None:
    case = _write_image(snapshot_case, "selected", same_hex=True)
    (case.manifest_path if missing_artifact == "manifest" else case.hex_path).unlink()
    case.hex_path.with_name("other.hex").write_bytes(case.hex_bytes)
    with (
        pytest.raises(flash.DkFlashError, match="unable to read artifact"),
        flash.snapshot_dk_firmware(case.settings, case.digest, manifest_path=case.manifest_path),
    ):
        pytest.fail("missing selected artifact accepted")
    with pytest.raises(flash.DkFlashError, match="unable to read artifact"):
        flash.flash_dk_firmware(case.settings, case.digest, manifest_path=case.manifest_path)


@pytest.mark.parametrize("borrow_from", ["legacy", "image-a", "image-b"])
def test_cross_image_borrow_is_rejected_before_programmer_construction(
    snapshot_case: SnapshotCase, borrow_from: str
) -> None:
    images = {
        name: _write_image(snapshot_case, name, same_hex=True) for name in ("image-a", "image-b")
    }
    source = snapshot_case if borrow_from == "legacy" else images[borrow_from]
    selected = images["image-a" if borrow_from == "image-b" else "image-b"]
    # Equal hashes must not authorize a snapshot of a different selected path.
    with flash.snapshot_dk_firmware(
        source.settings, source.digest, manifest_path=source.manifest_path
    ) as snapshot:
        with pytest.raises(flash.DkFlashError, match="selected manifest"):
            flash.flash_dk_firmware(
                source.settings,
                source.digest,
                snapshot=snapshot,
                manifest_path=selected.manifest_path,
            )
        if borrow_from != "legacy":
            with pytest.raises(flash.DkFlashError, match="configured build"):
                flash.flash_dk_firmware(source.settings, source.digest, snapshot=snapshot)


@pytest.mark.parametrize("directory", ["image", "images", "build", "zephyr"])
def test_explicit_selection_rejects_linked_directory_ancestors(
    snapshot_case: SnapshotCase, directory: str
) -> None:
    case = _write_image(snapshot_case, "selected")
    paths = {
        "image": case.manifest_path.parent,
        "images": case.manifest_path.parent.parent,
        "build": case.manifest_path.parent.parent.parent,
        "zephyr": case.hex_path.parent,
    }
    path = paths[directory]
    target = path.with_name(path.name + "-source")
    path.rename(target)
    path.symlink_to(target, target_is_directory=True)
    with pytest.raises(flash.DkFlashError, match="directories must not be symlinks"):
        flash.flash_dk_firmware(case.settings, case.digest, manifest_path=case.manifest_path)


def test_flash_cli_requires_and_forwards_explicit_manifest(
    snapshot_case: SnapshotCase, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    case = snapshot_case
    with pytest.raises(SystemExit) as error:
        flash._parser().parse_args(["--confirm-sha256", case.digest])
    assert error.value.code == 2
    assert "--manifest" in capsys.readouterr().err
    selected = _write_image(case, "selected")
    calls: list[Path] = []

    def capture(settings, confirmed_sha256, *, manifest_path):
        assert settings is case.settings
        assert confirmed_sha256 == selected.digest
        calls.append(manifest_path)

    monkeypatch.setattr(flash, "flash_dk_firmware", capture)
    monkeypatch.setattr(flash, "resolve_current_settings", lambda **kwargs: case.settings)
    monkeypatch.setattr(
        flash.sys,
        "argv",
        ["flash", "--confirm-sha256", selected.digest, "--manifest", str(selected.manifest_path)],
    )
    assert flash.main() == 0
    assert calls == [selected.manifest_path]
