from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from pathlib import Path
from types import MethodType, SimpleNamespace

import pylink
import pytest
from pylink import library
from pylink.enums import JLinkFlags
from pylink.errors import JLinkFlashException
from pylink.jlink import JLink as InstalledJLink

from host.nrftest.target_reset import (
    UICR_APPROTECT_ADDRESS,
    UICR_APPROTECT_DISABLED,
    PyLinkFirmwareProgrammer,
    PyLinkTargetResetDriver,
    TargetResetError,
)
from host.nrftest_fixture.resource_lease import DeviceLease
from tests.unit import test_provision_dk_firmware as provision_tests
from tests.unit.test_dk_firmware_snapshot import attested_hex
from tests.unit.test_provision_dk_firmware import ProvisionCase
from tools import flash_dk_firmware as flash
from tools import provision_dk_firmware as provision
from tools.config import ResolvedValue

SERIAL = 1000000101
provision_case = provision_tests.provision_case


@dataclass
class FakeLink:
    calls: list[str] = field(default_factory=list)
    failures: set[str] = field(default_factory=set)
    prompts: int = 1
    actual_serial: int = SERIAL
    readback: list[int] = field(default_factory=lambda: [UICR_APPROTECT_DISABLED])
    responses: list[int] = field(default_factory=list)
    hook: object = None
    flashed_paths: list[Path] = field(default_factory=list)
    flashed_content: list[bytes] = field(default_factory=list)
    lease: DeviceLease | None = None
    halted_result: bool = True
    run_result: bool = True

    def step(self, name: str) -> None:
        if self.lease is not None:
            self.lease.require("jlink", str(SERIAL))
        self.calls.append(name)
        if name in self.failures:
            raise RuntimeError(f"injected {name} failure")

    def open(self, *, serial_no: int) -> None:
        assert serial_no == SERIAL
        self.step("open")

    @property
    def serial_number(self) -> int:
        self.step("serial")
        return self.actual_serial

    def set_log_file(self, path: str) -> None:
        self.step("native_log")
        Path(path).write_text(
            "synthetic J-Link transcript, not hardware evidence", encoding="utf-8"
        )

    def set_tif(self, interface: int) -> bool:
        assert interface == pylink.enums.JLinkInterfaces.SWD
        self.step("swd")
        return True

    def connect(self, device: str) -> None:
        assert device == "NRF52840_XXAA"
        self.step("connect")
        for _ in range(self.prompts):
            self.responses.append(self.hook(b"Unsecure?", b"Erase all target memory?", 3))

    def flash_file(self, path: str, address: int) -> int:
        assert address == 0
        self.step("application")
        self.flashed_paths.append(Path(path))
        self.flashed_content.append(Path(path).read_bytes())
        return 0  # PyLink documents this as an API result, not a byte count.

    def flash_write32(self, address: int, data: list[int]) -> int:
        assert data == [0xFFFFFF5A]
        assert address == UICR_APPROTECT_ADDRESS == 0x10001208
        self.step("uicr")
        return 4

    def memory_read32(self, address: int, count: int) -> list[int]:
        assert (address, count) == (UICR_APPROTECT_ADDRESS, 1)
        self.step("readback")
        return self.readback

    def reset(self, *, halt: bool) -> int:
        assert halt is True
        self.step("reset")
        return 0

    def halted(self) -> bool:
        self.step("halted")
        return self.halted_result

    def restart(self) -> bool:
        self.step("run")
        return self.run_result

    def close(self) -> None:
        self.step("close")


@pytest.fixture
def fake_link(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> FakeLink:
    link = FakeLink()

    def create_link(*, lib, unsecure_hook):
        link.hook = unsecure_hook
        return link

    # Neither the SEGGER library nor any USB/debugger API is loaded in these tests.
    monkeypatch.setattr(
        library,
        "Library",
        lambda **kwargs: SimpleNamespace(
            dll=lambda: SimpleNamespace(JLINK_SetHookUnsecureDialog=object())
        ),
    )
    monkeypatch.setattr(pylink, "JLink", create_link)
    return link


def _library(tmp_path: Path) -> Path:
    path = tmp_path / "fake-segger-library"
    path.touch()
    return path


@pytest.mark.parametrize("end_result", [4096, -1])
def test_installed_pylink_flash_write32_uses_positional_zero_and_completes_download(
    monkeypatch: pytest.MonkeyPatch, end_result: int
) -> None:
    def forbidden_library(*args, **kwargs):
        pytest.fail("the installed PyLink wrapper test must never load a native library")

    monkeypatch.setattr(library, "Library", forbidden_library)
    calls: list[str] = []

    class Native:
        def JLINKARM_BeginDownload(self, *args, **kwargs):
            # ctypes without parameter metadata ignores keywords; require one
            # actual positional zero rather than accepting a flags=0 keyword.
            assert args == (0,)
            assert kwargs == {}
            calls.append("begin")

        def JLINKARM_WriteMemEx(self, address, size, buffer, access):
            assert calls == ["begin"]
            assert (address, size, access) == (UICR_APPROTECT_ADDRESS, 4, 4)
            assert bytes(buffer) == b"\x5a\xff\xff\xff"
            calls.append("write")
            return 4

        def JLINKARM_EndDownload(self, *args, **kwargs):
            assert args == ()
            assert kwargs == {}
            assert calls == ["begin", "write"]
            calls.append("end")
            return end_result

    # Use the real decorated flash_write32 -> flash_write -> memory_write chain,
    # but never construct JLink or Library; only the native boundary is fake.
    link = SimpleNamespace(_dll=Native(), target_connected=lambda: True)
    link.flash_write = MethodType(InstalledJLink.flash_write, link)
    link.memory_write = MethodType(InstalledJLink.memory_write, link)
    if end_result < 0:
        with pytest.raises(JLinkFlashException):
            InstalledJLink.flash_write32(link, UICR_APPROTECT_ADDRESS, [UICR_APPROTECT_DISABLED])
    else:
        assert (
            InstalledJLink.flash_write32(link, UICR_APPROTECT_ADDRESS, [UICR_APPROTECT_DISABLED])
            == end_result
        )
    assert calls == ["begin", "write", "end"]


@pytest.mark.parametrize("driver_type", [PyLinkTargetResetDriver, PyLinkFirmwareProgrammer])
def test_default_unsecure_is_no_and_stops_before_programming(
    tmp_path: Path, fake_link: FakeLink, driver_type
) -> None:
    driver = driver_type(_library(tmp_path), SERIAL)
    with pytest.raises(TargetResetError, match="unsecure request denied"):
        driver.open()
    driver.close()
    assert fake_link.responses == [JLinkFlags.DLG_BUTTON_NO]
    assert fake_link.calls == ["open", "serial", "swd", "connect", "close"]
    assert driver.evidence["unsecure_prompts"][0]["phase"] == "connect"


def test_recovery_answers_yes_at_most_once_and_never_reopens(
    tmp_path: Path, fake_link: FakeLink
) -> None:
    fake_link.prompts = 2
    driver = PyLinkFirmwareProgrammer(_library(tmp_path), SERIAL, recover_debugger=str(SERIAL))
    with pytest.raises(TargetResetError, match="unsecure request denied"):
        driver.open()
    driver.close()
    with pytest.raises(TargetResetError, match="only one debugger connection"):
        driver.open()
    assert fake_link.responses == [JLinkFlags.DLG_BUTTON_YES, JLinkFlags.DLG_BUTTON_NO]
    assert [entry["response"] for entry in driver.unsecure_prompts] == ["YES", "NO"]
    assert driver.evidence["eraseall_proven"] is False
    assert "application" not in fake_link.calls


def test_driver_wrong_authorization_and_actual_serial_never_connect(
    tmp_path: Path, fake_link: FakeLink
) -> None:
    with pytest.raises(TargetResetError, match="authorization must exactly match"):
        PyLinkFirmwareProgrammer(_library(tmp_path), SERIAL, recover_debugger="123")
    assert fake_link.calls == []
    fake_link.actual_serial = SERIAL + 1
    driver = PyLinkFirmwareProgrammer(_library(tmp_path), SERIAL, recover_debugger=str(SERIAL))
    with pytest.raises(TargetResetError, match="debugger serial mismatch"):
        driver.open()
    driver.close()
    assert fake_link.calls == ["open", "serial", "close"]
    assert fake_link.responses == []
    assert driver.evidence["debugger_serial_readback"] == SERIAL + 1


def test_unsecure_outside_verified_connect_is_always_no(
    tmp_path: Path, fake_link: FakeLink
) -> None:
    driver = PyLinkFirmwareProgrammer(_library(tmp_path), SERIAL, recover_debugger=str(SERIAL))
    assert driver._unsecure_hook(None, None, 3) == JLinkFlags.DLG_BUTTON_NO
    assert driver.unsecure_prompts[0]["phase"] == "not_started"
    assert fake_link.calls == []


@pytest.mark.parametrize("failure", [None, "reset", "halted", "not_halted", "run", "not_released"])
def test_normal_provision_requires_reset_halt_and_release_before_btp_proof(
    provision_case: ProvisionCase,
    tmp_path: Path,
    fake_link: FakeLink,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    failure: str | None,
) -> None:
    case = provision_case
    _prepare_recovery(case, fake_link, monkeypatch, tmp_path)
    fake_link.prompts = 0
    fake_link.failures = {failure} if failure is not None else set()
    fake_link.halted_result = failure != "not_halted"
    fake_link.run_result = failure != "not_released"
    if failure is None:
        case.run(manifest_path=case.manifest)
    else:
        with pytest.raises(provision.ProvisionError, match="failed closed"):
            case.run(manifest_path=case.manifest)
    expected = ["open", "serial", "swd", "connect", "application", "reset"]
    if failure != "reset":
        expected.append("halted")
    if failure not in {"reset", "halted", "not_halted"}:
        expected.append("run")
    expected.append("close")
    if failure is None:
        expected.append("attest")
    assert fake_link.calls == expected
    assert fake_link.responses == []
    assert not fake_link.lease.active
    assert case.attestation.exists() == (failure is None)
    assert case.report()["outcome"] == ("passed" if failure is None else "failure")
    paths = list(
        (Path(str(case.settings["reports_dir"].value)) / "firmware-flash-dk").glob("*.json")
    )
    report = json.loads(paths[0].read_bytes())
    assert report["phase"] == (
        "complete" if failure is None else "run" if failure in {"run", "not_released"} else "reset"
    )
    assert report["recovery"] is None
    assert report["cleanup_detail"] is None
    assert (report["primary_detail"] is None) == (failure is None)
    assert "not a byte count" in report["flashed_bytes_scope"]
    output = capsys.readouterr().out
    assert ("J-Link API result: 0" in output) == (failure is None)
    assert "0 bytes" not in output


def _recover(case: ProvisionCase) -> Path:
    return provision.provision_dk(
        case.settings,
        confirmed_sha256=case.confirmed_sha256,
        contract_path=case.contract,
        attestation_path=case.attestation,
        manifest_path=case.manifest,
        recover_debugger=str(SERIAL),
    )


def _prepare_recovery(
    case: ProvisionCase, fake_link: FakeLink, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> bytes:
    case.settings["jlink_library"] = ResolvedValue(str(_library(tmp_path)), "test")
    # Exercise the exact selected B identity, not the fixture's default A contract.
    hex_bytes, normalized = attested_hex("nrf-multifunction-rf-v2-b")
    (case.manifest.parent / "zephyr" / "zephyr.hex").write_bytes(hex_bytes)
    case.confirmed_sha256 = hashlib.sha256(hex_bytes).hexdigest()
    case.installed.update(
        image_id="nrf-multifunction-rf-v2-b",
        image_sha256=normalized,
        profile_id="nrf52840-multifunction-v2-b",
        local_name="RF-Test-B",
        service_uuid="fd700000-0000-4000-8000-000000000000",
    )
    manifest = json.loads(case.manifest.read_bytes())
    manifest["artifacts"][0]["sha256"] = case.confirmed_sha256
    manifest["attestation"]["normalized_image_sha256"] = normalized
    manifest["attestation"]["installed_identity"] = case.installed
    case.manifest.write_text(json.dumps(manifest), encoding="utf-8")
    contract = {**case.installed, "fixture_role": "multifunction-rf"}
    case.contract.write_text(json.dumps(contract), encoding="utf-8")
    monkeypatch.setattr(flash, "PyLinkFirmwareProgrammer", PyLinkFirmwareProgrammer)
    monkeypatch.setattr(provision, "flash_dk_firmware", flash.flash_dk_firmware)
    acquire = DeviceLease.acquire

    def record_acquire(lease: DeviceLease) -> None:
        assert fake_link.lease is None  # One lease, never a nested flash/capture lease.
        acquire(lease)
        fake_link.lease = lease

    monkeypatch.setattr(DeviceLease, "acquire", record_acquire)
    capture = provision.run_attestation

    def attest(*args, **kwargs):
        assert fake_link.calls[-2:] == ["run", "close"]
        assert kwargs["lease"] is fake_link.lease
        fake_link.step("attest")
        return capture(*args, **kwargs)

    monkeypatch.setattr(provision, "run_attestation", attest)
    return hex_bytes


@pytest.mark.parametrize("wrong_btp", [False, True])
def test_recovery_orders_nonvolatile_programming_release_and_btp_contract_proof(
    provision_case: ProvisionCase,
    fake_link: FakeLink,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    wrong_btp: bool,
) -> None:
    case = provision_case
    original_bytes = _prepare_recovery(case, fake_link, monkeypatch, tmp_path)
    if wrong_btp:
        # Preflight B passes; only the post-flash installed identity is substituted.
        case.installed["image_sha256"] = "cd" * 32
        with pytest.raises(provision.ProvisionError, match="image_sha256"):
            _recover(case)
    else:
        _recover(case)
    assert fake_link.calls == [
        "open",
        "serial",
        "native_log",
        "swd",
        "connect",
        "application",
        "uicr",
        "readback",
        "reset",
        "halted",
        "run",
        "close",
        "attest",
    ]
    assert fake_link.responses == [JLinkFlags.DLG_BUTTON_YES]
    assert fake_link.flashed_content == [original_bytes]
    assert all(not path.exists() for path in fake_link.flashed_paths)
    assert not fake_link.lease.active
    report = case.report()
    assert report["outcome"] == ("failure" if wrong_btp else "passed")
    assert report["expected_identity"]["image_id"] == "nrf-multifunction-rf-v2-b"
    recovery = report["recovery"]
    assert recovery["authorization_serial"] == str(SERIAL)
    assert recovery["debugger_serial_readback"] == SERIAL
    assert recovery["uicr_readback"] == [0xFFFFFF5A]
    assert recovery["uicr_readback_scope"] == "same-download-session-possibly-cached"
    assert recovery["eraseall_proven"] is False
    assert recovery["unsecure_prompts"][0]["response"] == "YES"
    assert recovery["cleanup_detail"] is None
    log_path = Path(recovery["native_log_path"])
    assert log_path.parent == Path(str(case.settings["reports_dir"].value)) / "firmware-flash-dk"
    assert "synthetic J-Link transcript" in log_path.read_text(encoding="utf-8")


@pytest.mark.parametrize(
    ("failure", "phase"),
    [
        ("native_log", "native_log"),
        ("connect", "connect"),
        ("application", "application_flash"),
        ("uicr", "uicr_program"),
        ("readback", "uicr_readback"),
        ("wrong_readback", "uicr_readback"),
        ("second_prompt", "connect"),
        ("wrong_serial", "debugger_identity"),
        ("reset", "reset"),
        ("run", "run"),
    ],
)
def test_recovery_failure_reports_primary_and_cleanup_without_retry_or_attestation(
    provision_case: ProvisionCase,
    fake_link: FakeLink,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    failure: str,
    phase: str,
) -> None:
    case = provision_case
    _prepare_recovery(case, fake_link, monkeypatch, tmp_path)
    fake_link.failures = {failure, "close"}
    if failure == "wrong_readback":
        fake_link.readback = [0xFFFFFFFF]
    elif failure == "second_prompt":
        fake_link.prompts = 2
    elif failure == "wrong_serial":
        fake_link.actual_serial += 1
    with pytest.raises(provision.ProvisionError, match="failed closed"):
        _recover(case)
    report = case.report()
    recovery = report["recovery"]
    assert report["outcome"] == "failure"
    assert recovery["phase"] == phase
    assert recovery["uicr_readback_scope"] == "same-download-session-possibly-cached"
    assert recovery["primary_detail"]
    assert "injected close failure" in recovery["cleanup_detail"]
    assert "injected close failure" not in recovery["primary_detail"]
    assert fake_link.calls.count("open") == 1
    assert fake_link.calls.count("close") == 1
    assert fake_link.responses.count(JLinkFlags.DLG_BUTTON_YES) <= 1
    assert not case.attestation.exists()
    assert not fake_link.lease.active
    if phase not in {"reset", "run"}:
        assert "reset" not in fake_link.calls
        assert "run" not in fake_link.calls
    flash_reports = list(
        (Path(str(case.settings["reports_dir"].value)) / "firmware-flash-dk").glob("*.json")
    )
    flash_report = json.loads(flash_reports[0].read_bytes())
    assert flash_report["recovery"] == recovery
    assert flash_report["phase"] == phase


@pytest.mark.parametrize("failure", ["authorization", "hash", "contract", "snapshot"])
def test_recovery_preflight_fails_before_any_debugger_access(
    provision_case: ProvisionCase,
    fake_link: FakeLink,
    monkeypatch: pytest.MonkeyPatch,
    failure: str,
) -> None:
    case = provision_case
    if failure == "authorization":
        case.settings["debugger_serial"] = ResolvedValue("123", "test")
        case.settings["device_serial"] = ResolvedValue("123", "test")
    elif failure == "hash":
        case.confirmed_sha256 = "cd" * 32
    elif failure == "contract":
        contract = json.loads(case.contract.read_bytes())
        contract["image_sha256"] = "cd" * 32
        case.contract.write_text(json.dumps(contract), encoding="utf-8")
    else:
        (case.manifest.parent / "zephyr" / "zephyr.hex").write_bytes(b"changed")
    with pytest.raises(provision.ProvisionError, match="failed closed"):
        _recover(case)
    assert fake_link.calls == []
    assert case.calls == []
    recovery = case.report()["recovery"]
    assert recovery["authorization_serial"] == str(SERIAL)
    assert recovery["unsecure_prompts"] == []
    assert recovery["uicr_readback"] is None
    assert recovery["primary_detail"]


def test_recovery_option_is_provision_only_and_requires_provision_ownership(
    provision_case: ProvisionCase,
) -> None:
    case = provision_case
    arguments = provision._parser().parse_args(
        [
            "--manifest",
            str(case.manifest),
            "--confirm-sha256",
            case.confirmed_sha256,
            "--contract",
            str(case.contract),
            "--attestation",
            str(case.attestation),
            "--recover-debugger",
            str(SERIAL),
        ]
    )
    assert arguments.recover_debugger == str(SERIAL)
    with pytest.raises(SystemExit):
        flash._parser().parse_args(
            [
                "--manifest",
                str(case.manifest),
                "--confirm-sha256",
                case.confirmed_sha256,
                "--recover-debugger",
                str(SERIAL),
            ]
        )
    with pytest.raises(flash.DkFlashError, match="provision-owned lease"):
        flash.flash_dk_firmware(case.settings, case.confirmed_sha256, recover_debugger=str(SERIAL))


@pytest.mark.parametrize("recovery", [False, True])
def test_close_only_failure_is_cleanup_not_primary_and_blocks_btp(
    provision_case: ProvisionCase,
    fake_link: FakeLink,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    recovery: bool,
) -> None:
    case = provision_case
    _prepare_recovery(case, fake_link, monkeypatch, tmp_path)
    fake_link.failures = {"close"}
    fake_link.prompts = int(recovery)
    with pytest.raises(provision.ProvisionError, match="failed closed"):
        if recovery:
            _recover(case)
        else:
            case.run(manifest_path=case.manifest)
    report = case.report()
    assert report["primary_detail"] is None
    assert "injected close failure" in report["cleanup_detail"]
    if recovery:
        assert report["recovery"]["primary_detail"] is None
        assert report["recovery"]["phase"] == "close"
    else:
        assert report["recovery"] is None
    assert fake_link.calls[-2:] == ["run", "close"]
    assert not case.attestation.exists()
    assert not fake_link.lease.active


def test_normal_provision_preserves_programmer_failure_and_close_error(
    provision_case: ProvisionCase,
    fake_link: FakeLink,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    case = provision_case
    _prepare_recovery(case, fake_link, monkeypatch, tmp_path)
    fake_link.prompts = 0
    fake_link.failures = {"application", "close"}
    with pytest.raises(provision.ProvisionError, match="failed closed"):
        case.run(manifest_path=case.manifest)
    report = case.report()
    assert report["recovery"] is None
    assert "injected application failure" in str(report["primary_detail"])
    assert "injected close failure" in str(report["cleanup_detail"])
    assert not case.attestation.exists()
    assert not fake_link.lease.active


@pytest.mark.parametrize("recover_debugger", [None, str(SERIAL)])
def test_missing_native_unsecure_hook_support_fails_before_debugger_open(
    tmp_path: Path,
    fake_link: FakeLink,
    monkeypatch: pytest.MonkeyPatch,
    recover_debugger: str | None,
) -> None:
    monkeypatch.setattr(library, "Library", lambda **kwargs: SimpleNamespace(dll=lambda: object()))
    driver = PyLinkFirmwareProgrammer(_library(tmp_path), SERIAL, recover_debugger=recover_debugger)
    with pytest.raises(TargetResetError, match="cannot enforce the unsecure policy"):
        driver.open()
    driver.close()
    assert fake_link.calls == []


def test_provision_cli_forwards_explicit_recovery_serial(
    provision_case: ProvisionCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = provision_case
    captured: list[str] = []

    def capture(settings, **kwargs):
        assert settings is case.settings
        captured.append(kwargs["recover_debugger"])
        assert kwargs["manifest_path"] == case.manifest
        assert kwargs["confirmed_sha256"] == case.confirmed_sha256
        assert kwargs["contract_path"] == case.contract
        return Path("synthetic-report.json")

    monkeypatch.setattr(provision, "provision_dk", capture)
    monkeypatch.setattr(provision, "resolve_current_settings", lambda **kwargs: case.settings)
    monkeypatch.setattr(
        provision.sys,
        "argv",
        [
            "provision",
            "--manifest",
            str(case.manifest),
            "--confirm-sha256",
            case.confirmed_sha256,
            "--contract",
            str(case.contract),
            "--attestation",
            str(case.attestation),
            "--recover-debugger",
            str(SERIAL),
        ],
    )
    assert provision.main() == 0
    assert captured == [str(SERIAL)]
