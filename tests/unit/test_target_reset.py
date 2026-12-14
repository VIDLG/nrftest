from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO

import pytest
from serial.tools import list_ports

from host.nrftest.serial_port import (
    APPLICATION_USB_PID,
    APPLICATION_USB_VID,
    JLINK_OB_USB_PID,
    JLINK_OB_USB_VID,
    SerialIdentity,
    select_application_port,
)
from host.nrftest.target_reset import (
    TargetResetError,
    reset_target_and_rediscover,
    reset_transports,
)
from host.nrftest_fixture import resource_lease
from host.nrftest_fixture.interprocess_lock import InterprocessFileLock
from host.nrftest_fixture.resource_lease import DeviceLease, ResourceLeaseError
from tools import target_reset as probe
from tools.config import ResolvedValue


@pytest.fixture(autouse=True)
def offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path / "locks")
    monkeypatch.setattr(list_ports, "comports", lambda: pytest.fail("unexpected USB enumeration"))
    monkeypatch.setattr(
        probe, "PyLinkTargetResetDriver", lambda *_: pytest.fail("unexpected J-Link driver")
    )


@pytest.fixture
def settings(tmp_path: Path) -> dict[str, ResolvedValue]:
    return {
        "device_port": ResolvedValue("COM13", "test"),
        "device_serial": ResolvedValue(None, "test"),
        "debugger_serial": ResolvedValue("000456", "test"),
        "jlink_library": ResolvedValue(str(tmp_path / "fake-library"), "test"),
        "reports_dir": ResolvedValue(str(tmp_path), "test"),
    }


@dataclass
class FakePort:
    device: str
    serial_number: str | None = "fixture-serial"
    vid: int | None = APPLICATION_USB_VID
    pid: int | None = APPLICATION_USB_PID
    description: str = "nrftest application"
    hwid: str = "USB fixture"


class FakeResetDriver:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def open(self) -> None:
        self.calls.append("open")

    def reset_and_halt(self) -> None:
        self.calls.append("reset-and-halt")

    def run(self) -> None:
        self.calls.append("run")

    def close(self) -> None:
        self.calls.append("close")


class OpenFailingDriver(FakeResetDriver):
    def open(self) -> None:
        super().open()
        raise RuntimeError("probe open failed")


class PortSequence:
    def __init__(self, snapshots: list[list[FakePort]]) -> None:
        self.snapshots = snapshots

    def __call__(self) -> list[FakePort]:
        if len(self.snapshots) > 1:
            return self.snapshots.pop(0)
        return self.snapshots[0]


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def monotonic(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += seconds


@pytest.fixture
def require_current() -> Iterator[Callable[[], None]]:
    with reset_transports("fixture-serial", 456) as require:
        yield require


def test_target_reset_observes_disappearance_and_rediscovers_changed_port(
    require_current: Callable[[], None],
) -> None:
    before = select_application_port(ports=[FakePort("COM13")])
    driver = FakeResetDriver()
    ports = PortSequence(
        [
            [FakePort("COM13")],
            [FakePort("COM13")],
            [],
            [],
            [FakePort("COM15")],
        ]
    )
    clock = FakeClock()

    result = reset_target_and_rediscover(
        driver,
        before,
        require_current=require_current,
        ports=ports,
        monotonic=clock.monotonic,
        sleep=clock.sleep,
    )

    assert driver.calls == ["open", "reset-and-halt", "run", "close"]
    assert result.before.port == "COM13"
    assert result.after.port == "COM15"
    assert result.after.serial_number == "fixture-serial"
    assert result.disappearance_seconds == pytest.approx(0.05)
    assert result.reappearance_seconds == pytest.approx(0.05)


def test_disappearance_timeout_still_releases_and_closes_target(
    require_current: Callable[[], None],
) -> None:
    before = select_application_port(ports=[FakePort("COM13")])
    driver = FakeResetDriver()
    clock = FakeClock()

    with pytest.raises(TargetResetError, match="did not disappear"):
        _ = reset_target_and_rediscover(
            driver,
            before,
            require_current=require_current,
            disappearance_timeout_seconds=0.2,
            poll_interval_seconds=0.1,
            ports=lambda: [FakePort("COM13")],
            monotonic=clock.monotonic,
            sleep=clock.sleep,
        )

    assert driver.calls == ["open", "reset-and-halt", "run", "close"]


def test_open_failure_still_closes_partially_open_driver(
    require_current: Callable[[], None],
) -> None:
    before = select_application_port(ports=[FakePort("COM13")])
    driver = OpenFailingDriver()

    with pytest.raises(TargetResetError, match="probe open failed"):
        _ = reset_target_and_rediscover(driver, before, require_current=require_current)

    assert driver.calls == ["open", "close"]


def test_target_reset_rejects_device_without_stable_hardware_serial(
    require_current: Callable[[], None],
) -> None:
    driver = FakeResetDriver()
    before = SerialIdentity(
        port="COM13",
        description="nrftest application",
        hwid="USB fixture",
        vid=APPLICATION_USB_VID,
        pid=APPLICATION_USB_PID,
        serial_number=None,
    )

    with pytest.raises(TargetResetError, match="stable application hardware serial"):
        _ = reset_target_and_rediscover(driver, before, require_current=require_current)

    assert driver.calls == []


@pytest.mark.parametrize(
    "vid, pid",
    [(JLINK_OB_USB_VID, JLINK_OB_USB_PID), (None, None), (1, 4), (APPLICATION_USB_VID, 5)],
)
def test_reset_rejects_non_pca10059_before_driver_open(
    vid: int | None, pid: int | None, require_current: Callable[[], None]
) -> None:
    before = SerialIdentity("COM13", "fixture", "USB", vid, pid, "123")
    driver = FakeResetDriver()
    with pytest.raises(TargetResetError, match="PCA10059"):
        reset_target_and_rediscover(driver, before, require_current=require_current)
    assert driver.calls == []


def test_probe_rejects_dk_port_before_constructing_external_debugger(
    settings: dict[str, ResolvedValue], monkeypatch: pytest.MonkeyPatch
) -> None:
    dk = FakePort("COM14", "123", JLINK_OB_USB_VID, JLINK_OB_USB_PID)
    monkeypatch.setattr(list_ports, "comports", lambda: [FakePort("COM13"), dk])
    with pytest.raises(probe.TargetResetProbeError, match="PCA10059"):
        probe.run_probe(settings, port_name="COM14")


def test_reappearance_oserror_is_a_target_reset_error(require_current: Callable[[], None]) -> None:
    before = select_application_port(ports=[FakePort("COM13")])
    driver = FakeResetDriver()

    def ports() -> list[FakePort]:
        if "close" in driver.calls:
            raise OSError("USB enumeration failed")
        return [] if "reset-and-halt" in driver.calls else [FakePort("COM13")]

    with pytest.raises(TargetResetError, match="USB enumeration failed"):
        reset_target_and_rediscover(driver, before, require_current=require_current, ports=ports)
    assert driver.calls == ["open", "reset-and-halt", "run", "close"]


def _assert_failure_report(tmp_path: Path, reason: str) -> None:
    (path,) = (tmp_path / "target-reset").glob("*.json")
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["outcome"] == "reset-failure"
    assert reason in report["detail"]
    assert report["after"] is None
    assert report["observations"] is None
    assert "forced the target" not in report["proof_boundary"]
    assert "reappeared" not in report["proof_boundary"]


def test_failed_open_report_does_not_claim_reset(
    tmp_path: Path, settings: dict[str, ResolvedValue], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(list_ports, "comports", lambda: [FakePort("COM13")])
    monkeypatch.setattr(probe, "PyLinkTargetResetDriver", lambda *_: OpenFailingDriver())
    with pytest.raises(probe.TargetResetProbeError, match="report"):
        probe.run_probe(settings)
    _assert_failure_report(tmp_path, "probe open failed")


@pytest.mark.parametrize("kind, serial", [("nrf-usb", "FIXTURE-SERIAL"), ("jlink", "456")])
def test_busy_resource_prevents_driver_construction(
    tmp_path: Path,
    settings: dict[str, ResolvedValue],
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    serial: str,
) -> None:
    monkeypatch.setattr(list_ports, "comports", lambda: [FakePort("COM13")])
    with DeviceLease(kind, serial, purpose="other session") as owner:
        with pytest.raises(probe.TargetResetProbeError, match="busy"):
            probe.run_probe(settings)
        owner.require(kind, serial)
    _assert_failure_report(tmp_path, "busy")
    with reset_transports("fixture-serial", 456) as require:
        require()


@pytest.mark.parametrize(
    "replacement",
    [
        FakePort("COM13", "other-serial"),
        FakePort("COM15"),
        FakePort("COM13", "fixture-serial", JLINK_OB_USB_VID, JLINK_OB_USB_PID),
    ],
)
def test_changed_selection_under_lease_prevents_driver_construction(
    settings: dict[str, ResolvedValue], monkeypatch: pytest.MonkeyPatch, replacement: FakePort
) -> None:
    monkeypatch.setattr(list_ports, "comports", PortSequence([[FakePort("COM13")], [replacement]]))
    with pytest.raises(probe.TargetResetProbeError, match="report"):
        probe.run_probe(settings)


@pytest.mark.parametrize("after_reset", [False, True])
def test_probe_rechecks_identity_after_open_and_after_rediscovery(
    tmp_path: Path,
    settings: dict[str, ResolvedValue],
    monkeypatch: pytest.MonkeyPatch,
    after_reset: bool,
) -> None:
    driver = FakeResetDriver()
    initial = [FakePort("COM13")]
    snapshots = [initial, initial]
    if after_reset:
        snapshots.extend([initial, [], [FakePort("COM15")]])
    port = "COM15" if after_reset else "COM13"
    snapshots.append([FakePort(port, "fixture-serial", JLINK_OB_USB_VID, JLINK_OB_USB_PID)])
    monkeypatch.setattr(list_ports, "comports", PortSequence(snapshots))
    monkeypatch.setattr(probe, "PyLinkTargetResetDriver", lambda *_: driver)
    with pytest.raises(probe.TargetResetProbeError, match="identity changed"):
        probe.run_probe(settings)
    if after_reset:
        assert driver.calls == ["open", "reset-and-halt", "run", "close"]
    else:
        assert driver.calls == ["open", "close"]
    _assert_failure_report(tmp_path, "identity changed")


@pytest.mark.parametrize("serial", [None, "0", "4_56", "４５６"])
def test_probe_requires_explicit_decimal_debugger(
    settings: dict[str, ResolvedValue], monkeypatch: pytest.MonkeyPatch, serial: str | None
) -> None:
    settings["debugger_serial"] = ResolvedValue(serial, "test")
    monkeypatch.setattr(list_ports, "comports", lambda: [FakePort("COM13")])
    with pytest.raises(probe.TargetResetProbeError, match="debugger_serial"):
        probe.run_probe(settings)


def test_probe_owns_both_transports_through_rediscovery_and_final_check(
    settings: dict[str, ResolvedValue], monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = FakeResetDriver()
    owners: dict[str, DeviceLease] = {}

    class ObservedLease(DeviceLease):
        def acquire(self) -> None:
            super().acquire()
            owners[self.identity] = self

    def check_ownership() -> None:
        assert set(owners) == {"nrf-usb:FIXTURE-SERIAL", "jlink:456"}
        for owner in owners.values():
            assert owner.active
            with pytest.raises(ResourceLeaseError, match="active transport"), owner.transport():
                pass

    def make_driver(_library: Path, serial: int) -> FakeResetDriver:
        assert serial == 456
        check_ownership()
        return driver

    after_close = 0

    def ports() -> list[FakePort]:
        nonlocal after_close
        if owners:
            check_ownership()
        if "close" in driver.calls:
            after_close += 1
            return [FakePort("COM15")]
        return [] if "reset-and-halt" in driver.calls else [FakePort("COM13")]

    monkeypatch.setattr(resource_lease, "DeviceLease", ObservedLease)
    monkeypatch.setattr(list_ports, "comports", ports)
    monkeypatch.setattr(probe, "PyLinkTargetResetDriver", make_driver)
    report = json.loads(probe.run_probe(settings).read_text(encoding="utf-8"))
    assert driver.calls == ["open", "reset-and-halt", "run", "close"]
    assert after_close >= 2
    assert not any(owner.active for owner in owners.values())
    assert report["outcome"] == "target-reset-reenumeration-pass"
    assert report["before"]["port"] == "COM13"
    assert report["after"]["port"] == "COM15"
    assert report["observations"]["hardware_serial_preserved"] is True
    assert "reappeared" in report["proof_boundary"]


def test_lost_lease_during_open_prevents_reset_and_closes_driver(
    tmp_path: Path, settings: dict[str, ResolvedValue], monkeypatch: pytest.MonkeyPatch
) -> None:
    driver = FakeResetDriver()
    original_require = DeviceLease.require

    def require(self: DeviceLease, kind: str, serial: str) -> None:
        original_require(self, kind, serial)
        if kind == "jlink" and "open" in driver.calls:
            raise ResourceLeaseError("lost debugger lease")

    monkeypatch.setattr(DeviceLease, "require", require)
    monkeypatch.setattr(list_ports, "comports", lambda: [FakePort("COM13")])
    monkeypatch.setattr(probe, "PyLinkTargetResetDriver", lambda *_: driver)
    with pytest.raises(probe.TargetResetProbeError, match="lost debugger lease"):
        probe.run_probe(settings)
    assert driver.calls == ["open", "close"]
    _assert_failure_report(tmp_path, "lost debugger lease")


@pytest.mark.parametrize(
    "enumeration_error, unlock_error", [(True, False), (False, True), (True, True)]
)
def test_probe_reports_rediscovery_and_unlock_failures_without_success(
    tmp_path: Path,
    settings: dict[str, ResolvedValue],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    enumeration_error: bool,
    unlock_error: bool,
) -> None:
    driver = FakeResetDriver()

    def ports() -> list[FakePort]:
        if "close" in driver.calls:
            if enumeration_error:
                raise OSError("USB enumeration failed")
            return [FakePort("COM15")]
        return [] if "reset-and-halt" in driver.calls else [FakePort("COM13")]

    unlock = InterprocessFileLock._unlock
    unlock_attempts = 0

    def fail_first_unlock(stream: BinaryIO) -> None:
        nonlocal unlock_attempts
        unlock_attempts += 1
        if unlock_attempts == 1:
            raise OSError("unlock failed")
        unlock(stream)

    monkeypatch.setattr(list_ports, "comports", ports)
    monkeypatch.setattr(probe, "PyLinkTargetResetDriver", lambda *_: driver)
    with monkeypatch.context() as scope:
        if unlock_error:
            scope.setattr(InterprocessFileLock, "_unlock", staticmethod(fail_first_unlock))
        with pytest.raises(probe.TargetResetProbeError, match="report"):
            probe.run_probe(settings)
    assert driver.calls == ["open", "reset-and-halt", "run", "close"]
    assert "passed" not in capsys.readouterr().out
    if enumeration_error:
        _assert_failure_report(tmp_path, "USB enumeration failed")
    if unlock_error:
        assert unlock_attempts == 2
        _assert_failure_report(tmp_path, "unlock failed")
    with reset_transports("fixture-serial", 456) as require:
        require()
