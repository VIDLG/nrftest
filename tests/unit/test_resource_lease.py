import subprocess
import sys
from pathlib import Path

import pytest

from host.nrftest_fixture import resource_lease
from host.nrftest_fixture.resource_lease import (
    DeviceLease,
    ResourceLeaseError,
    canonical_identity,
    resource_from_usb,
)


def test_physical_aliases_conflict_but_distinct_dks_do_not(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path)
    with DeviceLease("jlink", "000123", purpose="RF") as owner:
        owner.require("jlink", "123")
        with pytest.raises(ResourceLeaseError, match="busy"):
            DeviceLease("jlink", "123", purpose="provision").acquire()
        with DeviceLease("jlink", "124", purpose="capture"):
            pass
        with pytest.raises(ResourceLeaseError, match="not active"):
            owner.require("jlink", "124")
    with pytest.raises(ResourceLeaseError, match="not active"):
        owner.require("jlink", "123")
    with DeviceLease("jlink", "123", purpose="recovery"):
        pass
    assert owner.path.is_file()


@pytest.mark.skipif(sys.platform == "win32", reason="open lock file cannot be renamed on Windows")
def test_replaced_lock_file_invalidates_borrowers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path)
    with DeviceLease("jlink", "123", purpose="original") as owner:
        owner.path.rename(tmp_path / "retired.lock")
        with DeviceLease("jlink", "00123", purpose="replacement") as other:
            with pytest.raises(ResourceLeaseError, match="not active"):
                owner.require("jlink", "123")
            other.require("jlink", "123")


def test_interrupted_pid_publication_does_not_leak_a_kernel_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path)
    owner = DeviceLease("jlink", "123", purpose="interrupted owner")
    interrupted = KeyboardInterrupt("PID publication")

    def interrupt() -> int:
        raise interrupted

    with monkeypatch.context() as scope:
        scope.setattr(resource_lease.os, "getpid", interrupt)
        with pytest.raises(KeyboardInterrupt) as caught:
            owner.acquire()
    assert caught.value is interrupted
    assert not owner.active
    with DeviceLease("jlink", "123", purpose="replacement") as replacement:
        assert replacement.active


def test_nonreentrant_and_failure_scope_releases_kernel_lock(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path)
    lease = DeviceLease("jlink", "123", purpose="test")
    with pytest.raises(ValueError, match="injected"), lease:
        with pytest.raises(ResourceLeaseError, match="already held"):
            lease.acquire()
        raise ValueError("injected")
    lease.release()
    with lease:
        pass


@pytest.mark.parametrize("serial", ["", "0", "-1", " 123", "１２３", "12.3"])
def test_jlink_identity_rejects_invalid_serial(serial: str) -> None:
    with pytest.raises(ResourceLeaseError):
        canonical_identity("jlink", serial)


def test_usb_identity_never_falls_back_to_a_port_name() -> None:
    assert resource_from_usb(0x1366, 0x1061, "000123") == ("jlink", "000123")
    assert canonical_identity("nrf-usb", "fixture-ab") == "nrf-usb:FIXTURE-AB"
    for values in [(None, None, "123"), (0x1366, 0x1061, None)]:
        with pytest.raises(ResourceLeaseError):
            resource_from_usb(*values)


def test_broker_conflicts_with_native_lease_and_releases_on_pipe_eof(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path)
    script = (
        "from pathlib import Path; from host.nrftest_fixture import resource_lease as r; "
        "from host.nrftest.resource_lease import main; "
        f"r.RESOURCE_LOCK_ROOT=Path({str(tmp_path)!r}); "
        "raise SystemExit(main())"
    )
    command = [
        sys.executable,
        "-c",
        script,
        "--kind",
        "jlink",
        "--serial",
        "000123",
        "--purpose",
        "RF",
    ]
    with DeviceLease("jlink", "123", purpose="provision"):
        conflict = subprocess.run(
            command, input="", capture_output=True, text=True, timeout=10, check=False
        )
        assert conflict.returncode == 2
        assert "busy" in conflict.stderr
    result = subprocess.run(
        command, input="", capture_output=True, text=True, timeout=10, check=False
    )
    assert result.returncode == 0
    assert '"identity": "jlink:123"' in result.stdout
    with DeviceLease("jlink", "123", purpose="next RF"):
        pass
