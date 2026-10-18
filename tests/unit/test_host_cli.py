import json
from dataclasses import dataclass
from pathlib import Path
from unittest.mock import Mock

import pytest

from host.nrftest import cli, resource_lease
from host.nrftest.cli import DEFAULT_PROFILE
from host.nrftest.profile import PeripheralProfile
from host.nrftest.resource_lease import DeviceLease
from tools import setup_upstream
from tools.config import ResolvedValue
from tools.setup_upstream import SetupError


def test_default_profile_is_independent_of_current_working_directory(
    tmp_path: Path,
    monkeypatch,
) -> None:
    monkeypatch.chdir(tmp_path)

    profile = PeripheralProfile.load(DEFAULT_PROFILE)

    assert DEFAULT_PROFILE.is_absolute()
    assert profile.profile_id == "blehub-nrf52840-basic-gatt-v1"


@dataclass
class AttestationCase:
    settings: dict[str, ResolvedValue]
    output: Path
    source_calls: list[list[str]]
    fixture: Mock
    open_fixture: Mock


@pytest.fixture
def attestation_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AttestationCase:
    root = tmp_path / "autopts"
    (root / ".git").mkdir(parents=True)
    settings = {
        "autopts_root": ResolvedValue(str(root), "test"),
        "reports_dir": ResolvedValue(str(tmp_path / "reports"), "test"),
        "device_port": ResolvedValue("mock-port", "test"),
        "device_serial": ResolvedValue("000123", "test"),
    }
    pins = cli.load_upstream_pins()
    source_calls: list[list[str]] = []

    def capture(command: list[str], *, cwd: Path) -> str:
        assert cwd == root  # Protocol validation must never inspect the Zephyr tree.
        source_calls.append(command)
        if command == ["git", "remote", "get-url", "origin"]:
            return pins.autopts.repository
        if command == ["git", "rev-parse", "HEAD"]:
            return pins.autopts.commit
        assert command == ["git", "status", "--porcelain=v1", "--untracked-files=all"]
        return ""

    monkeypatch.setattr(setup_upstream, "_capture", capture)
    monkeypatch.setattr(
        cli, "verify_upstream", Mock(side_effect=AssertionError("unrelated firmware build gate"))
    )
    monkeypatch.setattr(cli, "load_socat_pin", lambda: None)
    monkeypatch.setattr(cli, "verify_socat", Mock())
    monkeypatch.setattr(cli, "managed_socat_path", lambda *_: tmp_path / "mock-socat")
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path / "leases")
    fixture = Mock(spec=cli.PeripheralFixture)
    fixture.cleanup_errors = []
    fixture.cleanup_classification = "expected"
    fixture.read_blehub_attestation.return_value = {
        "schema_version": 1,
        "image_id": "test-image",
        "image_version": "test-version",
        "image_sha256": "ab" * 32,
        "board": "nrf52840dk/nrf52840",
        "profile_id": "test-profile",
        "service_uuid": "fd400000-0000-4000-8000-000000000000",
        "local_name": "TestFixture",
        "capabilities": ["normal-rf"],
    }
    open_fixture = Mock(return_value=fixture)
    monkeypatch.setattr(cli.PeripheralFixture, "open", open_fixture)
    return AttestationCase(
        settings, tmp_path / "attestation.json", source_calls, fixture, open_fixture
    )


@pytest.mark.parametrize("build_inputs", ["unset", "missing", "dirty"])
def test_read_only_attestation_ignores_local_firmware_build_inputs(
    attestation_case: AttestationCase, tmp_path: Path, build_inputs: str
) -> None:
    case = attestation_case
    if build_inputs != "unset":
        zephyr = tmp_path / "zephyr"
        if build_inputs == "dirty":
            zephyr.mkdir()
            (zephyr / "Kconfig").write_text("uncommitted runtime changes", encoding="utf-8")
        case.settings["zephyr_root"] = ResolvedValue(str(zephyr), "test")
        case.settings["zephyr_sdk_root"] = ResolvedValue(str(tmp_path / "missing-sdk"), "test")
    with DeviceLease("jlink", "123", purpose="mock provision") as lease:
        report = cli.run_attestation(case.settings, output_path=case.output, lease=lease)
        assert lease.active
        environment = case.open_fixture.call_args.args[0]
        assert environment.lease is lease
        assert environment.device_serial == "000123"
        assert environment.port_name == "mock-port"
    case.fixture.read_blehub_attestation.assert_called_once_with()
    case.fixture.close.assert_called_once_with()
    assert case.source_calls == [
        ["git", "remote", "get-url", "origin"],
        ["git", "rev-parse", "HEAD"],
        ["git", "status", "--porcelain=v1", "--untracked-files=all"],
    ]
    document = json.loads(report.read_bytes())
    assert document["outcome"] == "pass"
    assert document["operation"] == "read-only-installed-image-attestation"
    assert document["upstream"] == {
        "validation_scope": "autopts-protocol-source-only",
        "autopts_repository": cli.load_upstream_pins().autopts.repository,
        "autopts_revision": cli.load_upstream_pins().autopts.commit,
    }
    assert json.loads(case.output.read_bytes()) == case.fixture.read_blehub_attestation.return_value


@pytest.mark.parametrize("failure", ["origin", "revision", "dirty", "missing", "unconfigured"])
def test_attestation_requires_locked_clean_autopts_before_transport_access(
    attestation_case: AttestationCase, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    case = attestation_case
    if failure == "missing":
        root = Path(str(case.settings["autopts_root"].value))
        (root / ".git").rmdir()
    elif failure == "unconfigured":
        case.settings["autopts_root"] = ResolvedValue(None, "unset")
    else:
        original = setup_upstream._capture

        def capture(command: list[str], *, cwd: Path) -> str:
            if (failure == "origin" and command[1] == "remote") or (
                failure == "revision" and command[1] == "rev-parse"
            ):
                return "wrong-source"
            if failure == "dirty" and command[1] == "status":
                return " M autopts/pybtp/btp.py"
            return original(command, cwd=cwd)

        monkeypatch.setattr(setup_upstream, "_capture", capture)
    with pytest.raises((SetupError, cli.HostCliError)):
        cli.run_attestation(case.settings, output_path=case.output)
    case.open_fixture.assert_not_called()
    case.fixture.read_blehub_attestation.assert_not_called()
    assert not case.output.exists()


def test_attestation_still_requires_transport_tool_validation_before_open(
    attestation_case: AttestationCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = attestation_case
    monkeypatch.setattr(cli, "verify_socat", Mock(side_effect=cli.HostToolError("missing socat")))
    with pytest.raises(cli.HostToolError, match="missing socat"):
        cli.run_attestation(case.settings, output_path=case.output)
    case.open_fixture.assert_not_called()
    assert not case.output.exists()


@pytest.mark.parametrize("operation", [cli.run_doctor, cli.remove_dynamic_profile])
def test_other_host_operations_keep_existing_upstream_validation(
    attestation_case: AttestationCase, monkeypatch: pytest.MonkeyPatch, operation
) -> None:
    case = attestation_case
    verify = Mock(side_effect=SetupError("dirty Zephyr build source"))
    monkeypatch.setattr(cli, "verify_upstream", verify)
    with pytest.raises(SetupError, match="dirty Zephyr"):
        operation(case.settings)
    verify.assert_called_once()
    case.open_fixture.assert_not_called()


def test_attestation_existing_receipt_is_not_overwritten(attestation_case: AttestationCase) -> None:
    case = attestation_case
    case.output.write_bytes(b"existing receipt")
    with pytest.raises(cli.HostCliError, match="already exists"):
        cli.run_attestation(case.settings, output_path=case.output)
    assert case.output.read_bytes() == b"existing receipt"
    case.fixture.close.assert_called_once_with()


def test_attestation_read_failure_is_not_installed_proof(attestation_case: AttestationCase) -> None:
    case = attestation_case
    case.fixture.read_blehub_attestation.side_effect = cli.AutoPtsAdapterError("malformed receipt")
    with pytest.raises(cli.HostCliError, match="malformed receipt"):
        cli.run_attestation(case.settings, output_path=case.output)
    assert not case.output.exists()
    case.fixture.close.assert_called_once_with()
    reports = Path(str(case.settings["reports_dir"].value)) / "fixture-attestation"
    document = json.loads(next(reports.glob("*.json")).read_bytes())
    assert document["outcome"] == "failure"
    assert document["attestation"] is None
