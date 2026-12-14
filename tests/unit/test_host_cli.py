"""Unit tests for the direct-BTP nrftest host CLI (zero AutoPTS dependency)."""

from __future__ import annotations

import hashlib
import json
import os
from contextlib import contextmanager
from dataclasses import FrozenInstanceError, replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from host.nrftest import cli, serial_port
from host.nrftest.serial_port import (
    JLINK_OB_USB_PID,
    JLINK_OB_USB_VID,
    SerialIdentity,
    SerialPortError,
    identity_document,
    select_application_port,
)
from host.nrftest_fixture import resource_lease
from host.nrftest_fixture.btp_commands import GAP, GATT
from host.nrftest_fixture.btp_protocol import BtpFrame
from host.nrftest_fixture.doctor import DoctorResult
from host.nrftest_fixture.fixture_attestation import InstalledImageAttestation, parse_attestation
from host.nrftest_fixture.fixture_attestation_wire import encode_attestation
from host.nrftest_fixture.fixture_contract import (
    MULTIFUNCTION_CAPABILITIES,
    NOTIFICATION_OBSERVATION_CAPABILITY,
)
from host.nrftest_fixture.gatt_commands import (
    GATT_GET_ATTRIBUTE_VALUE,
    GATT_REMOVE_HANDLE_FROM_DB,
    GattAttribute,
    GattAttributeValue,
    uuid_to_le_bytes,
)
from host.nrftest_fixture.notification_observation import (
    ObservationCommandError,
    ObservationWireError,
    decode_query_response,
)
from host.nrftest_fixture.notification_probe import NotificationObservationProbe
from host.nrftest_fixture.profile_schema import PeripheralProfile, ProfileError
from host.nrftest_fixture.resource_lease import DeviceLease
from host.nrftest_fixture.service_changed import TEST_SERVICE
from tests.unit.direct.test_gatt_commands import GattWire
from tools import profile_check, setup_upstream
from tools.config import ResolvedValue

REBUILD_PROFILE = cli.DEFAULT_PROFILE.parent / "rebuild-gatt-v1.json"


def _sample_identity() -> SerialIdentity:
    return SerialIdentity(
        port="/dev/cu.usbmodem0010000001011",
        description="J-Link",
        hwid="USB VID:PID=1366:1061 SER=001000000101",
        vid=JLINK_OB_USB_VID,
        pid=JLINK_OB_USB_PID,
        serial_number="001000000101",
    )


def _sample_attestation(*, with_observation: bool = True) -> InstalledImageAttestation:
    capabilities = (
        MULTIFUNCTION_CAPABILITIES
        if with_observation
        else tuple(
            cap for cap in MULTIFUNCTION_CAPABILITIES if cap != NOTIFICATION_OBSERVATION_CAPABILITY
        )
    )
    return InstalledImageAttestation(
        image_id="nrf-multifunction-rf-v2-a",
        image_version="2",
        image_sha256="a" * 64,
        board="nrf52840dk/nrf52840",
        profile_id="nrf52840-multifunction-v2-a",
        service_uuid="fd600000-0000-4000-8000-000000000000",
        local_name="RF-Test-A",
        capabilities=capabilities,
    )


@pytest.fixture(autouse=True)
def offline(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path / "leases")
    monkeypatch.setattr(cli, "resolve_current_settings", Mock(side_effect=AssertionError("config")))
    monkeypatch.setattr(cli, "open_serial", Mock(side_effect=AssertionError("real serial open")))
    monkeypatch.setattr(serial_port.list_ports, "comports", Mock(side_effect=AssertionError("USB")))


@pytest.fixture
def ports(monkeypatch: pytest.MonkeyPatch) -> list[SimpleNamespace]:
    identity = _sample_identity()
    device = SimpleNamespace(
        device=identity.port,
        vid=identity.vid,
        pid=identity.pid,
        serial_number=identity.serial_number,
        description=identity.description,
        hwid=identity.hwid,
        location="1-1:1.0",
    )
    entries = [device]
    monkeypatch.setattr(serial_port.list_ports, "comports", lambda: entries)
    return entries


@pytest.fixture
def settings(tmp_path: Path) -> dict[str, ResolvedValue]:
    return {
        "reports_dir": ResolvedValue(str(tmp_path / "reports"), "test"),
        "device_port": ResolvedValue(_sample_identity().port, "test"),
        "device_serial": ResolvedValue("1000000101", "test"),
    }


def _report(tmp_path: Path) -> dict:
    (path,) = (tmp_path / "reports").glob("*/*.json")
    return json.loads(path.read_bytes())


def test_default_profile_is_independent_of_current_working_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.chdir(tmp_path)

    assert cli.DEFAULT_PROFILE.is_absolute() and REBUILD_PROFILE.is_absolute()
    assert PeripheralProfile.load(cli.DEFAULT_PROFILE).profile_id == "nrf52840-basic-gatt-v1"
    assert (
        profile_check.profile_document(REBUILD_PROFILE)["profile_id"] == "nrf52840-rebuild-gatt-v1"
    )
    for parser, args in (
        (cli._parser(), ["doctor"]),
        (cli._parser(), ["clean-profile"]),
        (profile_check._parser(), []),
    ):
        assert parser.parse_args(args).profile == cli.DEFAULT_PROFILE
        assert parser.parse_args([*args, "--profile", "custom.json"]).profile == Path("custom.json")


def test_offline_profile_analysis_needs_no_upstream_checks(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    unexpected = Mock(side_effect=AssertionError("offline analysis requested a live prerequisite"))
    monkeypatch.setattr(setup_upstream, "verify_firmware_sources", unexpected)
    monkeypatch.setattr(setup_upstream.GitRepository, "open", unexpected)
    assert (
        profile_check.profile_document(cli.DEFAULT_PROFILE)["profile_id"]
        == "nrf52840-basic-gatt-v1"
    )


class _CleanWire(GattWire):
    def __init__(self, instances: int, *, failure: str = "") -> None:
        target = PeripheralProfile.load(cli.DEFAULT_PROFILE).service.uuid
        # An unrelated service owns a characteristic with exactly the target UUID.
        super().__init__(
            [
                GattAttribute(1, 1, "2800"),
                GattAttribute(2, 1, "2803"),
                GattAttribute(3, 0x41, target),
            ]
        )
        self.values[1] = GattAttributeValue(0, b"\x00\x18")
        self.failure = failure
        self.removals: list[int] = []
        for i in range(instances):
            handle = 0x23 + 3 * i
            self.rows.extend(
                [
                    GattAttribute(handle, 1, "2801" if i % 2 else "2800"),
                    GattAttribute(handle + 1, 1, "2803"),
                    GattAttribute(handle + 2, 0x41, "2a19"),
                ]
            )
            self.values[handle] = GattAttributeValue(0, uuid_to_le_bytes(target))

    def reply(self, request: BtpFrame) -> BtpFrame:
        if request == BtpFrame(0, 2, 0xFF):
            return BtpFrame(0, 2, 0xFF, b"\x07\x00\x00\x00")
        if request.service in (GAP, GATT) and request.opcode == 1:
            return BtpFrame(request.service, 1, 0xFF, b"\xff" * 5)
        if request.opcode == GATT_REMOVE_HANDLE_FROM_DB:
            assert (request.service, request.index, len(request.payload)) == (GATT, 0, 2)
            handle = int.from_bytes(request.payload, "little")
            self.removals.append(handle)
            if self.failure == "status":
                return BtpFrame(GATT, 0, 0, b"\x01")
            if self.failure != "stalled":
                self.rows = [row for row in self.rows if not handle <= row.handle < handle + 3]
            if self.failure == "collateral":
                self.rows = self.rows[3:]
            if self.failure == "replaced":
                self.values[0x26] = GattAttributeValue(0, b"\x0f\x18")
            return BtpFrame(GATT, request.opcode, 0)
        assert request.opcode in (0x1C, GATT_GET_ATTRIBUTE_VALUE)
        return super().reply(request)


@pytest.mark.parametrize("instances", [0, 2, 16])
def test_clean_confirms_only_matching_service_declarations(
    tmp_path, monkeypatch, settings, ports, capsys, instances
) -> None:
    wire = _CleanWire(instances)
    monkeypatch.setattr(cli, "open_serial", lambda _port: wire)
    assert cli.remove_dynamic_profile(settings) == instances
    assert wire.closed
    assert wire.removals == [0x23 + 3 * i for i in range(instances)]
    assert [row.handle for row in wire.rows] == [1, 2, 3]
    assert all(
        int.from_bytes(r.payload[7:], "little") in wire.values
        for r in wire.requests
        if r.opcode == GATT_GET_ATTRIBUTE_VALUE
    )
    report = _report(tmp_path)
    assert report["outcome"] == "pass" and report["cleanup_classification"] == "clean"
    assert report["removed_handles"] == wire.removals
    assert f"outcome=passed removed_instances={instances}" in capsys.readouterr().out


@pytest.mark.parametrize("service", ["1800", "1801", "180a", "1825", TEST_SERVICE])
def test_clean_refuses_reserved_services_before_open(tmp_path, settings, service) -> None:
    target = f"0000{service}-0000-1000-8000-00805f9b34fb" if len(service) == 4 else service
    profile = json.loads(cli.DEFAULT_PROFILE.read_bytes())
    profile["services"][0]["uuid"] = target
    profile["advertising"]["service_uuids"] = [target]
    path = tmp_path / "static.json"
    path.write_text(json.dumps(profile), encoding="utf-8")
    with pytest.raises(cli.HostCliError, match="reserved"):
        cli.remove_dynamic_profile(settings, profile_path=path)
    cli.open_serial.assert_not_called()


@pytest.mark.parametrize(
    ("failure", "attempted"),
    [
        ("limit", []),
        ("unreadable", []),
        ("stalled", [0x23]),
        ("collateral", [0x23]),
        ("replaced", [0x23]),
        ("status", [0x23]),
    ],
)
def test_clean_stops_before_more_mutations_on_ambiguous_inventory(
    tmp_path, monkeypatch, settings, ports, capsys, failure, attempted
) -> None:
    wire = _CleanWire(17 if failure == "limit" else 2, failure=failure)
    if failure == "unreadable":
        wire.values[0x26] = GattAttributeValue(1, b"")
    monkeypatch.setattr(cli, "open_serial", lambda _port: wire)
    with pytest.raises(cli.HostCliError):
        cli.remove_dynamic_profile(settings)
    assert wire.closed and wire.removals == attempted
    report = _report(tmp_path)
    assert report["outcome"] == "failure" and report["removed_handles"] == []
    assert "NRFTEST_HOST_PROFILE_" not in capsys.readouterr().out


@pytest.mark.parametrize("phase", ["close", "report"])
def test_clean_never_announces_success_before_close_and_report(
    tmp_path, monkeypatch, settings, ports, capsys, phase
) -> None:
    wire = _CleanWire(1)
    monkeypatch.setattr(cli, "open_serial", lambda _port: wire)
    if phase == "close":
        monkeypatch.setattr(wire, "close", Mock(side_effect=OSError("close failed")))
    else:
        monkeypatch.setattr(
            cli, "write_json_report", Mock(side_effect=cli.TelemetryError("report"))
        )
    with pytest.raises((cli.HostCliError, cli.TelemetryError), match=phase):
        cli.remove_dynamic_profile(settings)
    assert wire.removals == [0x23]
    assert "outcome=passed" not in capsys.readouterr().out
    if phase == "close":
        report = _report(tmp_path)
        assert report["outcome"] == "failure" and report["cleanup_errors"]
        assert report["removed_handles"] == [0x23]


def test_run_attestation_writes_output_and_report_over_direct_btp(
    tmp_path, monkeypatch, settings, ports
) -> None:
    attestation = _sample_attestation()
    monkeypatch.setattr(cli, "open_serial", lambda _name: Mock())
    monkeypatch.setattr(cli, "_read_attestation", lambda _session: attestation)
    output = tmp_path / "attestation.json"
    result = cli.run_attestation(settings, output_path=output)
    assert result.attestation is attestation
    with pytest.raises(FrozenInstanceError):
        result.attestation = _sample_attestation()
    assert json.loads(output.read_text(encoding="utf-8")) == attestation.as_document()
    report = json.loads(result.report_path.read_text(encoding="utf-8"))
    assert report["outcome"] == "pass"
    assert report["transport"] == "nrftest-fixture-direct-btp"
    assert report["attestation"] == attestation.as_document()
    assert report["cleanup_classification"] == "clean"
    assert report["identity"]["serial_number"] == ports[0].serial_number


def test_run_notification_observation_skips_when_capability_absent(
    monkeypatch, settings, ports
) -> None:
    raw = Mock()
    installed = _sample_attestation(with_observation=False)
    raw.read.return_value = BtpFrame(0xFF, 0x01, 0xFF, encode_attestation(installed)).encode()
    monkeypatch.setattr(cli, "open_serial", lambda _name: raw)
    report_path, code = cli.run_notification_observation(settings)

    assert code == 2
    raw.write.assert_called_once_with(BtpFrame(0xFF, 0x01, 0xFF, b"").encode())
    raw.close.assert_called_once()
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["outcome"] == "capability_skip"
    assert report["status"] == "unsupported"
    assert report["attestation"] == installed.as_document()
    assert report["cleanup_classification"] == "clean"


@pytest.mark.parametrize(
    ("probe", "code"),
    [
        (NotificationObservationProbe("supported", {"boot": "ab" * 16, "enabled": False}), 0),
        (NotificationObservationProbe("query-rejected", None, "QUERY rejected", 4), 1),
        (NotificationObservationProbe("unsupported", None, "no capability"), 2),
    ],
)
def test_notification_reports_the_probe_and_full_reply_from_one_session(
    settings, ports, monkeypatch, capsys, probe, code
) -> None:
    raw = Mock()
    monkeypatch.setattr(cli, "open_serial", lambda _port: raw)
    installed = _sample_attestation()
    read = Mock(return_value=installed)
    observe = Mock(return_value=probe)
    monkeypatch.setattr(cli, "_read_attestation", read)
    monkeypatch.setattr(cli, "probe_notification", observe)
    report_path, actual_code = cli.run_notification_observation(settings)

    assert actual_code == code
    read.assert_called_once()
    observe.assert_called_once_with(
        read.call_args.args[0], installed, expected_board="nrf52840dk/nrf52840"
    )
    assert observe.call_args.args[1] is installed
    raw.close.assert_called_once_with()
    report = json.loads(report_path.read_bytes())
    assert report["outcome"] == ("pass", "failure", "capability_skip")[code]
    assert report["attestation"] == installed.as_document()
    assert report["status"] == probe.status
    assert report["result"] == probe.result
    assert report["snapshot"] == probe.snapshot
    assert report["detail"] == probe.detail
    assert report["identity"]["location"] == ports[0].location
    assert report["cleanup_classification"] == "clean"
    if code == 1:
        output = capsys.readouterr()
        assert probe.detail in output.err
        assert json.loads(output.out)["result"] == 4


@pytest.mark.parametrize("status, result", [("limits-rejected", 7), ("query-rejected", 6)])
@pytest.mark.parametrize("fail_close", [False, True])
def test_probe_rejection_survives_cleanup_and_report_failure(
    settings, ports, monkeypatch, status, result, fail_close
) -> None:
    raw = Mock()
    close_error = OSError("close failed")
    if fail_close:
        raw.close.side_effect = close_error
    report_error = cli.TelemetryError("report failed")
    probe = NotificationObservationProbe(status, None, "firmware rejected", result)
    monkeypatch.setattr(cli, "open_serial", lambda _port: raw)
    monkeypatch.setattr(cli, "_read_attestation", lambda _session: _sample_attestation())
    monkeypatch.setattr(cli, "probe_notification", Mock(return_value=probe))
    monkeypatch.setattr(cli, "write_json_report", Mock(side_effect=report_error))
    with pytest.raises(ExceptionGroup) as caught:
        cli.run_notification_observation(settings)
    rejection, *cleanup, reporting = caught.value.exceptions
    assert status in str(rejection) and f"result={result}" in str(rejection)
    assert "firmware rejected" in str(rejection)
    assert cleanup == ([close_error] if fail_close else [])
    assert reporting is report_error


def test_decode_query_response_rejects_error_and_malformed_payloads() -> None:
    with pytest.raises(ObservationCommandError) as caught:
        decode_query_response(bytes((1, 4)))
    assert caught.value.result == 4
    with pytest.raises(ObservationWireError, match="truncated"):
        decode_query_response(b"\x01")
    with pytest.raises(ObservationWireError, match="version"):
        decode_query_response(b"\x02\x00")


def test_run_doctor_records_direct_btp_handles(monkeypatch, settings, ports) -> None:
    result = DoctorResult(
        profile_id="nrf52840-basic-gatt-v1",
        supported_services=(1 << GAP) | (1 << GATT),
        supported_commands={GAP: 0xFFFF, GATT: 0xFFFF},
        controller_info=b"\x01\x02",
        role_handles={"read-write": 12, "updates": 14},
    )
    monkeypatch.setattr(cli, "open_serial", lambda _name: Mock())
    monkeypatch.setattr(cli, "NrfDoctor", lambda _session: Mock(run=Mock(return_value=result)))
    report_path = cli.run_doctor(settings)
    report = json.loads(report_path.read_text(encoding="utf-8"))
    assert report["outcome"] == "pass"
    assert report["doctor"]["role_handles"] == {"read-write": 12, "updates": 14}
    assert report["cleanup_classification"] == "clean"
    assert identity_document(_sample_identity())["vid"] == "0x1366"


def test_doctor_uses_one_profile_snapshot_for_plan_signature_and_hash(
    tmp_path, settings, ports, monkeypatch
) -> None:
    profile = tmp_path / "profile.json"
    original = cli.DEFAULT_PROFILE.read_bytes()
    profile.write_bytes(original)
    read_bytes = Path.read_bytes
    reads = []

    def substitute(path):
        content = read_bytes(path)
        if path == profile:
            reads.append(path)
            profile.write_bytes(REBUILD_PROFILE.read_bytes())
        return content

    doctor = Mock()
    doctor.run.side_effect = lambda plan: DoctorResult(plan.profile_id, 3, {}, b"", {})
    monkeypatch.setattr(Path, "read_bytes", substitute)
    monkeypatch.setattr(cli, "open_serial", lambda _name: Mock())
    monkeypatch.setattr(cli, "NrfDoctor", lambda _session: doctor)
    path = cli.run_doctor(settings, profile_path=profile)
    report = json.loads(path.read_bytes())
    expected = PeripheralProfile.from_document(json.loads(original))
    assert reads == [profile]
    assert doctor.run.call_args.args[0].profile_id == expected.profile_id
    assert report["profile"]["profile_id"] == expected.profile_id
    assert report["profile"]["semantic_signature"] == expected.semantic_signature()
    assert report["profile"]["source_sha256"] == hashlib.sha256(original).hexdigest()


def test_doctor_still_rejects_duplicate_profile_keys_before_open(tmp_path, settings) -> None:
    profile = tmp_path / "duplicate.json"
    profile.write_bytes(b'{"profile_id":"duplicate",' + cli.DEFAULT_PROFILE.read_bytes()[1:])
    with pytest.raises(ProfileError, match="duplicate JSON field"):
        cli.run_doctor(settings, profile_path=profile)
    cli.open_serial.assert_not_called()


@pytest.mark.parametrize("command", ["attestation", "notification"])
def test_reviewed_digest_binds_every_field_and_keeps_the_failed_readback(
    tmp_path, settings, ports, monkeypatch, command, capsys
) -> None:
    path = cli.PROJECT_ROOT / "host/nrftest_fixture/firmware/contracts/multifunction-rf-v2-a.json"
    document = json.loads(path.read_bytes())
    document.pop("fixture_role")
    wrong = replace(parse_attestation(document), local_name="Different")
    raw = Mock()
    monkeypatch.setattr(cli, "open_serial", lambda _port: raw)
    monkeypatch.setattr(cli, "_read_attestation", lambda _session: wrong)
    output = tmp_path / "proof.json"
    if command == "attestation":
        with pytest.raises(cli.HostCliError, match="local_name"):
            cli.run_attestation(settings, output_path=output)
    else:
        _, code = cli.run_notification_observation(settings)
        assert code == 1
        assert _report(tmp_path)["status"] == "noncompliant"
        assert "local_name" in capsys.readouterr().err
    raw.write.assert_not_called()
    report = _report(tmp_path)
    assert report["attestation"] == wrong.as_document()
    assert report["outcome"] == "failure"
    assert "local_name" in report["detail"]
    assert not output.exists()


@pytest.mark.parametrize("command", ["attestation", "notification"])
@pytest.mark.parametrize("case", ["zero-digest", "dk-on-dongle", "dongle-on-dk"])
def test_transport_identity_is_checked_before_publication_skip_or_probe(
    tmp_path, settings, ports, monkeypatch, command, case
) -> None:
    installed = _sample_attestation(with_observation=False)
    if case == "dk-on-dongle":
        ports[0].vid, ports[0].pid = 0x2FE3, 0x0004
        settings["device_serial"] = ResolvedValue(ports[0].serial_number, "test")
        contracts = cli.PROJECT_ROOT / "host/nrftest_fixture/firmware/contracts"
        document = json.loads((contracts / "multifunction-rf-v2-a.json").read_bytes())
        document.pop("fixture_role")
        installed = parse_attestation(document)
    elif case == "dongle-on-dk":
        installed = replace(installed, board="nrf52840dongle/nrf52840")
    else:
        installed = replace(installed, image_sha256="0" * 64)
    raw = Mock()
    raw.read.return_value = BtpFrame(0xFF, 1, 0xFF, encode_attestation(installed)).encode()
    monkeypatch.setattr(cli, "open_serial", lambda _port: raw)
    output = tmp_path / "proof.json"
    if command == "attestation":
        with pytest.raises(cli.HostCliError):
            cli.run_attestation(settings, output_path=output)
    else:
        assert cli.run_notification_observation(settings)[1] == 1
        assert _report(tmp_path)["status"] == "noncompliant"
    report = _report(tmp_path)
    assert report["outcome"] == "failure" and report["attestation"] == installed.as_document()
    assert ("image_sha256" if case == "zero-digest" else "board") in report["detail"]
    raw.write.assert_called_once_with(BtpFrame(0xFF, 1, 0xFF).encode())
    assert not output.exists()


@pytest.mark.parametrize("conflict", ["file", "dangling-link", "interrupt"])
def test_atomic_publication_never_replaces_a_competing_output(
    tmp_path, settings, ports, monkeypatch, conflict
) -> None:
    installed = _sample_attestation()
    monkeypatch.setattr(cli, "_read_attestation", lambda _session: installed)
    monkeypatch.setattr(cli, "open_serial", lambda _port: Mock())
    output = tmp_path / "new" / "proof.json"
    target = tmp_path / "missing"
    link = os.link

    def race(source, destination):
        assert json.loads(source.read_bytes()) == installed.as_document()
        assert source.parent == output.parent
        assert not output.exists()
        if conflict == "interrupt":
            raise KeyboardInterrupt("before publish")
        if conflict == "file":
            output.write_bytes(b"competing proof")
        else:
            output.symlink_to(target)
        link(source, destination)

    monkeypatch.setattr(cli.os, "link", race)
    expected = KeyboardInterrupt if conflict == "interrupt" else cli.HostCliError
    with pytest.raises(expected, match="before publish|already exists"):
        cli.run_attestation(settings, output_path=output)
    if conflict == "file":
        assert output.read_bytes() == b"competing proof"
    elif conflict == "dangling-link":
        assert output.is_symlink() and not target.exists()
    else:
        assert not output.exists()
    assert not list(output.parent.glob(".nrftest-attestation-*"))
    assert _report(tmp_path)["outcome"] == "failure"


def test_atomic_publish_keeps_both_write_and_removal_failures(
    tmp_path, settings, ports, monkeypatch
) -> None:
    monkeypatch.setattr(cli, "open_serial", lambda _port: Mock())
    monkeypatch.setattr(cli, "_read_attestation", lambda _session: _sample_attestation())
    unlink = Path.unlink

    def remove(path, **kwargs):
        unlink(path, **kwargs)
        if path.name.startswith(".nrftest-attestation-"):
            raise OSError("temp cleanup failed")

    monkeypatch.setattr(Path, "unlink", remove)
    monkeypatch.setattr(cli.os, "link", Mock(side_effect=OSError("publication failed")))
    with pytest.raises(cli.HostCliError, match="publication failed.*temp cleanup failed"):
        cli.run_attestation(settings, output_path=tmp_path / "proof.json")
    report = _report(tmp_path)
    assert report["primary_detail"] == "OSError: publication failed"
    assert report["cleanup_classification"] == "unexpected"
    assert "temp cleanup failed" in report["cleanup_errors"][0]


@pytest.mark.parametrize("failure", [None, OSError("write failed"), KeyboardInterrupt("stop")])
def test_proof_stream_close_is_independent_of_write_failure(
    tmp_path, settings, ports, monkeypatch, failure
) -> None:
    monkeypatch.setattr(cli, "open_serial", lambda _port: Mock())
    monkeypatch.setattr(cli, "_read_attestation", lambda _session: _sample_attestation())
    temporary = cli.NamedTemporaryFile
    close_error = OSError("close failed")

    @contextmanager
    def broken_close(**kwargs):
        with temporary(**kwargs) as stream:
            if failure is not None:
                stream.write = Mock(side_effect=failure)
            yield stream
        raise close_error

    monkeypatch.setattr(cli, "NamedTemporaryFile", broken_close)
    output = tmp_path / "proof.json"
    if isinstance(failure, KeyboardInterrupt):
        with pytest.raises(BaseExceptionGroup) as caught:
            cli.run_attestation(settings, output_path=output)
        assert caught.value.exceptions == (failure, close_error)
    else:
        with pytest.raises(cli.HostCliError) as caught:
            cli.run_attestation(settings, output_path=output)
        if failure is not None:
            assert caught.value.__cause__.exceptions == (failure, close_error)
        else:
            assert caught.value.__cause__ is close_error
    report = _report(tmp_path)
    assert report["outcome"] == "failure" and not output.exists()
    assert not list(tmp_path.glob(".nrftest-attestation-*"))
    assert report["cleanup_classification"] == "unexpected"
    assert "close failed" in report["cleanup_errors"][0]
    if failure is None:
        assert report["primary_detail"] is None
    else:
        assert str(failure) in report["primary_detail"]


def test_lease_acquisition_interruption_preserves_failed_rollback(
    tmp_path, settings, ports, monkeypatch
) -> None:
    lock = resource_lease.InterprocessFileLock
    acquire, release = lock.acquire, lock.release

    def interrupt(owner):
        acquire(owner)
        raise KeyboardInterrupt("after lock")

    def rollback(owner):
        release(owner)
        raise OSError("rollback failed")

    with monkeypatch.context() as faults:
        faults.setattr(lock, "acquire", interrupt)
        faults.setattr(lock, "release", rollback)
        with pytest.raises(BaseExceptionGroup) as caught:
            cli.run_doctor(settings)
    assert isinstance(caught.value.exceptions[0], KeyboardInterrupt)
    assert isinstance(caught.value.exceptions[1], OSError)
    cli.open_serial.assert_not_called()
    report = _report(tmp_path)
    assert report["primary_detail"] == "KeyboardInterrupt: after lock"
    assert "rollback failed" in report["cleanup_errors"][0]
    assert report["cleanup_classification"] == "unexpected"
    with DeviceLease("jlink", "1000000101", purpose="after rollback"):
        pass


def test_select_application_port_rejects_missing_explicit_port() -> None:
    with pytest.raises(SerialPortError, match="not uniquely present"):
        select_application_port(port_name="/dev/cu.missing", ports=())


def test_open_direct_session_wraps_leased_transport_in_framed_transport(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reply = BtpFrame(0x00, 0x02, 0xFF, b"\x07\x00\x00\x00").encode()

    class FakeByteTransport:
        def __init__(self) -> None:
            self.written: list[bytes] = []
            self.closed = False

        def write(self, data: bytes) -> None:
            self.written.append(data)

        def read(self, timeout: float) -> bytes:
            assert timeout > 0
            return reply

        def close(self) -> None:
            self.closed = True

    fake_raw = FakeByteTransport()
    identity = _sample_identity()
    monkeypatch.setattr(cli, "select_application_port", lambda **_kw: identity)
    monkeypatch.setattr(cli, "open_serial", lambda _port: fake_raw)

    @contextmanager
    def fake_owned_lease(*_args: object, **_kwargs: object):
        owner = Mock()
        owner.transport = lambda: contextmanager(lambda: (yield (lambda: None)))()
        yield owner

    monkeypatch.setattr(cli, "owned_lease", fake_owned_lease)
    settings = {
        "device_port": ResolvedValue(identity.port, "test"),
        "device_serial": ResolvedValue(identity.serial_number, "test"),
    }
    with cli.open_direct_session(settings) as (verified, session):
        assert verified == identity
        response = session.request(service=0x00, opcode=0x02, index=0xFF)
        assert response.payload == b"\x07\x00\x00\x00"
    assert len(fake_raw.written) == 1
    assert fake_raw.closed


def test_run_attestation_retries_transient_eof_under_borrowed_lease(
    tmp_path, monkeypatch, settings, ports
) -> None:
    expected = _sample_attestation()
    reply = BtpFrame(0xFF, 0x01, 0xFF, encode_attestation(expected)).encode()
    first, second = Mock(), Mock()
    first.read.return_value = b""
    second.read.return_value = reply
    monkeypatch.setattr(cli, "open_serial", Mock(side_effect=[first, second]))
    monkeypatch.setattr(cli.time, "sleep", lambda _s: None)
    output = tmp_path / "attestation.json"
    with DeviceLease("jlink", "1000000101", purpose="test") as lease:
        result = cli.run_attestation(settings, output_path=output, lease=lease)
        assert lease.active
        with lease.transport() as require:
            require()
    first.close.assert_called_once()
    second.close.assert_called_once()
    assert result.attestation == expected
    assert json.loads(output.read_bytes()) == expected.as_document()
    assert json.loads(result.report_path.read_bytes())["outcome"] == "pass"


@pytest.mark.parametrize("stage", ["acquire", "open", "reply", "close"])
@pytest.mark.parametrize("change", ["serial", "vid-pid", "location", "lost-location", "duplicate"])
def test_usb_endpoint_must_stay_pinned_through_close(
    tmp_path, monkeypatch, settings, ports, stage, change
) -> None:
    port = ports[0]
    settings["device_serial"] = ResolvedValue(None, "unset")
    raw = Mock()
    acquire = DeviceLease.acquire

    def swap():
        if change == "serial":
            port.serial_number = "1050252029"
        elif change == "vid-pid":
            port.vid, port.pid = 0x2FE3, 0x0004
        elif change == "location":
            port.location = "1-2:1.0"
        elif change == "lost-location":
            port.location = None
        else:
            ports.append(SimpleNamespace(**{**vars(port), "serial_number": "1050252029"}))

    def lock(lease):
        acquire(lease)
        if stage == "acquire":
            swap()

    def open_port(_name):
        if stage == "open":
            swap()
        return raw

    def read(_session):
        if stage == "reply":
            swap()
        return _sample_attestation()

    if stage == "close":
        raw.close.side_effect = swap
    monkeypatch.setattr(DeviceLease, "acquire", lock)
    monkeypatch.setattr(cli, "open_serial", Mock(side_effect=open_port))
    monkeypatch.setattr(cli, "_read_attestation", Mock(side_effect=read))
    output = tmp_path / "proof.json"
    with pytest.raises(cli.HostCliError, match="identity changed|not uniquely present"):
        cli.run_attestation(settings, output_path=output)
    assert not output.exists()
    assert _report(tmp_path)["outcome"] == "failure"
    assert cli.open_serial.call_count == raw.close.call_count == int(stage != "acquire")
    assert cli._read_attestation.call_count == int(stage in {"reply", "close"})
    with DeviceLease("jlink", "1000000101", purpose="after swap"):
        pass


def test_automatic_selection_rechecks_unfiltered_name_and_canonical_serial(ports) -> None:
    port = ports[0]
    assert select_application_port(serial_number="1000000101").serial_number == port.serial_number
    ports.append(SimpleNamespace(**{**vars(port), "serial_number": "1050252029"}))
    with pytest.raises(SerialPortError, match="not uniquely present"):
        select_application_port(serial_number="1000000101")
    ports.pop()
    port.vid, port.pid, port.serial_number = 0x2FE3, 0x0004, "aBc123"
    assert select_application_port(serial_number="ABC123").serial_number == "aBc123"


@pytest.mark.parametrize("constructor", ["LeasedTransport", "FramedTransport", "BtpSession"])
@pytest.mark.parametrize("error_type", [RuntimeError, KeyboardInterrupt])
def test_partial_session_construction_closes_raw_and_releases_every_owner(
    tmp_path, settings, ports, monkeypatch, constructor, error_type
) -> None:
    raw = Mock()
    monkeypatch.setattr(cli, "open_serial", lambda _port: raw)
    error = error_type("construction failed")
    monkeypatch.setattr(cli, constructor, Mock(side_effect=error))
    expected = cli.HostCliError if error_type is RuntimeError else KeyboardInterrupt
    with pytest.raises(expected, match="construction failed") as caught:
        cli.run_attestation(settings, output_path=tmp_path / "proof.json")
    if expected is KeyboardInterrupt:
        assert caught.value is error
    raw.close.assert_called_once()
    assert _report(tmp_path)["outcome"] == "failure"
    assert _report(tmp_path)["cleanup_classification"] == "clean"
    assert not (tmp_path / "proof.json").exists()
    with DeviceLease("jlink", "1000000101", purpose="after construction"):
        pass


@pytest.mark.parametrize("stage", ["read", "open", "close", "unborrowed", "recheck", "retry-swap"])
def test_only_borrowed_read_timeouts_retry_and_pin_the_first_selection(
    tmp_path, settings, ports, monkeypatch, stage
) -> None:
    raw = Mock()
    open_port = Mock(return_value=raw)
    read = Mock(return_value=_sample_attestation())
    if stage == "open":
        open_port.side_effect = TimeoutError("opening")
    elif stage == "close":
        raw.close.side_effect = TimeoutError("closing")
    elif stage == "recheck":

        def change_enumeration(_session):
            monkeypatch.setattr(
                serial_port.list_ports, "comports", Mock(side_effect=TimeoutError("recheck"))
            )
            return _sample_attestation()

        read.side_effect = change_enumeration
    else:
        read.side_effect = TimeoutError("reading")

    def sleep(_seconds):
        if stage == "retry-swap":
            ports[0].location = "2-1:1.0"

    monkeypatch.setattr(cli, "open_serial", open_port)
    monkeypatch.setattr(cli, "_read_attestation", read)
    monkeypatch.setattr(cli.time, "sleep", sleep)
    output = tmp_path / "proof.json"
    with pytest.raises(cli.HostCliError):
        if stage == "unborrowed":
            cli.run_attestation(settings, output_path=output)
        else:
            with DeviceLease("jlink", "1000000101", purpose="test") as lease:
                cli.run_attestation(settings, output_path=output, lease=lease)
    assert open_port.call_count == (4 if stage == "read" else 1)
    assert read.call_count == (0 if stage == "open" else open_port.call_count)
    assert not output.exists()
    if stage == "close":
        report = _report(tmp_path)
        assert report["primary_detail"] is None
        assert "closing" in report["cleanup_errors"][0]
        assert report["cleanup_classification"] == "unexpected"


@pytest.mark.parametrize("failure", [EOFError("end of batch"), TimeoutError("tail timeout")])
@pytest.mark.parametrize("reply", ["status", "attestation"])
def test_matched_reply_with_incomplete_tail_never_retries(
    tmp_path, settings, ports, monkeypatch, reply, failure
) -> None:
    valid = BtpFrame(0xFF, 1, 0xFF, encode_attestation(_sample_attestation())).encode()
    response = BtpFrame(0xFF, 0, 0xFF, b"\x02").encode() if reply == "status" else valid
    first, second = Mock(), Mock()
    first.read.side_effect = [response + b"\xff", failure]
    second.read.return_value = valid
    monkeypatch.setattr(cli, "open_serial", Mock(side_effect=[first, second]))
    monkeypatch.setattr(cli.time, "sleep", Mock())
    output = tmp_path / "proof.json"
    with (
        DeviceLease("jlink", "1000000101", purpose="test") as lease,
        pytest.raises(cli.HostCliError) as caught,
    ):
        cli.run_attestation(settings, output_path=output, lease=lease)
    assert caught.value.__cause__ is failure
    cli.open_serial.assert_called_once()
    cli.time.sleep.assert_not_called()
    first.close.assert_called_once()
    assert _report(tmp_path)["outcome"] == "failure" and not output.exists()


def test_failed_read_rechecks_identity_before_retry(tmp_path, settings, ports, monkeypatch) -> None:
    raw = Mock()
    raw.read.return_value = b""
    raw.close.side_effect = lambda: setattr(ports[0], "location", "other")
    monkeypatch.setattr(cli, "open_serial", Mock(return_value=raw))
    monkeypatch.setattr(cli.time, "sleep", Mock())
    with (
        DeviceLease("jlink", "1000000101", purpose="test") as lease,
        pytest.raises(cli.HostCliError, match="EOF.*identity changed"),
    ):
        cli.run_attestation(settings, output_path=tmp_path / "proof.json", lease=lease)
    cli.open_serial.assert_called_once()
    cli.time.sleep.assert_not_called()
    report = _report(tmp_path)
    assert "EOF" in report["primary_detail"]
    assert "post-close identity check" in report["cleanup_errors"][0]


def test_retry_interruption_is_reported_and_propagated(tmp_path, settings, ports, monkeypatch):
    raw = Mock()
    raw.read.return_value = b""
    interrupt = KeyboardInterrupt("cancel retry")
    monkeypatch.setattr(cli, "open_serial", Mock(return_value=raw))
    monkeypatch.setattr(cli.time, "sleep", Mock(side_effect=interrupt))
    with (
        DeviceLease("jlink", "1000000101", purpose="test") as lease,
        pytest.raises(KeyboardInterrupt) as caught,
    ):
        cli.run_attestation(settings, output_path=tmp_path / "proof.json", lease=lease)
    assert caught.value is interrupt
    assert "EOFError" in interrupt.__notes__[0]
    cli.open_serial.assert_called_once()
    raw.close.assert_called_once()
    assert "cancel retry" in _report(tmp_path)["primary_detail"]


def test_eof_and_btp_auto_close_failure_are_independent_and_never_retried(
    tmp_path, settings, ports, monkeypatch
) -> None:
    raw = Mock()
    raw.read.return_value = b""
    raw.close.side_effect = TimeoutError("auto-close failed")
    monkeypatch.setattr(cli, "open_serial", Mock(return_value=raw))
    with DeviceLease("jlink", "1000000101", purpose="test") as lease:
        with pytest.raises(cli.HostCliError, match="EOF.*auto-close") as caught:
            cli.run_attestation(settings, output_path=tmp_path / "proof.json", lease=lease)
        with lease.transport() as require:
            require()
    cli.open_serial.assert_called_once()
    raw.close.assert_called_once()
    assert isinstance(caught.value.__cause__, ExceptionGroup)
    report = _report(tmp_path)
    assert "EOFError" in report["primary_detail"]
    assert "auto-close failed" in report["cleanup_errors"][0]
    assert report["cleanup_classification"] == "unexpected"


def _run_command(command, settings, tmp_path):
    if command == "notification":
        _, code = cli.run_notification_observation(settings)
        assert code == 1
    elif command == "doctor":
        cli.run_doctor(settings)
    else:
        cli.run_attestation(settings, output_path=tmp_path / "proof.json")


@pytest.mark.parametrize("command", ["notification", "doctor", "attestation"])
@pytest.mark.parametrize("failure", ["operation", "interrupt", "cleanup-only"])
def test_command_preserves_primary_and_independent_cleanup_failures(
    tmp_path, settings, ports, monkeypatch, command, failure, capsys
) -> None:
    primary = KeyboardInterrupt("user interrupt") if failure == "interrupt" else ValueError("body")
    raw = Mock()
    raw.close.side_effect = OSError("raw failure")
    monkeypatch.setattr(cli, "open_serial", lambda _port: raw)
    read = Mock(return_value=_sample_attestation(with_observation=False))
    doctor = Mock()
    doctor.run.return_value = DoctorResult("test", 3, {}, b"", {})
    if failure != "cleanup-only":
        read.side_effect = doctor.run.side_effect = primary
    monkeypatch.setattr(cli, "_read_attestation", read)
    monkeypatch.setattr(cli, "NrfDoctor", lambda _session: doctor)
    monkeypatch.setattr(cli.BtpSession, "close", Mock(side_effect=OSError("session failure")))
    transport, release = DeviceLease.transport, DeviceLease.__exit__

    @contextmanager
    def broken_transport(owner):
        with transport(owner) as guard:
            yield guard
        raise RuntimeError("reservation failure")

    def broken_release(owner, *args):
        release(owner, *args)
        raise OSError("release failure")

    with monkeypatch.context() as faults:
        faults.setattr(DeviceLease, "transport", broken_transport)
        faults.setattr(DeviceLease, "__exit__", broken_release)
        if failure == "interrupt":
            with pytest.raises(BaseExceptionGroup) as caught:
                _run_command(command, settings, tmp_path)
            assert caught.value.exceptions[0] is primary
            assert len(caught.value.exceptions) == 5
        elif command == "notification":
            _run_command(command, settings, tmp_path)
            assert "release failure" in capsys.readouterr().err
        else:
            with pytest.raises(cli.HostCliError) as caught:
                _run_command(command, settings, tmp_path)
            assert isinstance(caught.value.__cause__, ExceptionGroup)
            if failure == "operation":
                assert caught.value.__cause__.exceptions[0] is primary
    raw.close.assert_called_once()
    report = _report(tmp_path)
    assert report["outcome"] == "failure"
    assert report["cleanup_classification"] == "unexpected"
    assert [item.split(": ")[-1] for item in report["cleanup_errors"]] == [
        "session failure",
        "raw failure",
        "reservation failure",
        "release failure",
    ]
    if failure == "cleanup-only":
        assert report["primary_detail"] is None
    else:
        assert str(primary) in report["primary_detail"]
    assert not (tmp_path / "proof.json").exists()
    with DeviceLease("jlink", "1000000101", purpose="after unwind"):
        pass


@pytest.mark.parametrize("command", ["notification", "doctor", "attestation"])
@pytest.mark.parametrize("change", ["lease", "usb"])
def test_no_success_or_skip_after_losing_the_last_identity_check(
    tmp_path, settings, ports, monkeypatch, command, change
) -> None:
    raw = Mock()
    lease_active = True
    require = DeviceLease.require

    def validate(owner, kind, serial):
        require(owner, kind, serial)
        if not lease_active:
            raise resource_lease.ResourceLeaseError("lease lost")

    def close():
        nonlocal lease_active
        if change == "lease":
            lease_active = False
        else:
            ports[0].location = "7-3"

    raw.close.side_effect = close
    monkeypatch.setattr(DeviceLease, "require", validate)
    monkeypatch.setattr(cli, "open_serial", lambda _port: raw)
    monkeypatch.setattr(
        cli, "_read_attestation", lambda _s: _sample_attestation(with_observation=False)
    )
    doctor = Mock()
    doctor.run.return_value = DoctorResult("test", 3, {}, b"", {})
    monkeypatch.setattr(cli, "NrfDoctor", lambda _s: doctor)
    if command == "notification":
        _run_command(command, settings, tmp_path)
        assert _report(tmp_path)["status"] == "unsupported"
    else:
        with pytest.raises(cli.HostCliError, match="lease lost|identity changed"):
            _run_command(command, settings, tmp_path)
    assert _report(tmp_path)["outcome"] == "failure"
    assert not (tmp_path / "proof.json").exists()
