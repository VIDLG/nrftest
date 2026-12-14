"""Direct BTP host CLI for nrftest (uses nrftest_fixture, zero AutoPTS dependency)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sys
import time
from collections.abc import Iterator
from contextlib import AbstractContextManager, ExitStack, contextmanager
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile

from host.nrftest.serial_port import (
    SerialIdentity,
    SerialPortError,
    identity_document,
    require_same_port,
    select_application_port,
)
from host.nrftest.telemetry import TelemetryError, write_json_report
from host.nrftest_fixture.btp_commands import BtpCommandError, VendorCommands
from host.nrftest_fixture.btp_session import BtpSession
from host.nrftest_fixture.btp_transport import BtpTransportError, FramedTransport
from host.nrftest_fixture.doctor import DoctorResult, NrfDoctor
from host.nrftest_fixture.fixture_attestation import (
    InstalledImageAttestation,
    verify_reviewed_attestation,
)
from host.nrftest_fixture.fixture_attestation_wire import FixtureAttestationWireError
from host.nrftest_fixture.fixture_contract import NOTIFICATION_OBSERVATION_CAPABILITY
from host.nrftest_fixture.gatt_commands import GattCommands
from host.nrftest_fixture.image_identity import FirmwareImageError
from host.nrftest_fixture.notification_probe import probe_notification
from host.nrftest_fixture.profile import parse_profile, remove_profile_services
from host.nrftest_fixture.profile_schema import PeripheralProfile, ProfileError, btp_uuid
from host.nrftest_fixture.resource_lease import (
    DeviceLease,
    ResourceLeaseError,
    owned_lease,
    resource_from_usb,
)
from host.nrftest_fixture.serial_transport import LeasedTransport, open_serial
from host.nrftest_fixture.service_changed import TEST_SERVICE
from tools.config import PROJECT_ROOT, ConfigError, ResolvedValue, resolve_current_settings
from tools.firmware_image import JsonSource

DEFAULT_PROFILE = PROJECT_ROOT / "profiles" / "basic-gatt-v1.json"


class HostCliError(RuntimeError):
    """Raised when a formal nrftest Host command cannot complete safely."""


@dataclass(frozen=True)
class AttestationResult:
    report_path: Path
    attestation: InstalledImageAttestation


def _expected_board(selected: SerialIdentity) -> str:
    kind, _ = resource_from_usb(selected.vid, selected.pid, selected.serial_number)
    return {"jlink": "nrf52840dk/nrf52840", "nrf-usb": "nrf52840dongle/nrf52840"}[kind]


def _detail(error: BaseException) -> str:
    if isinstance(error, BaseExceptionGroup):
        return "; ".join(_detail(item) for item in error.exceptions)
    return f"{type(error).__name__}: {error}"


@dataclass
class _Operation:
    """One CLI attempt, including failures from BTP's automatic close on read errors."""

    identity: SerialIdentity | None = None
    started: bool = False
    primary: BaseException | None = None
    cleanup_errors: list[BaseException] = field(default_factory=list)

    def record_failure(self, error: BaseException) -> None:
        # These owners group the original error first, then their rollback errors.
        if isinstance(error, BaseExceptionGroup) and error.message.startswith(
            (
                "BTP session cleanup failed",
                "serial write and timeout restoration failed",
                "physical lease operation and release failed",
                "interprocess lock cleanup failed",
            )
        ):
            primary, *cleanup = error.exceptions
            self.record_failure(primary)
            for item in cleanup:
                item.add_note(f"cleanup: {error.message}")
                self.cleanup_errors.append(item)
        else:
            self.primary = error

    @contextmanager
    def cleanup(self, phase: str) -> Iterator[None]:
        try:
            yield
        except BaseException as error:
            error.add_note(f"cleanup: {phase}")
            self.cleanup_errors.append(error)

    def enter[T](self, stack: ExitStack, manager: AbstractContextManager[T], phase: str) -> T:
        # The body failure is collected before unwinding, so each guard sees one exit only.
        stack.enter_context(self.cleanup(phase))
        resource = stack.enter_context(manager)
        self.started = True
        return resource

    @property
    def failure(self) -> BaseException | None:
        errors = list(self.cleanup_errors)
        if self.primary is not None:
            errors.insert(0, self.primary)
        if len(errors) > 1:
            return BaseExceptionGroup("direct BTP operation failed", errors)
        return errors[0] if errors else None

    @contextmanager
    def capture(self) -> Iterator[None]:
        try:
            yield
        except BaseException as error:
            # open_direct_session has already recorded both sides of any unwind.
            if self.primary is None and not self.cleanup_errors:
                self.record_failure(error)

    def diagnostics(self) -> dict[str, object]:
        cleanup = [
            f"{', '.join(getattr(error, '__notes__', ['cleanup']))}: {_detail(error)}"
            for error in self.cleanup_errors
        ]
        primary = _detail(self.primary) if self.primary is not None else None
        return {
            "identity": identity_document(self.identity) if self.identity is not None else None,
            "primary_detail": primary,
            "detail": "; ".join(([primary] if primary else []) + cleanup) or None,
            "cleanup_errors": cleanup,
            "cleanup_classification": (
                "unexpected" if cleanup else "clean" if self.started else "not-started"
            ),
        }

    def report(
        self,
        root: Path,
        scenario: str,
        document: dict[str, object],
        *,
        result_error: HostCliError | None = None,
    ) -> Path:
        failure = self.failure
        try:
            report = write_json_report(root, scenario, document)
        except BaseException as error:
            failures = [item for item in (result_error, failure) if item is not None]
            if failures:
                raise BaseExceptionGroup(
                    "operation and reporting failed", [*failures, error]
                ) from None
            raise
        if failure is not None and not isinstance(failure, Exception):
            failure.add_note(f"report: {report}")
            raise failure
        return report


def _required_path(settings: dict[str, ResolvedValue], name: str) -> Path:
    value = settings[name].value
    if value is None:
        raise HostCliError(
            f"{name} is not configured; set it in nrftest.local.toml or its NRFTEST_* variable"
        )
    return Path(value)


@contextmanager
def open_direct_session(
    settings: dict[str, ResolvedValue],
    *,
    port_name: str | None = None,
    lease: DeviceLease | None = None,
    purpose: str = "nrftest direct BTP session",
    operation: _Operation | None = None,
) -> Iterator[tuple[SerialIdentity, BtpSession]]:
    """Keep the selected USB endpoint pinned through the last check and transport close."""
    state = operation if operation is not None else _Operation()
    name = port_name if port_name is not None else settings["device_port"].value
    serial_number = settings["device_serial"].value

    def select() -> SerialIdentity:
        return select_application_port(port_name=name, serial_number=serial_number)

    selected = state.identity or select()
    state.identity = selected
    kind, serial = resource_from_usb(selected.vid, selected.pid, selected.serial_number)
    with ExitStack() as stack:
        try:
            owner = state.enter(
                stack, owned_lease(kind, serial, purpose=purpose, lease=lease), "lease release"
            )
            require_transport = state.enter(stack, owner.transport(), "transport release")

            def verify() -> None:
                require_same_port(selected, select(), owner)
                require_transport()

            verify()
            session = None
            raw = None
            try:
                raw = open_serial(selected.port)
                verify()
                transport = LeasedTransport(raw, require_transport)
                transport.close_errors = state.cleanup_errors
                session = BtpSession(FramedTransport(transport))
                yield selected, session
                verify()
            finally:
                if session is not None:
                    with state.cleanup("session close"):
                        session.close()
                if raw is not None:
                    if session is None or not session.closed:
                        with state.cleanup("serial close"):
                            raw.close()
                    with state.cleanup("post-close identity check"):
                        verify()
        except BaseException as error:
            state.record_failure(error)
    failure = state.failure
    if failure is not None:
        raise failure


def verify_attestation_prerequisites(settings: dict[str, ResolvedValue]) -> None:
    """Check host-side prerequisites before opening a device (direct BTP needs no AutoPTS)."""
    _ = _required_path(settings, "reports_dir")


def _read_attestation(session: BtpSession) -> InstalledImageAttestation:
    return VendorCommands(session).read_image_attestation()


def remove_dynamic_profile(
    settings: dict[str, ResolvedValue],
    *,
    profile_path: Path = DEFAULT_PROFILE,
    port_name: str | None = None,
) -> int:
    """Remove only matching dynamic service instances; never provision a profile."""
    started_at = datetime.now(UTC)
    profile = PeripheralProfile.load(profile_path)
    # GAP, GATT, DIS, OTS and the dedicated CHANGE_DB service have separate owners.
    if btp_uuid(profile.service.uuid) in ("1800", "1801", "180a", "1825", TEST_SERVICE):
        raise HostCliError(f"refusing to clean reserved service {profile.service.uuid}")
    reports_root = _required_path(settings, "reports_dir")
    operation = _Operation()
    removed: list[int] = []
    with (
        operation.capture(),
        open_direct_session(
            settings, port_name=port_name, purpose="clean dynamic profile", operation=operation
        ) as (selected, session),
    ):
        operation.identity = selected
        NrfDoctor(session).ensure_services()
        for handle in remove_profile_services(GattCommands(session), profile.service.uuid):
            removed.append(handle)
            print(f"NRFTEST_HOST_PROFILE_REMOVED instance={len(removed)} handle={handle}")

    failure = operation.failure
    document = {
        "schema_version": 1,
        "started_at_utc": started_at.isoformat(),
        "finished_at_utc": datetime.now(UTC).isoformat(),
        "outcome": "pass" if failure is None else "failure",
        **operation.diagnostics(),
        "transport": "nrftest-fixture-direct-btp",
        "profile_id": profile.profile_id,
        "service_uuid": profile.service.uuid,
        "removed_instances": len(removed),
        "removed_handles": removed,
    }
    report = operation.report(reports_root, "host-clean-profile", document)
    if failure is not None:
        raise HostCliError(
            f"clean-profile failed: {document['detail']}; report: {report}"
        ) from failure
    print(f"NRFTEST_HOST_PROFILE_CLEAN outcome=passed removed_instances={len(removed)}")
    return len(removed)


def _publish_attestation(path: Path, document: dict[str, object], operation: _Operation) -> None:
    """Link a complete, flushed sibling into an unused name in one filesystem operation."""
    if any(parent.is_symlink() for parent in path.absolute().parents):
        raise HostCliError(f"attestation output directory is linked: {path.parent}")
    path.parent.mkdir(parents=True, exist_ok=True)
    with ExitStack() as stack, operation.capture():
        with ExitStack() as writer, operation.capture():
            writer.enter_context(operation.cleanup("attestation temporary file close"))
            stream = writer.enter_context(
                NamedTemporaryFile(dir=path.parent, prefix=".nrftest-attestation-", delete=False)
            )
            temporary = Path(stream.name)
            stack.enter_context(operation.cleanup("attestation temporary file removal"))
            stack.callback(temporary.unlink, missing_ok=True)
            stream.write((json.dumps(document, indent=2, sort_keys=True) + "\n").encode())
            stream.flush()
            os.fsync(stream.fileno())
        if operation.failure is not None:
            return
        try:
            os.link(temporary, path)
        except FileExistsError as error:
            raise HostCliError(f"attestation output already exists or is linked: {path}") from error


def run_attestation(
    settings: dict[str, ResolvedValue],
    *,
    output_path: Path,
    port_name: str | None = None,
    lease: DeviceLease | None = None,
    expected_port: SerialIdentity | None = None,
) -> AttestationResult:
    """Return the immutable BTP reply itself alongside the path of its diagnostic report."""
    started_at = datetime.now(UTC)
    verify_attestation_prerequisites(settings)
    reports_root = _required_path(settings, "reports_dir")
    attestation: InstalledImageAttestation | None = None
    attempts = 4 if lease is not None else 1
    for attempt in range(attempts):
        operation = _Operation(identity=expected_port)
        read_timeout = None
        with operation.capture():
            with open_direct_session(
                settings,
                port_name=port_name,
                lease=lease,
                purpose="installed image attestation",
                operation=operation,
            ) as (selected, session):
                expected_port = selected
                try:
                    attestation = _read_attestation(session)
                except (EOFError, TimeoutError) as error:
                    if not session.response_matched:
                        read_timeout = error
                    raise
                verify_reviewed_attestation(attestation, expected_board=_expected_board(selected))
            _publish_attestation(output_path, attestation.as_document(), operation)
        if (
            read_timeout is None
            or operation.primary is not read_timeout
            or operation.cleanup_errors
            or attempt + 1 == attempts
        ):
            break
        try:
            time.sleep(0.5)
        except BaseException as error:
            error.add_note(f"attestation retry after {_detail(read_timeout)}")
            operation.record_failure(error)
            break

    failure = operation.failure
    document: dict[str, object] = {
        "schema_version": 1,
        "started_at_utc": started_at.isoformat(),
        "finished_at_utc": datetime.now(UTC).isoformat(),
        "outcome": "pass" if failure is None else "failure",
        **operation.diagnostics(),
        "operation": "read-only-installed-image-attestation",
        "transport": "nrftest-fixture-direct-btp",
        "output": str(output_path),
        "attestation": attestation.as_document() if attestation is not None else None,
    }
    report = operation.report(reports_root, "fixture-attestation", document)
    if failure is not None:
        raise HostCliError(
            f"fixture attestation failed: {document['detail']}; report: {report}"
        ) from failure

    assert attestation is not None
    print(json.dumps({"attestation": str(output_path), "report": str(report)}, sort_keys=True))
    return AttestationResult(report, attestation)


def run_notification_observation(
    settings: dict[str, ResolvedValue],
    *,
    port_name: str | None = None,
    lease: DeviceLease | None = None,
) -> tuple[Path, int]:
    """Report verified support (0), a capability skip (2), or a failed probe (1)."""
    started_at = datetime.now(UTC)
    verify_attestation_prerequisites(settings)
    reports_root = _required_path(settings, "reports_dir")

    operation = _Operation()
    attestation = None
    probe = None
    with (
        operation.capture(),
        open_direct_session(
            settings,
            port_name=port_name,
            lease=lease,
            purpose="read-only notification observation query",
            operation=operation,
        ) as (selected, session),
    ):
        attestation = _read_attestation(session)
        probe = probe_notification(session, attestation, expected_board=_expected_board(selected))

    outcome, code = "failure", 1
    result_error = None
    if probe is not None:
        if probe.status == "supported":
            outcome, code = "pass", 0
        elif probe.status == "unsupported":
            outcome, code = "capability_skip", 2
        else:
            result_error = HostCliError(
                f"notification {probe.status} result={probe.result}: {probe.detail}"
            )
    if operation.failure is not None:
        outcome, code = "failure", 1
    diagnostics = operation.diagnostics()
    result = (
        asdict(probe)
        if probe is not None
        else {"status": "probe-error", "snapshot": None, "result": None}
    )
    detail = (
        "; ".join(str(item) for item in (result.get("detail"), diagnostics["detail"]) if item)
        or None
    )

    document: dict[str, object] = {
        "schema_version": 1,
        "operation": "read-only-notification-observation",
        "transport": "nrftest-fixture-direct-btp",
        "started_at_utc": started_at.isoformat(),
        "finished_at_utc": datetime.now(UTC).isoformat(),
        "attestation": attestation.as_document() if attestation is not None else None,
        "capability": NOTIFICATION_OBSERVATION_CAPABILITY,
        "outcome": outcome,
        **diagnostics,
        **result,
        "detail": detail,
    }
    report = operation.report(
        reports_root, "fixture-notification-observation", document, result_error=result_error
    )
    summary = {"outcome": outcome, "status": result["status"], "report": str(report)}
    if code == 1:
        summary.update(
            detail=detail, result=result["result"], cleanup_errors=diagnostics["cleanup_errors"]
        )
        print(
            f"notification observation failed: {detail or result['status']}; report: {report}",
            file=sys.stderr,
        )
    print(json.dumps(summary, sort_keys=True))
    return report, code


def _doctor_document(identity: SerialIdentity, result: DoctorResult) -> dict[str, object]:
    return {
        "identity": identity_document(identity),
        "profile_id": result.profile_id,
        "supported_services_mask": f"0x{result.supported_services:x}",
        "supported_command_masks": {
            f"0x{service:02x}": f"0x{mask:x}" for service, mask in result.supported_commands.items()
        },
        "controller_info_hex": result.controller_info.hex(),
        "role_handles": dict(result.role_handles),
    }


def run_doctor(
    settings: dict[str, ResolvedValue],
    *,
    profile_path: Path = DEFAULT_PROFILE,
    port_name: str | None = None,
) -> Path:
    started_at = datetime.now(UTC)
    reports_root = _required_path(settings, "reports_dir")
    try:
        source = JsonSource(profile_path, profile_path.read_bytes())
        profile = source.document()
    except (OSError, FirmwareImageError) as error:
        raise ProfileError(f"unable to read profile {profile_path}: {error}") from error
    profile_schema = PeripheralProfile.from_document(profile)
    profile_plan = parse_profile(profile)

    operation = _Operation()
    result = None
    with (
        operation.capture(),
        open_direct_session(
            settings, port_name=port_name, purpose="nrftest host doctor", operation=operation
        ) as (selected, session),
    ):
        operation.identity = selected
        result = NrfDoctor(session).run(profile_plan)

    identity = operation.identity
    failure = operation.failure
    outcome = "pass" if failure is None else "failure"

    document: dict[str, object] = {
        "schema_version": 1,
        "started_at_utc": started_at.isoformat(),
        "finished_at_utc": datetime.now(UTC).isoformat(),
        "outcome": outcome,
        **operation.diagnostics(),
        "transport": "nrftest-fixture-direct-btp",
        "host": {
            "platform": sys.platform,
            "platform_detail": platform.platform(),
            "python": platform.python_version(),
        },
        "profile": {
            "path": str(profile_path),
            "profile_id": profile_schema.profile_id,
            "source_sha256": hashlib.sha256(source.content).hexdigest(),
            "semantic_signature": profile_schema.semantic_signature(),
        },
        "doctor": (
            _doctor_document(identity, result)
            if identity is not None and result is not None
            else None
        ),
    }
    report = operation.report(reports_root, "host-doctor", document)
    if failure is not None:
        raise HostCliError(
            f"nrftest Host doctor failed: {document['detail']}; report: {report}"
        ) from failure

    assert identity is not None
    assert result is not None
    print(
        "NRFTEST_HOST_DOCTOR "
        + json.dumps(
            {
                "outcome": outcome,
                "platform": sys.platform,
                "port": identity.port,
                "device_serial": identity.serial_number,
                "profile_id": profile_schema.profile_id,
                "role_handles": dict(result.role_handles),
                "cleanup_classification": document["cleanup_classification"],
                "report": str(report),
            },
            sort_keys=True,
        )
    )
    return report


class HostArguments(argparse.Namespace):
    command: str = ""
    config: str | None = None
    port: str | None = None
    profile: Path = DEFAULT_PROFILE
    output: Path | None = None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Control the nrftest Peripheral fixture")
    subparsers = parser.add_subparsers(dest="command", required=True)
    clean = subparsers.add_parser(
        "clean-profile",
        help="remove matching dynamic Profile services without provisioning",
    )
    _ = clean.add_argument("--config", help="path to the machine-local TOML configuration")
    _ = clean.add_argument("--port", help="exact application serial port override")
    _ = clean.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    attestation = subparsers.add_parser(
        "attestation",
        help="capture installed image identity without flashing or starting RF",
    )
    _ = attestation.add_argument("--config", help="path to the machine-local TOML configuration")
    _ = attestation.add_argument("--port", help="exact application serial port override")
    _ = attestation.add_argument("--output", type=Path, required=True)
    observation = subparsers.add_parser(
        "notification-observation",
        help="verify installed notification observation via GET_LIMITS and read-only QUERY 0x23",
    )
    _ = observation.add_argument("--config", help="path to the machine-local TOML configuration")
    _ = observation.add_argument("--port", help="exact application serial port override")
    doctor = subparsers.add_parser(
        "doctor",
        help="verify Host environment, BTP capabilities, and the resident Profile",
    )
    _ = doctor.add_argument("--config", help="path to the machine-local TOML configuration")
    _ = doctor.add_argument("--port", help="exact application serial port override")
    _ = doctor.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    return parser


def main() -> int:
    arguments = HostArguments()
    _ = _parser().parse_args(namespace=arguments)
    try:
        if arguments.command == "clean-profile":
            _ = remove_dynamic_profile(
                resolve_current_settings(config_path=arguments.config),
                profile_path=arguments.profile,
                port_name=arguments.port,
            )
            return 0
        if arguments.command == "attestation":
            assert arguments.output is not None
            _ = run_attestation(
                resolve_current_settings(config_path=arguments.config),
                output_path=arguments.output,
                port_name=arguments.port,
            )
            return 0
        if arguments.command == "notification-observation":
            _, code = run_notification_observation(
                resolve_current_settings(config_path=arguments.config), port_name=arguments.port
            )
            return code
        if arguments.command == "doctor":
            _ = run_doctor(
                resolve_current_settings(config_path=arguments.config),
                profile_path=arguments.profile,
                port_name=arguments.port,
            )
            return 0
        raise HostCliError(f"unsupported command: {arguments.command}")
    except (
        BtpCommandError,
        BtpTransportError,
        ConfigError,
        FixtureAttestationWireError,
        HostCliError,
        ProfileError,
        ResourceLeaseError,
        SerialPortError,
        TelemetryError,
    ) as error:
        print(f"nrftest Host error: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
