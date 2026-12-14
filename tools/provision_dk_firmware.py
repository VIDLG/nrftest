from __future__ import annotations

import argparse
import hashlib
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import cast

from serial.tools import list_ports

from host.nrftest.cli import run_attestation, verify_attestation_prerequisites
from host.nrftest.serial_port import (
    SerialIdentity,
    SerialPort,
    require_same_port,
    select_application_port,
)
from host.nrftest.telemetry import TelemetryError, write_json_report
from host.nrftest_fixture.fixture_attestation import (
    FixtureAttestationError,
    InstalledImageAttestation,
    parse_attestation,
    require_nonzero_sha256,
    verify_reviewed_attestation,
)
from host.nrftest_fixture.fixture_contract import FixtureContractError
from host.nrftest_fixture.image_identity import (
    FirmwareImageError,
    validate_multifunction_fixture_identity,
)
from host.nrftest_fixture.resource_lease import (
    DeviceLease,
    ResourceLeaseError,
    canonical_identity,
    owned_lease,
    resource_from_usb,
    usb_identity,
)
from tools.build_firmware import (
    NRF52840DK_TARGET,
    FirmwareBuildError,
    validate_locked_source_manifest,
)
from tools.config import ConfigError, ResolvedValue, resolve_current_settings
from tools.firmware_image import JsonSource
from tools.flash_dk_firmware import (
    DkAttempt,
    DkFirmwareSnapshot,
    DkFlashError,
    _read_stable_bytes,
    flash_dk_firmware,
    snapshot_dk_firmware,
)


class ProvisionError(RuntimeError):
    """Raised when explicit DK provisioning cannot prove the installed image."""


ATTESTATION_KEYS = frozenset(
    {
        "schema_version",
        "image_id",
        "image_version",
        "image_sha256",
        "board",
        "profile_id",
        "service_uuid",
        "local_name",
        "capabilities",
    }
)


def _required_path(settings: dict[str, ResolvedValue], name: str) -> Path:
    value = settings[name].value
    if value is None:
        raise ProvisionError(f"{name} is not configured")
    return Path(value)


def _load_object_snapshot(path: Path, description: str) -> tuple[dict[str, object], str]:
    try:
        content = _read_stable_bytes(path)
        value = JsonSource(path, content).document()
    except (DkFlashError, OSError, FirmwareImageError) as error:
        raise ProvisionError(f"unable to read {description} {path}: {error}") from error
    if not isinstance(value, dict):
        raise ProvisionError(f"{description} must be a JSON object")
    return cast(dict[str, object], value), hashlib.sha256(content).hexdigest()


def _load_object(path: Path, description: str) -> dict[str, object]:
    return _load_object_snapshot(path, description)[0]


def _canonical_sha256(value: object, description: str) -> str:
    try:
        return require_nonzero_sha256(value, description)
    except FirmwareImageError as error:
        raise ProvisionError(str(error)) from error


def _validate_capabilities(identity: dict[str, object]) -> None:
    values = identity.get("capabilities")
    if not isinstance(values, list):
        raise ProvisionError("fixture capabilities must be arrays")
    if any(not isinstance(value, str) for value in cast(list[object], values)):
        raise ProvisionError("fixture capabilities must contain only strings")


def _validate_identity(value: object, description: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise ProvisionError(f"{description} keys are not canonical")
    identity = cast(dict[str, object], value)
    if frozenset(identity) != ATTESTATION_KEYS:
        raise ProvisionError(f"{description} keys are not canonical")
    if type(identity["schema_version"]) is not int or identity["schema_version"] != 1:
        raise ProvisionError(f"{description} schema_version must be 1")
    for field in sorted(ATTESTATION_KEYS - {"schema_version", "capabilities"}):
        if not isinstance(identity[field], str) or not identity[field]:
            raise ProvisionError(f"{description} {field} must be a nonempty string")
    _ = _canonical_sha256(identity["image_sha256"], f"{description} image_sha256")
    _validate_capabilities(identity)
    if (
        re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", cast(str, identity["service_uuid"])
        )
        is None
    ):
        raise ProvisionError(f"{description} service_uuid is not canonical")
    return identity


def _assert_identity_matches(
    expected: dict[str, object],
    actual: dict[str, object],
) -> None:
    for identity in (expected, actual):
        try:
            validate_multifunction_fixture_identity(identity)
            verify_reviewed_attestation(
                parse_attestation({key: identity[key] for key in ATTESTATION_KEYS})
            )
        except (FirmwareImageError, FixtureContractError, FixtureAttestationError) as error:
            raise ProvisionError(str(error)) from error
    for field in sorted(ATTESTATION_KEYS - {"schema_version"}):
        if expected.get(field) != actual.get(field):
            raise ProvisionError(
                f"installed fixture mismatch for {field}: "
                + f"expected {expected.get(field)!r}, got {actual.get(field)!r}"
            )


def _validate_contract(contract: dict[str, object]) -> dict[str, object]:
    if set(contract) != ATTESTATION_KEYS | {"fixture_role"}:
        raise ProvisionError("fixture contract keys are not canonical")
    if contract["fixture_role"] != "multifunction-rf":
        raise ProvisionError("fixture_role must be multifunction-rf (forward-only v2)")
    _validate_identity(
        {key: value for key, value in contract.items() if key != "fixture_role"}, "fixture contract"
    )
    return contract


def assert_attestation_matches_contract(contract_path: Path, attestation_path: Path) -> None:
    """Require exact image identity and every capability declared by the contract."""
    contract = _validate_contract(_load_object(contract_path, "fixture contract"))
    attestation = _validate_identity(
        _load_object(attestation_path, "installed attestation"), "installed attestation"
    )
    _assert_identity_matches(contract, attestation)


def _preflight(
    snapshot: DkFirmwareSnapshot,
    contract_path: Path,
    evidence: dict[str, object],
) -> dict[str, object]:
    snapshot.verify(snapshot.hex_sha256)
    manifest = snapshot.manifest
    evidence.update(
        {
            "manifest": str(snapshot.original_manifest_path),
            "manifest_sha256": snapshot.manifest_sha256,
            "confirmed_hex_sha256": snapshot.hex_sha256,
            "hex": str(snapshot.original_hex_path),
            "manifest_inputs": manifest.get("inputs"),
            "manifest_zephyr_source": manifest.get("zephyr"),
        }
    )
    try:
        validate_locked_source_manifest(manifest)
    except FirmwareBuildError as error:
        raise ProvisionError(str(error)) from error
    attestation = manifest.get("attestation")
    if not isinstance(attestation, dict):
        raise ProvisionError("build manifest must contain an attested installed_identity")
    attestation = cast(dict[str, object], attestation)
    normalized_sha256 = _canonical_sha256(
        attestation.get("normalized_image_sha256"), "manifest normalized_image_sha256"
    )
    expected = _validate_identity(
        attestation.get("installed_identity"), "manifest installed_identity"
    )
    if expected["image_sha256"] != normalized_sha256:
        raise ProvisionError(
            "manifest installed_identity image_sha256 disagrees with normalized hash"
        )
    if expected["board"] != NRF52840DK_TARGET.board:
        raise ProvisionError("manifest installed_identity board is not the DK board")
    evidence.update(
        {
            "normalized_image_sha256": normalized_sha256,
            "expected_identity": expected,
            "attestation_inputs": {
                key: attestation[key]
                for key in (
                    "profile_path",
                    "profile_sha256",
                    "generated_config_path",
                    "generated_config_sha256",
                )
                if key in attestation
            },
        }
    )
    contract, contract_sha256 = _load_object_snapshot(contract_path, "fixture contract")
    _validate_contract(contract)
    evidence.update({"contract_sha256": contract_sha256, "contract_snapshot": contract})
    _assert_identity_matches(contract, expected)
    return expected


def _provision_serial(settings: dict[str, ResolvedValue]) -> str:
    identities: list[str] = []
    for name in ("debugger_serial", "device_serial"):
        setting = settings.get(name)
        value = setting.value if setting is not None else None
        if value is None:
            raise ProvisionError(f"{name} is not configured")
        try:
            identities.append(canonical_identity("jlink", value))
        except ResourceLeaseError as error:
            raise ProvisionError(f"invalid {name}: {error}") from error
    if identities[0] != identities[1]:
        raise ProvisionError(
            "device_serial and debugger_serial must identify the same canonical DK"
        )
    return identities[0].split(":", 1)[1]


def _select_dk_port(
    settings: dict[str, ResolvedValue], serial: str, lease: DeviceLease
) -> SerialIdentity:
    """Disambiguate VCOMs by the physical lease, retaining the USB serial spelling."""
    lease.require("jlink", serial)
    port_setting = settings.get("device_port")
    port_name = port_setting.value if port_setting is not None else None
    ports = list(list_ports.comports())
    if port_name is None:
        candidates: list[SerialPort] = []
        for port in ports:
            try:
                identity = usb_identity(port.vid, port.pid, port.serial_number)
            except ResourceLeaseError:
                continue
            if identity == lease.identity:
                candidates.append(port)
        port_name = select_application_port(ports=candidates).port
    selected = select_application_port(port_name=port_name, ports=ports)
    try:
        lease.require(*resource_from_usb(selected.vid, selected.pid, selected.serial_number))
    except ResourceLeaseError as error:
        raise ProvisionError(
            f"port {selected.port!r} is not bound to the active DK lease {lease.identity}"
        ) from error
    return selected


def _preflight_output(path: Path) -> None:
    if path.exists() or path.is_symlink():
        raise ProvisionError(f"attestation output already exists or is linked: {path}")
    if any(parent.is_symlink() for parent in path.absolute().parents):
        raise ProvisionError(f"attestation output directory is linked: {path.parent}")
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        # Exercise creation and removal without publishing an empty installed proof.
        with NamedTemporaryFile(dir=path.parent, prefix=".nrftest-attestation-"):
            pass
    except OSError as error:
        raise ProvisionError(f"unable to prepare attestation output {path}: {error}") from error


def _attest_dk(
    settings: dict[str, ResolvedValue],
    *,
    output_path: Path,
    selected: SerialIdentity,
    lease: DeviceLease,
) -> InstalledImageAttestation:
    result = run_attestation(
        settings,
        output_path=output_path,
        port_name=selected.port,
        lease=lease,
        expected_port=selected,
    )
    return result.attestation


def provision_dk(
    settings: dict[str, ResolvedValue],
    *,
    confirmed_sha256: str,
    contract_path: Path,
    attestation_path: Path,
    manifest_path: Path | None = None,
    recover_debugger: str | None = None,
) -> Path:
    """Flash explicitly, then prove the installed image through BTP attestation."""
    started_at = datetime.now(UTC)
    reports_root = _required_path(settings, "reports_dir")

    confirmed_sha256 = confirmed_sha256.strip().casefold()
    recovery: dict[str, object] | None = None
    if recover_debugger is not None:
        recovery = {
            "authorization_serial": recover_debugger,
            "debugger_serial_readback": None,
            "unsecure_prompts": [],
            "uicr_readback": None,
            "phase": "authorization",
            "eraseall_proven": False,
            "primary_detail": None,
            "cleanup_detail": None,
        }
    evidence: dict[str, object] = {
        "confirmed_hex_sha256": confirmed_sha256,
        "recovery": recovery,
    }
    attempt = DkAttempt("authorization")
    with attempt.run():
        serial = _provision_serial(settings)
        if recover_debugger is not None and recover_debugger != serial:
            raise ProvisionError(
                "recovery authorization must exactly match configured DK debugger serial "
                + f"{serial}"
            )
        attempt.phase = "lease"
        lease = attempt.enter(owned_lease("jlink", serial, purpose="provision"), "lease_release")
        evidence["device_identity"] = lease.identity
        attempt.phase = "snapshot"
        snapshot = attempt.enter(
            snapshot_dk_firmware(settings, confirmed_sha256, manifest_path=manifest_path),
            "snapshot_cleanup",
        )
        attempt.phase = "preflight"
        expected = _preflight(snapshot, contract_path, evidence)
        _preflight_output(attestation_path)
        _ = verify_attestation_prerequisites(settings)
        selected = _select_dk_port(settings, serial, lease)
        attempt.phase = "flash"
        if recovery is not None:
            recovery["phase"] = attempt.phase
        recovery_options = (
            {"recover_debugger": recover_debugger, "recovery_evidence": recovery}
            if recover_debugger is not None
            else {}
        )
        flash_dk_firmware(
            settings,
            confirmed_sha256,
            lease=lease,
            snapshot=snapshot,
            manifest_path=manifest_path,
            **recovery_options,
        )
        attempt.phase = "attestation"
        require_same_port(selected, _select_dk_port(settings, serial, lease), lease)
        attestation = _attest_dk(
            settings, output_path=attestation_path, selected=selected, lease=lease
        )
        # The output name is public. Only this lease's actual BTP reply can prove the flash.
        installed = _validate_identity(attestation.as_document(), "installed attestation")
        evidence["installed_identity"] = installed
        attempt.phase = "contract_verify"
        _assert_identity_matches(expected, installed)
        require_same_port(selected, _select_dk_port(settings, serial, lease), lease)

    error = attempt.error
    detail = attempt.detail
    if error is not None and not isinstance(error, BaseExceptionGroup):
        detail = f"{type(error).__name__}: {detail}"
    if recovery is not None and error is not None:
        if attempt.phase != "flash":
            recovery["phase"] = attempt.phase
        recovery.update(
            primary_detail=attempt.primary_detail, cleanup_detail=attempt.cleanup_detail
        )

    with attempt.reporting():
        report = write_json_report(
            reports_root,
            "firmware-provision-dk",
            {
                "schema_version": 1,
                "started_at_utc": started_at.isoformat(),
                "finished_at_utc": datetime.now(UTC).isoformat(),
                "outcome": "passed" if error is None else "failure",
                "detail": detail,
                "phase": attempt.phase,
                "primary_detail": attempt.primary_detail,
                "cleanup_detail": attempt.cleanup_detail,
                "proof": "post-flash installed-image attestation" if error is None else None,
                "contract": str(contract_path),
                "attestation": str(attestation_path),
                **evidence,
            },
        )
    if error is not None:
        attempt.propagate_interruption()
        message = f"DK provisioning failed closed: {detail}; report: {report}"
        raise ProvisionError(message) from error
    print(f"DK provisioning passed; report: {report}")
    return report


class ProvisionArguments(argparse.Namespace):
    config: str | None = None
    confirm_sha256: str = ""
    contract: Path | None = None
    attestation: Path | None = None
    manifest: Path | None = None
    recover_debugger: str | None = None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Explicitly flash a DK and prove the installed image by BTP attestation"
    )
    _ = parser.add_argument("--config", help="path to machine-local TOML configuration")
    _ = parser.add_argument("--confirm-sha256", required=True)
    _ = parser.add_argument(
        "--manifest", type=Path, required=True, help="exact build manifest for the selected image"
    )
    _ = parser.add_argument("--contract", type=Path, required=True)
    _ = parser.add_argument("--attestation", type=Path, required=True)
    _ = parser.add_argument(
        "--recover-debugger",
        help=(
            "authorize at most one destructive J-Link unsecure request for this exact "
            "canonical debugger serial, then flash and verify UICR APPROTECT before release"
        ),
    )
    return parser


def main() -> int:
    arguments = ProvisionArguments()
    _ = _parser().parse_args(namespace=arguments)
    try:
        assert arguments.contract is not None
        assert arguments.attestation is not None
        assert arguments.manifest is not None
        _ = provision_dk(
            resolve_current_settings(config_path=arguments.config),
            confirmed_sha256=arguments.confirm_sha256,
            contract_path=arguments.contract,
            attestation_path=arguments.attestation,
            manifest_path=arguments.manifest,
            **(
                {"recover_debugger": arguments.recover_debugger}
                if arguments.recover_debugger is not None
                else {}
            ),
        )
    except (ConfigError, DkFlashError, ProvisionError, TelemetryError) as error:
        print(f"DK provisioning error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
