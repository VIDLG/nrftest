from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import UTC, datetime
from pathlib import Path
from typing import cast

from serial.tools import list_ports

from host.nrftest.autopts_adapter import SerialPort, select_application_port
from host.nrftest.cli import run_attestation
from host.nrftest.resource_lease import DeviceLease, ResourceLeaseError, canonical_identity
from host.nrftest.telemetry import TelemetryError, write_json_report
from tools.blehub_fixture_policy import validate_blehub_fixture_identity
from tools.build_firmware import (
    NRF52840DK_TARGET,
    FirmwareBuildError,
    validate_locked_source_manifest,
)
from tools.config import ConfigError, ResolvedValue, resolve_current_settings
from tools.firmware_image import (
    FirmwareImageError,
    validate_attestation_envelope,
)
from tools.flash_dk_firmware import (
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
        value = cast(object, json.loads(content.decode("utf-8")))
    except (DkFlashError, OSError, UnicodeError, json.JSONDecodeError) as error:
        raise ProvisionError(f"unable to read {description} {path}: {error}") from error
    if not isinstance(value, dict):
        raise ProvisionError(f"{description} must be a JSON object")
    return cast(dict[str, object], value), hashlib.sha256(content).hexdigest()


def _load_object(path: Path, description: str) -> dict[str, object]:
    return _load_object_snapshot(path, description)[0]


def _canonical_sha256(value: object, description: str) -> str:
    if (
        not isinstance(value, str)
        or re.fullmatch(r"[0-9a-f]{64}", value) is None
        or value == "0" * 64
    ):
        raise ProvisionError(f"{description} is not canonical or is a zero-digest build probe")
    return value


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
            validate_blehub_fixture_identity(identity)
            validate_attestation_envelope(identity)
        except FirmwareImageError as error:
            raise ProvisionError(str(error)) from error
    for field in sorted(ATTESTATION_KEYS - {"schema_version", "capabilities"}):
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


def _attest_dk(
    settings: dict[str, ResolvedValue], *, output_path: Path, serial: str, lease: DeviceLease
) -> None:
    """Select the leased physical DK despite USB/J-Link leading-zero differences."""
    lease.require("jlink", serial)
    candidates: list[SerialPort] = []
    for port in list_ports.comports():
        if (port.vid, port.pid) != (0x1366, 0x1061) or port.serial_number is None:
            continue
        try:
            identity = canonical_identity("jlink", port.serial_number)
        except ResourceLeaseError:
            continue
        if identity == lease.identity:
            candidates.append(port)
    port_setting = settings.get("device_port")
    selected = select_application_port(
        port_name=port_setting.value if port_setting is not None else None,
        ports=candidates,
    )
    # The transport's literal serial check must use the enumerated spelling;
    # the borrowed lease still enforces canonical physical identity at open.
    attestation_settings = {
        **settings,
        "device_serial": ResolvedValue(selected.serial_number, "leased DK USB enumeration"),
    }
    lease.require("jlink", serial)
    _ = run_attestation(
        attestation_settings, output_path=output_path, port_name=selected.port, lease=lease
    )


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
    outcome = "failure"
    detail: str | None = None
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
    phase = "authorization"
    try:
        serial = _provision_serial(settings)
        if recover_debugger is not None and recover_debugger != serial:
            raise ProvisionError(
                "recovery authorization must exactly match configured DK debugger serial "
                + f"{serial}"
            )
        phase = "lease"
        with DeviceLease("jlink", serial, purpose="provision") as lease:
            evidence["device_identity"] = lease.identity
            phase = "snapshot"
            with snapshot_dk_firmware(
                settings, confirmed_sha256, manifest_path=manifest_path
            ) as snapshot:
                phase = "preflight"
                expected = _preflight(snapshot, contract_path, evidence)
                if attestation_path.exists() or attestation_path.is_symlink():
                    raise ProvisionError(
                        f"attestation output already exists or is linked: {attestation_path}"
                    )
                lease.require("jlink", serial)
                phase = "flash"
                if recovery is not None:
                    recovery["phase"] = phase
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
                phase = "attestation"
                lease.require("jlink", serial)
                _attest_dk(settings, output_path=attestation_path, serial=serial, lease=lease)
                installed = _validate_identity(
                    _load_object(attestation_path, "installed attestation"), "installed attestation"
                )
                evidence["installed_identity"] = installed
                phase = "contract_verify"
                _assert_identity_matches(expected, installed)
                outcome = "passed"
                phase = "complete"
    except Exception as error:
        detail = f"{type(error).__name__}: {error}"
        if recovery is not None and recovery.get("primary_detail") is None:
            if recovery.get("cleanup_detail") is None:
                recovery["primary_detail"] = detail
            if phase != "flash":
                recovery["phase"] = phase

    report = write_json_report(
        reports_root,
        "firmware-provision-dk",
        {
            "schema_version": 1,
            "started_at_utc": started_at.isoformat(),
            "finished_at_utc": datetime.now(UTC).isoformat(),
            "outcome": outcome,
            "detail": detail,
            "phase": phase,
            "primary_detail": (
                recovery.get("primary_detail")
                if phase == "flash" and recovery is not None
                else detail
            ),
            "cleanup_detail": recovery.get("cleanup_detail") if recovery is not None else None,
            "proof": "post-flash installed-image attestation",
            "contract": str(contract_path),
            "attestation": str(attestation_path),
            **evidence,
        },
    )
    if outcome != "passed":
        raise ProvisionError(f"DK provisioning failed closed: {detail}; report: {report}")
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
