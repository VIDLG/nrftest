from __future__ import annotations

import argparse
import hashlib
import os
import re
import stat
import sys
from collections.abc import Callable, Generator, Mapping
from contextlib import AbstractContextManager, ExitStack, closing, contextmanager
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast
from uuid import uuid4

from host.nrftest.cli import HostCliError
from host.nrftest.target_reset import PyLinkFirmwareProgrammer, TargetResetError
from host.nrftest.telemetry import TelemetryError, write_json_report
from host.nrftest_fixture.resource_lease import (
    DeviceLease,
    ResourceLeaseError,
    canonical_identity,
    owned_lease,
)
from tools.build_firmware import (
    NRF52840DK_TARGET,
    FirmwareBuildError,
    validate_attested_hex_snapshot,
)
from tools.config import ConfigError, ResolvedValue, resolve_current_settings
from tools.firmware_image import FirmwareImageError, JsonSource


class DkFlashError(RuntimeError):
    """Raised when a validated DK image cannot be flashed safely."""

    def __init__(self, message: str, *, attempt: DkAttempt | None = None) -> None:
        super().__init__(message)
        self.attempt = attempt


class DkAttempt:
    """Keep the operation failure and each owned resource's cleanup failure distinct."""

    def __init__(self, phase: str) -> None:
        self.phase = phase
        self.error: BaseException | None = None
        self._failures: list[BaseException] = []
        self.primary_detail: str | None = None
        self._cleanup_details: list[str] = []
        self._resources = ExitStack()

    @property
    def cleanup_detail(self) -> str | None:
        return "; ".join(self._cleanup_details) or None

    @property
    def detail(self) -> str | None:
        if isinstance(self.error, BaseExceptionGroup):
            return "; ".join(item for item in (self.primary_detail, self.cleanup_detail) if item)
        return str(self.error) if self.error is not None else None

    def _record_details(self, error: BaseException) -> None:
        if isinstance(error, HostCliError) and error.__cause__ is not None:
            self._record_details(error.__cause__)
            return
        if isinstance(error, DkFlashError) and error.attempt is not None:
            self.primary_detail = error.attempt.primary_detail
            self._cleanup_details.extend(error.attempt._cleanup_details)
            return
        # Owners annotate individual cleanup failures before grouping them with the primary.
        for note in getattr(error, "__notes__", ()):
            if note.startswith("cleanup: "):
                self._cleanup_details.append(f"{note}: {type(error).__name__}: {error}")
                return
        if isinstance(error, BaseExceptionGroup):
            for item in error.exceptions:
                self._record_details(item)
            return
        detail = f"{type(error).__name__}: {error}"
        self.primary_detail = "; ".join(item for item in (self.primary_detail, detail) if item)

    def propagate_interruption(self) -> None:
        """After local reporting, propagate interruptions with all independent failures."""
        if any(not isinstance(error, Exception) for error in self._failures):
            if len(self._failures) == 1:
                raise self._failures[0]
            raise BaseExceptionGroup("DK operation interrupted", self._failures) from None

    @contextmanager
    def reporting(self) -> Generator[None]:
        try:
            yield
        except BaseException as error:
            if self._failures:
                raise BaseExceptionGroup(
                    "DK operation and reporting failed", [*self._failures, error]
                ) from None
            raise

    @contextmanager
    def run(self) -> Generator[None]:
        with self._resources:
            try:
                yield
            except BaseException as error:  # noqa: BLE001 - rethrow interruptions after release
                self.error = error
                self._failures.append(error)
                self._record_details(error)
        if self.error is None:
            self.phase = "complete"

    def enter[T](self, manager: AbstractContextManager[T], cleanup_phase: str) -> T:
        # run() captures the body error first. Each guard then sees only the exit
        # of the resource immediately above it, even if several exits fail.
        self._resources.enter_context(self._cleanup(cleanup_phase))
        return self._resources.enter_context(manager)

    @contextmanager
    def _cleanup(self, phase: str) -> Generator[None]:
        try:
            yield
        except BaseException as error:  # noqa: BLE001 - collect all independent close failures
            error.add_note(f"cleanup: {phase}")
            self._failures.append(error)
            if self.error is None:
                self.error = error
                self.phase = phase
            self._cleanup_details.append(f"{type(error).__name__}: {error}")


def _required_path(settings: Mapping[str, ResolvedValue], name: str) -> Path:
    value = settings[name].value
    if value is None:
        raise DkFlashError(
            f"{name} is not configured; set it in nrftest.local.toml or its NRFTEST_* variable"
        )
    return Path(value)


def _debugger_serial(settings: Mapping[str, ResolvedValue]) -> int:
    setting = settings.get("debugger_serial")
    value = setting.value if setting is not None else None
    if value is None:
        raise DkFlashError(
            "debugger_serial is not configured; set [device].debugger_serial explicitly"
        )
    try:
        identity = canonical_identity("jlink", value)
    except ResourceLeaseError as error:
        raise DkFlashError(str(error)) from error
    return int(identity.split(":", 1)[1])


def _read_stable_bytes(path: Path) -> bytes:
    """Read a stable regular file, without following its final symlink component.

    Platforms without O_NOFOLLOW use before/open/after identity checks instead.
    This detects cooperative replacement, not malicious same-UID filesystem edits.
    """

    def signature(value: os.stat_result) -> tuple[int, ...]:
        return (
            value.st_dev,
            value.st_ino,
            value.st_mode,
            value.st_size,
            value.st_mtime_ns,
            value.st_ctime_ns,
        )

    try:
        before = path.lstat()
        if not stat.S_ISREG(before.st_mode):
            raise DkFlashError(f"artifact is missing, linked, or not a regular file: {path}")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        # A regular file swapped for a FIFO must not block before fstat can reject it.
        flags |= getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0)
        descriptor = os.open(path, flags)
        with os.fdopen(descriptor, "rb") as source:
            opened = os.fstat(source.fileno())
            if not stat.S_ISREG(opened.st_mode) or signature(opened) != signature(before):
                raise DkFlashError(f"artifact changed during snapshot: {path}")
            content = source.read()
            finished = os.fstat(source.fileno())
        after = path.lstat()
    except OSError as error:
        raise DkFlashError(f"unable to read artifact {path}: {error}") from error

    if len(content) != before.st_size or any(
        signature(value) != signature(before) for value in (finished, after)
    ):
        raise DkFlashError(f"artifact changed during snapshot: {path}")
    return content


def _manifest_object(path: Path, content: bytes) -> dict[str, object]:
    try:
        value = JsonSource(path, content).document()
    except FirmwareImageError as error:
        raise DkFlashError(f"unable to read build manifest: {error}") from error
    if not isinstance(value, dict):
        raise DkFlashError("build manifest must be a JSON object")
    return cast(dict[str, object], value)


def _validated_hex_sha256(manifest: dict[str, object], confirmed_sha256: str) -> str:
    target = NRF52840DK_TARGET
    if type(manifest.get("schema_version")) is not int or manifest.get("schema_version") != 1:
        raise DkFlashError("build manifest schema_version must be 1")
    if manifest.get("target") != target.name or manifest.get("board") != target.board:
        raise DkFlashError(
            f"build manifest is not for target {target.name} ({target.board}); rebuild with "
            + "pixi run just firmware-build-dk"
        )
    artifacts_value = manifest.get("artifacts")
    if not isinstance(artifacts_value, list):
        raise DkFlashError("build manifest artifacts must be an array")
    artifacts = [
        cast(dict[str, object], candidate)
        for candidate in cast(list[object], artifacts_value)
        if isinstance(candidate, dict)
        and cast(dict[str, object], candidate).get("path") == "zephyr/zephyr.hex"
    ]
    if len(artifacts) != 1:
        raise DkFlashError("build manifest must contain exactly one validated Zephyr HEX")
    expected_sha256 = artifacts[0].get("sha256")
    if (
        not isinstance(expected_sha256, str)
        or re.fullmatch(r"[0-9a-f]{64}", expected_sha256) is None
    ):
        raise DkFlashError("build manifest HEX SHA-256 must be canonical lowercase hex")
    if confirmed_sha256.strip().casefold() != expected_sha256:
        raise DkFlashError(f"HEX confirmation mismatch: expected exact SHA-256 {expected_sha256}")
    return expected_sha256


@dataclass(frozen=True, slots=True)
class DkFirmwareSnapshot:
    """Attempt-owned bytes and paths; only valid inside snapshot_dk_firmware's context.

    Protects consumption from cooperative rebuilds, not malicious same-UID tampering.
    Manifest access returns a fresh object so consumers cannot change the bound identity.
    """

    original_hex_path: Path
    original_manifest_path: Path
    hex_path: Path
    manifest_path: Path
    hex_sha256: str
    manifest_sha256: str
    _manifest_bytes: bytes

    def __post_init__(self) -> None:
        # Parse the private HEX once. Later integrity checks bind the same bytes by SHA-256.
        manifest = self.manifest
        hex_bytes = self._verified_bytes(manifest, self.hex_sha256)
        attestation = manifest.get("attestation")
        if attestation is None:
            return
        if not isinstance(attestation, dict):
            raise DkFlashError("build manifest attestation must be an object")
        digest = attestation.get("normalized_image_sha256")
        if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
            raise DkFlashError("manifest normalized_image_sha256 must be canonical lowercase hex")
        try:
            validate_attested_hex_snapshot(hex_bytes, digest)
        except FirmwareBuildError as error:
            raise DkFlashError(f"invalid attested DK HEX: {error}") from error

    @property
    def manifest(self) -> dict[str, object]:
        return _manifest_object(self.original_manifest_path, self._manifest_bytes)

    def verify(self, confirmed_sha256: str) -> None:
        self._verified_bytes(self.manifest, confirmed_sha256)

    def _verified_bytes(self, manifest: dict[str, object], confirmed_sha256: str) -> bytes:
        expected = _validated_hex_sha256(manifest, confirmed_sha256)
        if expected != self.hex_sha256:
            raise DkFlashError("snapshot HEX identity changed")
        if hashlib.sha256(self._manifest_bytes).hexdigest() != self.manifest_sha256:
            raise DkFlashError("snapshot manifest identity changed")
        if _read_stable_bytes(self.manifest_path) != self._manifest_bytes:
            raise DkFlashError("snapshot manifest bytes changed")
        content = _read_stable_bytes(self.hex_path)
        actual = hashlib.sha256(content).hexdigest()
        if actual != expected:
            raise DkFlashError(
                f"firmware HEX changed after validation: expected {expected}, found {actual}"
            )
        return content


def _firmware_paths(
    settings: Mapping[str, ResolvedValue], manifest_path: Path | None
) -> tuple[Path, Path]:
    if manifest_path is None:
        build_root = _required_path(settings, "build_dir") / NRF52840DK_TARGET.output_directory
        manifest_path = build_root / "nrftest-build-manifest.json"
    hex_path = manifest_path.parent / "zephyr" / "zephyr.hex"
    # Check lexical ancestors before resolving: resolving would hide linked directories.
    # Like the stable-file checks, this does not prevent malicious same-UID races.
    for directory in (hex_path.parent.absolute(), *hex_path.parent.absolute().parents):
        if directory.is_symlink():
            raise DkFlashError(f"firmware build directories must not be symlinks: {directory}")
    return manifest_path, hex_path


@contextmanager
def snapshot_dk_firmware(
    settings: Mapping[str, ResolvedValue],
    confirmed_sha256: str,
    *,
    manifest_path: Path | None = None,
) -> Generator[DkFirmwareSnapshot]:
    """Validate exact source bytes and privately stage them before any hardware access."""
    manifest_path, hex_path = _firmware_paths(settings, manifest_path)
    manifest_bytes = _read_stable_bytes(manifest_path)
    manifest = _manifest_object(manifest_path, manifest_bytes)
    digest = _validated_hex_sha256(manifest, confirmed_sha256)
    hex_bytes = _read_stable_bytes(hex_path)
    actual = hashlib.sha256(hex_bytes).hexdigest()
    if actual != digest:
        raise DkFlashError(
            f"firmware HEX changed after validation: expected {digest}, found {actual}"
        )
    with TemporaryDirectory(prefix="nrftest-dk-attempt-") as directory:
        root = Path(directory)
        private_hex = root / "zephyr.hex"
        private_manifest = root / "nrftest-build-manifest.json"
        _ = private_hex.write_bytes(hex_bytes)
        _ = private_manifest.write_bytes(manifest_bytes)
        private_hex.chmod(stat.S_IRUSR)
        private_manifest.chmod(stat.S_IRUSR)
        yield DkFirmwareSnapshot(
            hex_path,
            manifest_path,
            private_hex,
            private_manifest,
            digest,
            hashlib.sha256(manifest_bytes).hexdigest(),
            manifest_bytes,
        )


def _write_report(
    reports_root: Path,
    *,
    started_at: str,
    outcome: str,
    detail: str | None,
    debugger_serial: int,
    snapshot: DkFirmwareSnapshot,
    flashed_bytes: int | None,
    phase: str,
    cleanup_detail: str | None,
    primary_detail: str | None,
    recovery: dict[str, object] | None,
) -> Path:
    finished_at = datetime.now(UTC)
    if outcome == "command-succeeded":
        proof_boundary = (
            "The J-Link programming API and target reset returned successfully for the validated "
            "image. Target halt confirmation and release also returned successfully. "
            "This is API-level evidence only, not installed-image verification. USB CDC/BTP "
            "readiness and Peripheral RF behavior remain separate gates."
        )
    else:
        proof_boundary = (
            "The attempt did not complete successfully. Device state is not established by this "
            "report; missing flashed_bytes does not prove an unchanged target. Installed-image "
            "identity, USB CDC/BTP readiness and Peripheral RF behavior remain unproven."
        )
    return write_json_report(
        reports_root,
        "firmware-flash-dk",
        {
            "schema_version": 1,
            "started_at_utc": started_at,
            "finished_at_utc": finished_at.isoformat(),
            "outcome": outcome,
            "detail": detail,
            "phase": phase,
            "cleanup_detail": cleanup_detail,
            "primary_detail": primary_detail,
            "recovery": recovery,
            "target": NRF52840DK_TARGET.name,
            "board": NRF52840DK_TARGET.board,
            "method": "SEGGER J-Link SWD",
            "debugger_serial": str(debugger_serial),
            "hex": {"path": str(snapshot.original_hex_path), "sha256": snapshot.hex_sha256},
            "manifest": {
                "path": str(snapshot.original_manifest_path),
                "sha256": snapshot.manifest_sha256,
            },
            "zephyr_source": snapshot.manifest.get("zephyr"),
            "flashed_bytes": flashed_bytes,
            "flashed_bytes_scope": "legacy flash_file API result, not a byte count",
            "proof_boundary": proof_boundary,
        },
        now=finished_at,
    )


def flash_dk_firmware(
    settings: dict[str, ResolvedValue],
    confirmed_sha256: str,
    *,
    lease: DeviceLease | None = None,
    snapshot: DkFirmwareSnapshot | None = None,
    manifest_path: Path | None = None,
    recover_debugger: str | None = None,
    recovery_evidence: dict[str, object] | None = None,
) -> None:
    """Flash private validated bytes under owned or validated borrowed DK ownership."""
    debugger_serial = _debugger_serial(settings)
    if recover_debugger is not None:
        if recover_debugger != str(debugger_serial):
            raise DkFlashError("recovery authorization must exactly match debugger serial")
        if not isinstance(lease, DeviceLease) or lease.purpose != "provision" or snapshot is None:
            raise DkFlashError("recovery requires a provision-owned lease and preflight snapshot")
        if recovery_evidence is None:
            recovery_evidence = {"authorization_serial": recover_debugger}
    started_at = datetime.now(UTC).isoformat()
    attempt = DkAttempt("lease")
    reports_root: Path | None = None
    flashed_bytes: int | None = None
    with attempt.run():
        owner = attempt.enter(
            owned_lease("jlink", str(debugger_serial), purpose="flash", lease=lease),
            "lease_release",
        )
        attempt.phase = "snapshot"
        selected_manifest, selected_hex = _firmware_paths(settings, manifest_path)
        if snapshot is None:
            snapshot = attempt.enter(
                snapshot_dk_firmware(settings, confirmed_sha256, manifest_path=selected_manifest),
                "snapshot_cleanup",
            )
        if (
            snapshot.original_manifest_path.absolute() != selected_manifest.absolute()
            or snapshot.original_hex_path.absolute() != selected_hex.absolute()
        ):
            raise DkFlashError(
                "borrowed snapshot is not for the configured build or selected manifest"
            )
        snapshot.verify(confirmed_sha256)
        owner.require("jlink", str(debugger_serial))
        attempt.phase = "transport"
        require_current = attempt.enter(_programming_transport(owner), "transport_release")
        reports_root = _required_path(settings, "reports_dir")
        flashed_bytes = _flash_snapshot(
            attempt,
            require_current,
            _required_path(settings, "jlink_library"),
            reports_root,
            debugger_serial,
            snapshot,
            recover_debugger,
            recovery_evidence,
        )

    error = attempt.error
    if recovery_evidence is not None:
        recovery_evidence.update(
            phase=attempt.phase,
            primary_detail=attempt.primary_detail,
            cleanup_detail=attempt.cleanup_detail,
        )
    if reports_root is None or snapshot is None:
        attempt.propagate_interruption()
        assert error is not None
        raise DkFlashError(str(error), attempt=attempt) from error
    with attempt.reporting():
        report = _write_report(
            reports_root,
            started_at=started_at,
            outcome="environment-failure" if error is not None else "command-succeeded",
            detail=attempt.detail,
            debugger_serial=debugger_serial,
            snapshot=snapshot,
            flashed_bytes=flashed_bytes,
            phase=attempt.phase,
            cleanup_detail=attempt.cleanup_detail,
            primary_detail=attempt.primary_detail,
            recovery=recovery_evidence,
        )
    if error is not None:
        attempt.propagate_interruption()
        message = f"DK firmware flash failed; report: {report}"
        raise DkFlashError(message, attempt=attempt) from error
    print(
        f"DK firmware flash command succeeded (J-Link API result: {flashed_bytes}); "
        f"report: {report}"
    )


@contextmanager
def _programming_transport(owner: DeviceLease) -> Generator[Callable[[], None]]:
    with owner.transport() as require_current:
        yield require_current
        # The programmer closes before this scope exits. A stale lock cannot
        # certify an operation even if the native API returned success.
        require_current()


def _flash_snapshot(
    attempt: DkAttempt,
    require_current: Callable[[], None],
    library_path: Path,
    reports_root: Path,
    debugger_serial: int,
    snapshot: DkFirmwareSnapshot,
    recover_debugger: str | None,
    recovery_evidence: dict[str, object] | None,
) -> int:
    print(f"Selected DK J-Link serial: {debugger_serial}")
    print(f"Validated HEX: {snapshot.original_hex_path}")
    print(f"HEX SHA-256: {snapshot.hex_sha256}")
    attempt.phase = "snapshot_verify"
    snapshot.verify(snapshot.hex_sha256)
    require_current()
    attempt.phase = "programmer"
    if recover_debugger is None:
        programmer = PyLinkFirmwareProgrammer(library_path, debugger_serial)
    else:
        attempt.phase = "native_log_prepare"
        log_path = reports_root / "firmware-flash-dk" / f"{uuid4().hex}.jlink.log"
        if recovery_evidence is not None:
            recovery_evidence["native_log_path"] = str(log_path)
        log_path.parent.mkdir(parents=True, exist_ok=True)
        attempt.phase = "programmer"
        programmer = PyLinkFirmwareProgrammer(
            library_path,
            debugger_serial,
            recover_debugger=recover_debugger,
            recovery_evidence=recovery_evidence,
            native_log_path=log_path,
        )
    attempt.enter(closing(programmer), "close")
    try:
        attempt.phase = "open"
        require_current()
        programmer.open()
        attempt.phase = "snapshot_verify"
        snapshot.verify(snapshot.hex_sha256)
        require_current()
        attempt.phase = "flash_and_reset"
        return programmer.flash_hex(snapshot.hex_path, NRF52840DK_TARGET.application_start)
    except Exception:
        if attempt.phase in {"open", "flash_and_reset"}:
            attempt.phase = str(getattr(programmer, "evidence", {}).get("phase", attempt.phase))
        raise


class FlashArguments(argparse.Namespace):
    config: str | None = None
    confirm_sha256: str = ""
    manifest: Path | None = None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Flash the validated nRF52840 DK Tester HEX through J-Link/SWD"
    )
    _ = parser.add_argument("--config", help="path to the machine-local TOML configuration")
    _ = parser.add_argument(
        "--manifest", type=Path, required=True, help="exact build manifest for the selected image"
    )
    _ = parser.add_argument(
        "--confirm-sha256", required=True, help="exact SHA-256 printed by firmware-build-dk"
    )
    return parser


def main() -> int:
    arguments = FlashArguments()
    _ = _parser().parse_args(namespace=arguments)
    try:
        assert arguments.manifest is not None
        flash_dk_firmware(
            resolve_current_settings(config_path=arguments.config),
            arguments.confirm_sha256,
            manifest_path=arguments.manifest,
        )
    except (
        ConfigError,
        DkFlashError,
        TelemetryError,
        TargetResetError,
    ) as error:
        print(f"DK firmware flash error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
