from __future__ import annotations

import argparse
import hashlib
import io
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import cast

from intelhex import IntelHex, IntelHexError  # pyright: ignore[reportMissingTypeStubs]

from host.nrftest_fixture import fixture_attestation_wire as wire
from host.nrftest_fixture.fixture_contract import NOTIFICATION_OBSERVATION_CAPABILITY
from host.nrftest_fixture.image_identity import (
    ATTESTATION_CAPABILITY_SLOTS,
    FirmwareImageError,
    validate_attestation_envelope,
    validate_capability_count,
    validate_image_identity,
)
from tools.config import PROJECT_ROOT, ConfigError, ResolvedValue, resolve_current_settings
from tools.firmware_image import (
    IMAGE_SETTING_KEYS,
    REGRESSION_SETTING,
    FirmwareImageRequest,
    validate_image_settings,
)
from tools.setup_host_tools import load_dtc_pin, managed_dtc_path, verify_host_tools
from tools.setup_upstream import LOCK_PATH, SetupError, load_upstream_pins, verify_firmware_sources

APPLICATION_RELATIVE_PATH = Path("tests/bluetooth/tester")
SOURCE_AUDIT_SCHEMA = 2
SOURCE_AUDIT_ROOTS = (
    "tests/bluetooth/tester",
    "subsys/bluetooth/host",
    "include/zephyr/bluetooth",
)
FAULT_SOURCE_REQUIRED_FILES = frozenset(
    {
        "tests/bluetooth/tester/CMakeLists.txt",
        "tests/bluetooth/tester/Kconfig",
        "tests/bluetooth/tester/src/btp_gatt.c",
        "tests/bluetooth/tester/src/btp_fixture_attestation.c",
        "subsys/bluetooth/host/Kconfig",
        "subsys/bluetooth/host/att.c",
        "subsys/bluetooth/host/att_fault.h",
        "subsys/bluetooth/host/att_fault.inc",
        "include/zephyr/bluetooth/att.h",
        "include/zephyr/bluetooth/conn.h",
        "include/zephyr/bluetooth/gatt.h",
        "include/zephyr/bluetooth/l2cap.h",
    }
)
ATTESTATION_SLOT_MARKER = wire.DIGEST_SLOT_MARKER
ATTESTATION_SLOT_LENGTH = wire.DIGEST_SLOT_LENGTH
ATTESTATION_ZERO_DIGEST = "0" * ATTESTATION_SLOT_LENGTH
ARTIFACT_PATHS = ("zephyr/zephyr.elf", "zephyr/zephyr.hex", "zephyr/zephyr.bin")


@dataclass(frozen=True)
class FirmwareTarget:
    name: str
    board: str
    config_path: Path
    overlay_path: Path
    output_directory: str
    application_start: int
    reserved_start: int
    required_config: Mapping[str, str]


PCA10059_REQUIRED_CONFIG = {
    "CONFIG_BOARD_HAS_NRF5_BOOTLOADER": "y",
    "CONFIG_BOOTLOADER_MCUBOOT": "n",
    "CONFIG_USE_DT_CODE_PARTITION": "n",
    "CONFIG_FLASH_LOAD_OFFSET": "0x1000",
    "CONFIG_UART_PIPE": "y",
    "CONFIG_UART_CONSOLE": "n",
    "CONFIG_CONSOLE": "n",
    "CONFIG_PRINTK": "n",
    "CONFIG_HWINFO": "y",
    "CONFIG_BOOT_BANNER": "n",
    "CONFIG_TEST_LOGGING_DEFAULTS": "n",
    "CONFIG_LOG": "n",
    "CONFIG_BT": "y",
    "CONFIG_BT_PERIPHERAL": "y",
    "CONFIG_BT_GATT_DYNAMIC_DB": "y",
    "CONFIG_BT_HCI": "y",
    "CONFIG_BT_HCI_HOST": "y",
    "CONFIG_BT_LL_SW_SPLIT": "y",
    "CONFIG_HAS_BT_CTLR": "y",
    "CONFIG_BT_CTLR_HCI": "y",
}

DK_REQUIRED_CONFIG = {
    "CONFIG_BTTESTER_BTP_CMD_THREAD_STACK_SIZE": "4096",
    "CONFIG_BT_RX_STACK_SIZE": "6144",
    "CONFIG_UART_PIPE": "y",
    "CONFIG_UART_CONSOLE": "n",
    "CONFIG_CONSOLE": "n",
    "CONFIG_PRINTK": "n",
    "CONFIG_HWINFO": "y",
    "CONFIG_BOOT_BANNER": "n",
    "CONFIG_TEST_LOGGING_DEFAULTS": "n",
    "CONFIG_LOG": "n",
    "CONFIG_BT": "y",
    "CONFIG_BT_PERIPHERAL": "y",
    "CONFIG_BT_GATT_DYNAMIC_DB": "y",
    "CONFIG_BT_HCI": "y",
    "CONFIG_BT_HCI_HOST": "y",
    "CONFIG_BT_LL_SW_SPLIT": "y",
    "CONFIG_HAS_BT_CTLR": "y",
    "CONFIG_BT_CTLR_HCI": "y",
}

PCA10059_TARGET = FirmwareTarget(
    name="pca10059",
    board="nrf52840dongle/nrf52840",
    config_path=PROJECT_ROOT / "firmware" / "app" / "pca10059.conf",
    overlay_path=PROJECT_ROOT / "firmware" / "app" / "pca10059.overlay",
    output_directory="pca10059-tester",
    application_start=0x1000,
    reserved_start=0xE0000,
    required_config=PCA10059_REQUIRED_CONFIG,
)

NRF52840DK_TARGET = FirmwareTarget(
    name="nrf52840dk",
    board="nrf52840dk/nrf52840",
    config_path=PROJECT_ROOT / "firmware" / "app" / "nrf52840dk.conf",
    overlay_path=PROJECT_ROOT / "firmware" / "app" / "nrf52840dk.overlay",
    output_directory="nrf52840dk-tester",
    application_start=0x0,
    reserved_start=0x100000,
    required_config=DK_REQUIRED_CONFIG,
)

FIRMWARE_TARGETS = {target.name: target for target in (PCA10059_TARGET, NRF52840DK_TARGET)}

# Compatibility names retained for the PCA10059 package/flash tools.
BOARD = PCA10059_TARGET.board
CONFIG_PATH = PCA10059_TARGET.config_path
OVERLAY_PATH = PCA10059_TARGET.overlay_path
OUTPUT_DIRECTORY_NAME = PCA10059_TARGET.output_directory
REQUIRED_CONFIG = PCA10059_TARGET.required_config
NRF52840_FLASH_END = 0x100000
APPLICATION_START = PCA10059_TARGET.application_start
BOOTLOADER_START = PCA10059_TARGET.reserved_start


class FirmwareBuildError(RuntimeError):
    """Raised when the pinned Tester firmware cannot be built or validated safely."""


def _git_bytes(root: Path, *arguments: str) -> bytes:
    try:
        return subprocess.run(
            ["git", "--no-pager", "--no-optional-locks", *arguments],
            cwd=root,
            check=True,
            capture_output=True,
        ).stdout
    except (OSError, subprocess.CalledProcessError) as error:
        raise FirmwareBuildError(f"unable to audit Tester Git source: {error}") from error


@dataclass(frozen=True)
class BuildInputSnapshot:
    """Exact Tester/host/Bluetooth header hashes, clean-source receipt and caller inputs.

    This detects persistent/cooperative drift, not edits restored between checks or
    malicious same-UID races. It is not a whole-toolchain reproducibility proof.
    """

    audit_bytes: bytes
    patch_bytes: bytes
    archive_bytes: bytes
    config_sha256: str
    overlay_sha256: str
    upstream_lock_sha256: str

    def provenance(self) -> dict[str, object]:
        audit = cast(dict[str, object], json.loads(self.audit_bytes))
        return {
            **audit,
            "snapshot_path": "tester-source-snapshot.json",
            "snapshot_sha256": hashlib.sha256(self.audit_bytes).hexdigest(),
        }

    def publish(self, build_root: Path) -> None:
        _safe_write(build_root / "tester-source-snapshot.json", self.audit_bytes)
        _safe_write(build_root / "tester-local-changes.patch", self.patch_bytes)
        _safe_write(build_root / "tester-source-inputs.zip", self.archive_bytes)


def _capture_build_inputs(
    zephyr_root: Path,
    target: FirmwareTarget,
    expected_commit: str,
    *,
    allow_dirty: bool = False,
) -> BuildInputSnapshot:
    head = _git_bytes(zephyr_root, "rev-parse", "HEAD").decode("ascii").strip()
    if head != expected_commit:
        raise FirmwareBuildError(
            f"Tester source HEAD drift: expected {expected_commit}, found {head}"
        )
    status = _git_bytes(zephyr_root, "status", "--porcelain=v1", "-z", "--untracked-files=all")
    if status and not allow_dirty:
        raise FirmwareBuildError(
            "firmware requires a clean locked Zephyr checkout; local changes found"
        )
    patch = _git_bytes(
        zephyr_root,
        "diff",
        "--binary",
        "--full-index",
        "--no-color",
        "--no-renames",
        "--src-prefix=a/",
        "--dst-prefix=b/",
        "--no-ext-diff",
        "--no-textconv",
        "HEAD",
        "--",
        *SOURCE_AUDIT_ROOTS,
    )
    if patch and not allow_dirty:
        raise FirmwareBuildError(
            "firmware requires a clean locked Zephyr checkout; local diff found"
        )
    files: list[dict[str, object]] = []
    source_files: list[tuple[str, bytes]] = []
    for relative_root in SOURCE_AUDIT_ROOTS:
        source_root = zephyr_root / relative_root
        _reject_linked_output(source_root)
        if not source_root.is_dir():
            raise FirmwareBuildError(f"required source inventory root is missing: {source_root}")
        for path in sorted(source_root.rglob("*")):
            if path.is_symlink():
                raise FirmwareBuildError(f"Tester/host source input is linked: {path}")
            if path.is_dir():
                continue
            if not path.is_file():
                raise FirmwareBuildError(f"Tester/host source input is not a regular file: {path}")
            content = path.read_bytes()
            source_files.append((path.relative_to(zephyr_root).as_posix(), content))
    source_files.sort()
    for name, content in source_files:
        files.append(
            {"path": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}
        )
    if not files:
        raise FirmwareBuildError("Tester/host source inputs are empty")
    archive_buffer = io.BytesIO()
    with zipfile.ZipFile(archive_buffer, mode="w") as archive:
        for name, content in source_files:
            info = zipfile.ZipInfo(name, date_time=(1980, 1, 1, 0, 0, 0))
            info.create_system = 3
            info.external_attr = 0o100644 << 16
            archive.writestr(info, content)
    archive_bytes = archive_buffer.getvalue()
    tree_bytes = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    audit = {
        "schema_version": SOURCE_AUDIT_SCHEMA,
        "source_roots": list(SOURCE_AUDIT_ROOTS),
        "head": head,
        "dirty": bool(status),
        "evidence": "development-input-audit" if allow_dirty else "clean-input-audit",
        "upstream_lock_sha256": sha256_file(LOCK_PATH),
        "scope": (
            "Tester + Bluetooth host + public Bluetooth headers; "
            "not a full Zephyr/toolchain inventory"
        ),
        "git_status_hex": status.hex(),
        "files": files,
        "inputs_sha256": hashlib.sha256(tree_bytes).hexdigest(),
        "source_archive": {
            "snapshot_path": "tester-source-inputs.zip",
            "sha256": hashlib.sha256(archive_bytes).hexdigest(),
            "size": len(archive_bytes),
        },
        "local_changes": {
            "snapshot_path": "tester-local-changes.patch",
            "sha256": hashlib.sha256(patch).hexdigest(),
            "size": len(patch),
        },
    }
    for path in (target.config_path, target.overlay_path):
        _reject_linked_output(path)
    return BuildInputSnapshot(
        (json.dumps(audit, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        patch,
        archive_bytes,
        sha256_file(target.config_path),
        sha256_file(target.overlay_path),
        sha256_file(LOCK_PATH),
    )


def _verify_build_inputs(
    snapshot: BuildInputSnapshot,
    zephyr_root: Path,
    target: FirmwareTarget,
    expected_commit: str,
    *,
    allow_dirty: bool = False,
) -> None:
    try:
        current = _capture_build_inputs(
            zephyr_root, target, expected_commit, allow_dirty=allow_dirty
        )
    except (FirmwareBuildError, OSError) as error:
        raise FirmwareBuildError(
            f"Tester build inputs drifted or became unreadable: {error}"
        ) from error
    if current != snapshot:
        raise FirmwareBuildError(
            "Tester source/config/overlay inputs drifted during firmware build"
        )


def _required_path(settings: Mapping[str, ResolvedValue], name: str) -> Path:
    value = settings[name].value
    if value is None:
        raise FirmwareBuildError(
            f"{name} is not configured; set it in nrftest.local.toml or its NRFTEST_* variable"
        )
    return Path(value)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    try:
        with path.open("rb") as stream:
            while chunk := stream.read(1024 * 1024):
                digest.update(chunk)
    except OSError as error:
        raise FirmwareBuildError(f"unable to hash {path}: {error}") from error
    return digest.hexdigest()


def normalized_sha256_file(path: Path, *, expected_embedded_sha256: str | None = None) -> str:
    """Hash the unique self-reference slot, optionally verifying its embedded value."""
    try:
        content = path.read_bytes()
    except OSError as error:
        raise FirmwareBuildError(f"unable to read {path}: {error}") from error
    return _normalized_sha256(content, expected_embedded_sha256)


def _normalized_sha256(content: bytes, expected_embedded_sha256: str | None) -> str:
    image = bytearray(content)
    offsets: list[int] = []
    offset = image.find(ATTESTATION_SLOT_MARKER)
    while offset >= 0:
        offsets.append(offset)
        offset = image.find(ATTESTATION_SLOT_MARKER, offset + 1)
    if len(offsets) != 1:
        raise FirmwareBuildError(
            "firmware attestation digest marker must occur exactly once; " + f"found {len(offsets)}"
        )
    slot_start = offsets[0] + len(ATTESTATION_SLOT_MARKER)
    slot_end = slot_start + ATTESTATION_SLOT_LENGTH
    slot = image[slot_start:slot_end]
    if len(slot) != ATTESTATION_SLOT_LENGTH or any(
        value not in b"0123456789abcdef" for value in slot
    ):
        raise FirmwareBuildError(
            "firmware attestation digest slot is missing or not lowercase hexadecimal"
        )
    if expected_embedded_sha256 is not None and slot.decode("ascii") != expected_embedded_sha256:
        raise FirmwareBuildError(
            f"embedded image SHA-256 mismatch: expected {expected_embedded_sha256}, "
            + f"found {slot.decode('ascii')}"
        )
    image[slot_start:slot_end] = b"0" * ATTESTATION_SLOT_LENGTH
    return hashlib.sha256(image).hexdigest()


def _parse_hex(content: bytes, *, strict: bool = False) -> IntelHex:
    try:
        stream = io.StringIO(content.decode("ascii"), newline=None)
        image = IntelHex(stream)
    except (IntelHexError, ValueError) as error:
        raise FirmwareBuildError(f"unable to parse generated Intel HEX: {error}") from error
    # IntelHex stops at the first EOF and also accepts a missing EOF.
    if strict and (
        stream.read().strip("\n") or not re.search(rb":00000001[Ff]{2}[\r\n]*\Z", content)
    ):
        raise FirmwareBuildError("attested HEX requires a single final EOF record")
    return image


def _attested_image(
    hex_bytes: bytes, target: FirmwareTarget, expected_digest: str, *, binary: bytes | None = None
) -> tuple[str, list[tuple[int, int]]]:
    dk = target.name == NRF52840DK_TARGET.name
    image = _parse_hex(hex_bytes, strict=dk)
    segments = cast(list[tuple[int, int]], image.segments())
    # Check the complete ordered map before filtering or allocating a dense image.
    if dk:
        if (
            not segments
            or segments[0][0] != target.application_start
            or segments[-1][1] > target.reserved_start
        ):
            raise FirmwareBuildError(
                "attested DK HEX must start at 0 and fit entirely in internal flash"
            )
    else:
        segments = validate_flash_segments(segments, target)
    # Zephyr's ARM BIN fills internal alignment holes with erased flash bytes.
    image.padding = 0xFF
    data = bytes(image.tobinarray(start=target.application_start, end=segments[-1][1] - 1))
    if binary is not None and data != binary:
        raise FirmwareBuildError("flashable HEX does not match the attested BIN bytes")
    return _normalized_sha256(data, expected_digest), segments


def validate_attested_hex_snapshot(hex_bytes: bytes, expected_digest: str) -> None:
    """Check a final DK HEX against its embedded and recomputed normalized SHA-256."""
    normalized, _ = _attested_image(hex_bytes, NRF52840DK_TARGET, expected_digest)
    if normalized != expected_digest:
        raise FirmwareBuildError("attested HEX normalized image SHA-256 mismatch")


def validate_attested_artifacts(
    build_root: Path, target: FirmwareTarget, expected_embedded_sha256: str
) -> str:
    """Return the normalized digest, including for the zero-slot first pass."""
    snapshot = BuildOutputSnapshot(build_root)
    normalized, _ = snapshot.attested_image(target, expected_embedded_sha256)
    snapshot.verify_current()
    return normalized


def parse_dotconfig(path: Path | bytes) -> dict[str, str]:
    values: dict[str, str] = {}
    try:
        content = path if isinstance(path, bytes) else path.read_bytes()
        lines = content.decode("utf-8").splitlines()
    except (OSError, UnicodeError) as error:
        raise FirmwareBuildError(f"unable to read generated Kconfig: {error}") from error
    for line in lines:
        if line.startswith("CONFIG_") and "=" in line:
            name, value = line.split("=", maxsplit=1)
            values[name] = value
        elif line.startswith("# CONFIG_") and line.endswith(" is not set"):
            values[line.removeprefix("# ").removesuffix(" is not set")] = "n"
    return values


def target_by_name(name: str) -> FirmwareTarget:
    try:
        return FIRMWARE_TARGETS[name]
    except KeyError as error:
        choices = ", ".join(sorted(FIRMWARE_TARGETS))
        raise FirmwareBuildError(
            f"unknown firmware target {name!r}; choose one of {choices}"
        ) from error


def validate_required_config(
    values: Mapping[str, str], required_config: Mapping[str, str] = REQUIRED_CONFIG
) -> None:
    mismatches = [
        f"{name}: expected {expected}, found {values.get(name, '<missing>')}"
        for name, expected in required_config.items()
        if values.get(name, "n") != expected
    ]
    if mismatches:
        raise FirmwareBuildError(
            "generated Kconfig violates firmware invariants:\n- " + "\n- ".join(mismatches)
        )


def flash_segments_from_hex(path: Path) -> list[tuple[int, int]]:
    try:
        image = _parse_hex(path.read_bytes())
    except OSError as error:
        raise FirmwareBuildError(
            f"unable to parse generated Intel HEX at {path}: {error}"
        ) from error
    segments = cast(list[tuple[int, int]], image.segments())
    return [(int(start), int(end)) for start, end in segments]


def validate_flash_segments(
    segments: Sequence[tuple[int, int]], target: FirmwareTarget = PCA10059_TARGET
) -> list[tuple[int, int]]:
    flash_segments = [
        (start, end) for start, end in segments if start < NRF52840_FLASH_END and end > 0
    ]
    if not flash_segments:
        raise FirmwareBuildError("generated HEX contains no nRF52840 internal flash data")
    for start, end in flash_segments:
        if start < target.application_start:
            raise FirmwareBuildError(
                f"generated HEX overlaps the {target.name} reserved range: "
                + f"0x{start:x}-0x{end:x}"
            )
        if end > target.reserved_start:
            raise FirmwareBuildError(
                f"generated HEX overlaps the {target.name} reserved range: "
                + f"0x{start:x}-0x{end:x}"
            )
    return flash_segments


def _display_command(command: Sequence[str]) -> str:
    return subprocess.list2cmdline(command) if os.name == "nt" else " ".join(command)


def _run_build(command: list[str], *, cwd: Path, environment: Mapping[str, str]) -> None:
    print(f"+ {_display_command(command)}")
    try:
        _ = subprocess.run(command, cwd=cwd, env=environment, check=True)
    except (OSError, subprocess.CalledProcessError) as error:
        raise FirmwareBuildError(f"firmware build failed: {error}") from error


def _build_environment(
    settings: Mapping[str, ResolvedValue], zephyr_root: Path, sdk_root: Path
) -> dict[str, str]:
    environment = dict(os.environ)
    environment["ZEPHYR_BASE"] = str(zephyr_root)
    environment["ZEPHYR_TOOLCHAIN_VARIANT"] = "zephyr"
    environment["ZEPHYR_SDK_INSTALL_DIR"] = str(sdk_root)
    dtc = managed_dtc_path(load_dtc_pin(), settings)
    if not dtc.is_file():
        raise FirmwareBuildError("dtc is unavailable; run pixi run just setup-host-tools")
    environment["PATH"] = str(dtc.parent) + os.pathsep + environment.get("PATH", "")
    return environment


def _file_version(info: os.stat_result) -> tuple[int, ...]:
    return (
        info.st_dev,
        info.st_ino,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


class BuildOutputSnapshot:
    """Share exact bytes across checks and detect cooperative replacement before publication."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self._files: dict[Path, tuple[tuple[int, ...], bytes]] = {}

    def read(self, name: str) -> bytes:
        path = self.root / name
        if path in self._files:
            return self._files[path][1]
        _reject_linked_output(path)
        try:
            before = path.lstat()
            if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
                raise FirmwareBuildError(f"linked or non-regular build output: {path}")
            version = _file_version(before)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
            with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
                if _file_version(os.fstat(stream.fileno())) != version:
                    raise FirmwareBuildError(f"build output changed during snapshot: {path}")
                content = stream.read()
                if (
                    len(content) != before.st_size
                    or _file_version(os.fstat(stream.fileno())) != version
                ):
                    raise FirmwareBuildError(f"build output changed during snapshot: {path}")
        except OSError as error:
            raise FirmwareBuildError(f"unable to read build output {path}: {error}") from error
        self._files[path] = version, content
        return content

    def verify_current(self) -> None:
        for path, (version, _) in self._files.items():
            _reject_linked_output(path)
            try:
                if _file_version(path.lstat()) != version:
                    raise FirmwareBuildError(f"build output changed during snapshot: {path}")
            except OSError as error:
                raise FirmwareBuildError(
                    f"unable to verify build output {path}: {error}"
                ) from error

    def artifact_entry(self, name: str) -> dict[str, object]:
        content = self.read(name)
        return {"path": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()}

    def attested_image(
        self, target: FirmwareTarget, expected_digest: str
    ) -> tuple[str, list[tuple[int, int]]]:
        return _attested_image(
            self.read("zephyr/zephyr.hex"),
            target,
            expected_digest,
            binary=self.read("zephyr/zephyr.bin"),
        )


def _reject_linked_output(path: Path) -> None:
    """Reject existing linked ancestors/leaves before build or publication writes."""
    absolute = path.absolute()
    for component in (*reversed(absolute.parents), absolute):
        if component.is_symlink() or component.is_junction():
            raise FirmwareBuildError(f"output path is linked: {component}")


def _reject_linked_build_outputs(build_root: Path) -> None:
    # Zephyr generates legitimate syscall links elsewhere in the build tree.
    # Guard only the fixed files consumed or published by this builder, including ancestors.
    for relative_path in (
        "zephyr/.config",
        *ARTIFACT_PATHS,
        "fixture-attestation.conf",
        "nrftest-build-manifest.json",
        "image-declaration.json",
        "rf-profile.json",
        "tester-source-snapshot.json",
        "tester-local-changes.patch",
        "tester-source-inputs.zip",
    ):
        _reject_linked_output(build_root / relative_path)


def _safe_write(path: Path, content: bytes) -> None:
    _reject_linked_output(path)
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        with os.fdopen(os.open(path, flags, 0o600), "wb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                raise FirmwareBuildError(f"linked or non-regular build output: {path}")
            stream.truncate(0)
            stream.write(content)
    except OSError as error:
        raise FirmwareBuildError(f"unable to write firmware output {path}: {error}") from error


def validate_source_inventory(audit: Mapping[str, object]) -> None:
    """Require the attested fault implementation in the archived, hashed source scope."""
    if audit.get("source_roots") != list(SOURCE_AUDIT_ROOTS):
        raise FirmwareBuildError("Tester/host source inventory roots do not match the v2 scope")
    files = audit.get("files")
    if not isinstance(files, list) or not files:
        raise FirmwareBuildError("Tester/host source inventory files are missing")
    paths: list[str] = []
    for entry in files:
        if not isinstance(entry, dict) or set(entry) != {"path", "size", "sha256"}:
            raise FirmwareBuildError("Tester/host source inventory entry is not canonical")
        name = entry["path"]
        if (
            not isinstance(name, str)
            or PurePosixPath(name).as_posix() != name
            or ".." in PurePosixPath(name).parts
            or "\\" in name
            or not any(name.startswith(root + "/") for root in SOURCE_AUDIT_ROOTS)
        ):
            raise FirmwareBuildError(
                "Tester/host source inventory path is outside the audited roots"
            )
        if type(entry["size"]) is not int or entry["size"] < 0:
            raise FirmwareBuildError("Tester/host source inventory size is not canonical")
        if (
            not isinstance(entry["sha256"], str)
            or re.fullmatch(r"[0-9a-f]{64}", entry["sha256"]) is None
        ):
            raise FirmwareBuildError("Tester/host source inventory SHA-256 is not canonical")
        paths.append(name)
    if paths != sorted(set(paths)):
        raise FirmwareBuildError("Tester/host source inventory paths must be sorted and unique")
    missing = FAULT_SOURCE_REQUIRED_FILES - set(paths)
    if missing:
        raise FirmwareBuildError(
            "Tester/host source inventory omits fault inputs: " + ", ".join(sorted(missing))
        )
    tree = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    if audit.get("inputs_sha256") != hashlib.sha256(tree).hexdigest():
        raise FirmwareBuildError("Tester/host source inventory digest mismatch")


def validate_locked_source_manifest(manifest: Mapping[str, object]) -> None:
    """Reject missing, dirty or non-current source evidence before export/provision."""
    pins = load_upstream_pins()
    source = manifest.get("zephyr")
    if not isinstance(source, dict) or (
        source.get("repository") != pins.zephyr.repository
        or source.get("commit") != pins.zephyr.commit
    ):
        raise FirmwareBuildError("Zephyr provenance must match the locked repository/revision")
    audit = source.get("source_audit")
    if not isinstance(audit, dict) or (
        audit.get("schema_version") != SOURCE_AUDIT_SCHEMA
        or type(audit.get("schema_version")) is not int
        or audit.get("head") != pins.zephyr.commit
        or audit.get("dirty") is not False
        or audit.get("evidence") != "clean-input-audit"
        or audit.get("git_status_hex") != ""
        or audit.get("upstream_lock_sha256") != sha256_file(LOCK_PATH)
    ):
        raise FirmwareBuildError("Tester/host provenance requires a clean locked checkout audit")
    validate_source_inventory(audit)


def _write_manifest(
    build_root: Path,
    flash_segments: Sequence[tuple[int, int]] | None,
    generated_config: Mapping[str, str],
    target: FirmwareTarget = PCA10059_TARGET,
    *,
    attestation_profile: Path | None = None,
    normalized_image_sha256: str | None = None,
    installed_identity: Mapping[str, object] | None = None,
    attestation_profile_sha256: str | None = None,
    image_request: Mapping[str, object] | None = None,
    build_inputs: BuildInputSnapshot | None = None,
    snapshot: BuildOutputSnapshot | None = None,
) -> Path:
    _reject_linked_build_outputs(build_root)
    pins = load_upstream_pins()
    if snapshot is None:
        snapshot = BuildOutputSnapshot(build_root)
    elif snapshot.root != build_root:
        raise FirmwareBuildError("build output snapshot belongs to a different build root")
    artifacts = [snapshot.artifact_entry(name) for name in ARTIFACT_PATHS]
    if image_request is not None or (
        target.name == NRF52840DK_TARGET.name and normalized_image_sha256 is not None
    ):
        if normalized_image_sha256 is None or attestation_profile is None:
            raise FirmwareBuildError(
                "attested build requires a profile and normalized image SHA-256"
            )
        if (
            installed_identity is not None
            and installed_identity.get("image_sha256") != normalized_image_sha256
        ):
            raise FirmwareBuildError("installed identity does not match normalized image SHA-256")
        actual, segments = snapshot.attested_image(target, normalized_image_sha256)
        if actual != normalized_image_sha256:
            raise FirmwareBuildError(
                "normalized image SHA-256 changed between attestation builds: "
                + f"{normalized_image_sha256} != {actual}"
            )
        if flash_segments is not None and list(flash_segments) != segments:
            raise FirmwareBuildError("attested HEX flash segments changed before publication")
        flash_segments = segments
    elif flash_segments is None:
        image = _parse_hex(snapshot.read("zephyr/zephyr.hex"))
        flash_segments = validate_flash_segments(image.segments(), target)
    manifest = {
        "schema_version": 1,
        "image_request": dict(image_request) if image_request is not None else None,
        "generated_at_utc": datetime.now(UTC).isoformat(),
        "target": target.name,
        "board": target.board,
        "application": APPLICATION_RELATIVE_PATH.as_posix(),
        "zephyr": {
            "repository": pins.zephyr.repository,
            "commit": pins.zephyr.commit,
            "sdk_version": pins.zephyr.sdk_version,
            "gnu_toolchains": list(pins.zephyr.sdk_gnu_toolchains),
            "source_audit": build_inputs.provenance() if build_inputs is not None else None,
        },
        "inputs": {
            "config": {
                "path": target.config_path.relative_to(PROJECT_ROOT).as_posix(),
                "sha256": build_inputs.config_sha256
                if build_inputs is not None
                else sha256_file(target.config_path),
            },
            "overlay": {
                "path": target.overlay_path.relative_to(PROJECT_ROOT).as_posix(),
                "sha256": build_inputs.overlay_sha256
                if build_inputs is not None
                else sha256_file(target.overlay_path),
            },
            # Retained manifest field; v2 requires an empty local-change receipt.
            "tester_patch": None,
        },
        "validated_config": {
            name: generated_config.get(name, "n") for name in target.required_config
        },
        "nrf52840_flash_segments": [
            {"start": f"0x{start:x}", "end_exclusive": f"0x{end:x}"}
            for start, end in flash_segments
        ],
        "artifacts": artifacts,
        "attestation": (
            {
                "profile_path": str(attestation_profile),
                "profile_sha256": attestation_profile_sha256 or sha256_file(attestation_profile),
                "normalized_image_sha256": normalized_image_sha256,
                "installed_identity": dict(installed_identity)
                if installed_identity is not None
                else None,
                "validated_config": {
                    name: generated_config.get(name, "n")
                    for name in sorted(parse_dotconfig(snapshot.read("fixture-attestation.conf")))
                },
                "generated_config_path": "fixture-attestation.conf",
                "generated_config_sha256": hashlib.sha256(
                    snapshot.read("fixture-attestation.conf")
                ).hexdigest(),
            }
            if attestation_profile is not None and normalized_image_sha256 is not None
            else None
        ),
        "license": {
            "upstream_tester": "Apache-2.0",
            "notice": (
                "Built from the locked Zephyr base revision; actual Tester inputs and "
                + "local changes, when audited, are recorded in zephyr.source_audit. "
                + "An unaudited or dirty checkout is not a locked clean release. "
                + "No Tester source is vendored."
            ),
        },
    }
    if image_request is not None:
        validate_locked_source_manifest(manifest)
    path = build_root / "nrftest-build-manifest.json"
    content = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    snapshot.verify_current()
    _safe_write(path, content)
    return path


def _require_attestation_symbols(
    application: Path, profile_path: Path, *, profile_text: str | None = None
) -> None:
    """Reject an attested profile before invoking Kconfig on an old Tester tree."""
    if profile_text is None:
        try:
            profile_text = profile_path.read_text(encoding="utf-8")
        except OSError as error:
            raise FirmwareBuildError(
                f"unable to read attestation profile {profile_path}: {error}"
            ) from error
    symbols = {
        match.group(1)
        for match in re.finditer(r"^CONFIG_([A-Z0-9_]+)=", profile_text, re.MULTILINE)
        if match.group(1).startswith("BTTESTER_")
    }
    if not symbols:
        raise FirmwareBuildError("attestation profile does not declare BTTESTER symbols")
    declared: set[str] = set()
    for path in sorted(application.rglob("Kconfig*")):
        if path.is_symlink() or not path.is_file():
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as error:
            raise FirmwareBuildError(f"unable to read Tester Kconfig {path}: {error}") from error
        declared.update(
            match.group(1)
            for match in re.finditer(r"^\s*(?:menu)?config\s+([A-Z0-9_]+)\s*$", text, re.MULTILINE)
        )
    missing = sorted(symbol for symbol in symbols if symbol not in declared)
    if missing:
        raise FirmwareBuildError(
            "attestation profile requires missing Zephyr Tester Kconfig symbols: "
            + ", ".join(f"CONFIG_{symbol}" for symbol in missing)
            + "; update the locked Zephyr fork/revision before building this profile"
        )


def validate_attestation_config(
    values: Mapping[str, str], rendered_profile: Path | bytes, target: FirmwareTarget
) -> dict[str, object]:
    """Require every profile setting to survive Kconfig resolution before publishing identity."""
    required = parse_dotconfig(rendered_profile)
    missing = sorted(name for name in required if name not in values)
    if missing:
        raise FirmwareBuildError("missing resolved attestation settings: " + ", ".join(missing))
    validate_required_config(values, required)
    try:
        validate_image_settings(
            {key: value for key, value in values.items() if key in IMAGE_SETTING_KEYS}
        )
    except FirmwareImageError as error:
        raise FirmwareBuildError(str(error)) from error
    if values.get("CONFIG_BT_TESTING_ATT_FAULT") == "y" and values.get(REGRESSION_SETTING) != "n":
        raise FirmwareBuildError(f"formal fault build requires {REGRESSION_SETTING}=n")
    if any(
        name.startswith("CONFIG_BTTESTER_GATT_READ_HOLD") and value != "n"
        for name, value in values.items()
    ):
        raise FirmwareBuildError("obsolete read-hold configuration is not supported by v2")
    if required.get("CONFIG_BTTESTER_FIXTURE_ATTESTATION") != "y":
        raise FirmwareBuildError("attestation profile must enable image attestation")

    def text(symbol: str) -> str:
        value = values.get("CONFIG_BTTESTER_FIXTURE_" + symbol)
        try:
            decoded = json.loads(value) if value is not None else None
        except json.JSONDecodeError as error:
            raise FirmwareBuildError(f"invalid attestation text field {symbol}") from error
        if not isinstance(decoded, str) or not decoded or "\x00" in decoded:
            raise FirmwareBuildError(f"missing or invalid attestation text field {symbol}")
        return decoded

    identity: dict[str, object] = {"schema_version": 1}
    for field in (
        "image_id",
        "image_version",
        "image_sha256",
        "board",
        "profile_id",
        "service_uuid",
        "local_name",
    ):
        identity[field] = text(field.upper())
    if identity["board"] != target.board:
        raise FirmwareBuildError("attestation board does not match the firmware target")
    if re.fullmatch(r"[0-9a-f]{64}", cast(str, identity["image_sha256"])) is None:
        raise FirmwareBuildError("attestation digest is not canonical")
    if (
        re.fullmatch(
            r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", cast(str, identity["service_uuid"])
        )
        is None
    ):
        raise FirmwareBuildError("attestation service UUID is not canonical")
    try:
        count = int(values.get("CONFIG_BTTESTER_FIXTURE_CAPABILITY_COUNT", ""))
        validate_capability_count(count)
    except FirmwareImageError as error:
        raise FirmwareBuildError(str(error)) from error
    except ValueError as error:
        raise FirmwareBuildError("attestation capability count is missing or invalid") from error
    capabilities = [text(f"CAPABILITY_{index}") for index in range(count)]
    observing = values.get("CONFIG_BTTESTER_NOTIFY_OBSERVATION") == "y"
    if (NOTIFICATION_OBSERVATION_CAPABILITY in capabilities) != observing:
        raise FirmwareBuildError(
            "notification observation capability must match CONFIG_BTTESTER_NOTIFY_OBSERVATION=y"
        )
    if (values.get("CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER") == "y") != observing:
        raise FirmwareBuildError(
            "CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER must be y exactly when "
            "CONFIG_BTTESTER_NOTIFY_OBSERVATION=y"
        )
    identity["capabilities"] = capabilities
    for index in range(count, ATTESTATION_CAPABILITY_SLOTS):
        if values.get(f"CONFIG_BTTESTER_FIXTURE_CAPABILITY_{index}") != '""':
            raise FirmwareBuildError("unused attestation capability slots must be explicitly empty")
    try:
        validate_attestation_envelope(identity)
        validate_image_identity(identity)
    except FirmwareImageError as error:
        raise FirmwareBuildError(str(error)) from error
    return identity


def build_firmware(
    settings: dict[str, ResolvedValue],
    target_name: str | None = None,
    *,
    image_declaration: Path | None = None,
    rf_profile: Path | None = None,
) -> Path:
    """Build a safe caller-declared image or an unattested transport from clean locked source."""
    if (image_declaration is None) != (rf_profile is None):
        raise FirmwareBuildError("image_declaration and rf_profile must be supplied together")
    request: FirmwareImageRequest | None = None
    if image_declaration is not None and rf_profile is not None:
        try:
            request = FirmwareImageRequest.load(image_declaration, rf_profile)
        except FirmwareImageError as error:
            raise FirmwareBuildError(str(error)) from error
        matching_targets = [
            target
            for target in FIRMWARE_TARGETS.values()
            if target.board == request.declaration.board
        ]
        if not matching_targets:
            raise FirmwareBuildError(
                f"unsupported image declaration board: {request.declaration.board}"
            )
        target = matching_targets[0]
        build_root = _required_path(settings, "build_dir") / "images" / request.declaration.image_id
    else:
        target = target_by_name(PCA10059_TARGET.name if target_name is None else target_name)
        build_root = _required_path(settings, "build_dir") / target.output_directory
    # Invalidate the selected candidate even if another output fails preflight.
    manifest_path = build_root / "nrftest-build-manifest.json"
    _reject_linked_output(manifest_path)
    try:
        manifest_path.unlink(missing_ok=True)
    except OSError as error:
        raise FirmwareBuildError(f"unable to invalidate {manifest_path}: {error}") from error
    _reject_linked_build_outputs(build_root)
    source_mode = settings.get("source_mode", ResolvedValue("release", "default")).value
    if source_mode not in {"development", "release"}:
        raise FirmwareBuildError("source_mode must be development or release")
    allow_dirty_source = source_mode == "development"
    if request is not None:
        if target_name is not None and target_by_name(target_name) != target:
            raise FirmwareBuildError("image declaration board does not match the firmware target")
        if allow_dirty_source:
            raise FirmwareBuildError("declared firmware images require source_mode=release")
    pins = load_upstream_pins()
    verify_firmware_sources(pins, settings)
    verify_host_tools(load_dtc_pin(), settings)

    zephyr_root = _required_path(settings, "zephyr_root")
    west_workspace = _required_path(settings, "west_workspace")
    workspace_zephyr_root = west_workspace / "zephyr"
    sdk_root = _required_path(settings, "zephyr_sdk_root")
    upstream_application = workspace_zephyr_root / APPLICATION_RELATIVE_PATH
    for required in (upstream_application, target.config_path, target.overlay_path):
        if not required.exists():
            raise FirmwareBuildError(f"required firmware input does not exist: {required}")
    build_root.parent.mkdir(parents=True, exist_ok=True)

    source_profile = request.profile_source.path if request is not None else None
    source_bytes = request.profile_source.content if request is not None else None
    source_text = request.render_attestation_config() if request is not None else None
    if source_text is not None and source_profile is not None:
        _require_attestation_symbols(upstream_application, source_profile, profile_text=source_text)

    build_inputs = _capture_build_inputs(
        zephyr_root,
        target,
        pins.zephyr.commit,
        allow_dirty=allow_dirty_source,
    )
    if request is not None:
        validate_source_inventory(build_inputs.provenance())
    staging_directory: Path | None = None
    generated_profile: Path | None = None
    normalized_image_sha256: str | None = None
    installed_identity: dict[str, object] | None = None
    snapshot = BuildOutputSnapshot(build_root)
    try:
        extra_config = target.config_path.as_posix()
        if source_text is not None:
            _reject_linked_output(build_root.parent)
            staging_directory = Path(
                tempfile.mkdtemp(prefix=f".{build_root.name}-attestation-", dir=build_root.parent)
            )
            generated_profile = staging_directory / "fixture-attestation.conf"
            _safe_write(generated_profile, source_text.encode("utf-8"))
            extra_config += ";" + generated_profile.as_posix()
        command = [
            "west",
            "build",
            "--pristine=always",
            "--board",
            target.board,
            "--build-dir",
            str(build_root),
            str(upstream_application),
            "--",
            f"-DEXTRA_CONF_FILE={extra_config}",
            f"-DDTC_OVERLAY_FILE={target.overlay_path.as_posix()}",
        ]
        _reject_linked_build_outputs(build_root)
        _verify_build_inputs(
            build_inputs,
            zephyr_root,
            target,
            pins.zephyr.commit,
            allow_dirty=allow_dirty_source,
        )
        _run_build(
            command,
            cwd=west_workspace,
            environment=_build_environment(settings, workspace_zephyr_root, sdk_root),
        )
        _reject_linked_build_outputs(build_root)
        _verify_build_inputs(
            build_inputs,
            zephyr_root,
            target,
            pins.zephyr.commit,
            allow_dirty=allow_dirty_source,
        )
        if request is not None and generated_profile is not None:
            _reject_linked_output(generated_profile)
            validate_attestation_config(
                parse_dotconfig(build_root / "zephyr" / ".config"), generated_profile, target
            )
            normalized_image_sha256 = validate_attested_artifacts(
                build_root, target, ATTESTATION_ZERO_DIGEST
            )
            rendered = request.render_attestation_config(normalized_image_sha256).encode("utf-8")
            _safe_write(generated_profile, rendered)
            _verify_build_inputs(
                build_inputs,
                zephyr_root,
                target,
                pins.zephyr.commit,
                allow_dirty=allow_dirty_source,
            )
            _reject_linked_build_outputs(build_root)
            _reject_linked_output(generated_profile)
            _run_build(
                command,
                cwd=west_workspace,
                environment=_build_environment(settings, workspace_zephyr_root, sdk_root),
            )
            _reject_linked_build_outputs(build_root)
            _verify_build_inputs(
                build_inputs,
                zephyr_root,
                target,
                pins.zephyr.commit,
                allow_dirty=allow_dirty_source,
            )
            _reject_linked_output(generated_profile)
            if generated_profile.read_bytes() != rendered:
                raise FirmwareBuildError("staged attestation config changed during build")
            _safe_write(build_root / "fixture-attestation.conf", rendered)
    finally:
        if staging_directory is not None:
            shutil.rmtree(staging_directory)

    generated_config = parse_dotconfig(snapshot.read("zephyr/.config"))
    validate_required_config(generated_config, target.required_config)
    if request is not None:
        installed_identity = validate_attestation_config(
            generated_config, snapshot.read("fixture-attestation.conf"), target
        )
        _safe_write(build_root / "image-declaration.json", request.declaration_source.content)
        _safe_write(build_root / "rf-profile.json", request.profile_source.content)
    _verify_build_inputs(
        build_inputs,
        zephyr_root,
        target,
        pins.zephyr.commit,
        allow_dirty=allow_dirty_source,
    )
    verify_firmware_sources(pins, settings)
    _verify_build_inputs(
        build_inputs,
        zephyr_root,
        target,
        pins.zephyr.commit,
        allow_dirty=allow_dirty_source,
    )
    build_inputs.publish(build_root)
    manifest = _write_manifest(
        build_root,
        None,
        generated_config,
        target,
        attestation_profile=source_profile,
        normalized_image_sha256=normalized_image_sha256,
        installed_identity=installed_identity,
        attestation_profile_sha256=hashlib.sha256(source_bytes).hexdigest()
        if source_bytes is not None
        else None,
        image_request=request.provenance() if request is not None else None,
        build_inputs=build_inputs,
        snapshot=snapshot,
    )
    print(f"Firmware verified: {build_root / 'zephyr' / 'zephyr.hex'}")
    if normalized_image_sha256 is not None:
        print(f"Normalized image SHA-256: {normalized_image_sha256}")
    print(f"Build manifest: {manifest}")
    return manifest


class FirmwareArguments(argparse.Namespace):
    config: str | None = None
    build_dir: str | None = None
    target: str | None = None
    image_declaration: Path | None = None
    rf_profile: Path | None = None


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Build the pinned Zephyr Tester firmware")
    _ = parser.add_argument("--config", help="path to the machine-local TOML configuration")
    _ = parser.add_argument("--build-dir", help="firmware build root override")
    _ = parser.add_argument(
        "--target",
        choices=sorted(FIRMWARE_TARGETS),
        default=None,
        help="hardware target (default: declaration board, otherwise pca10059)",
    )
    _ = parser.add_argument(
        "--image-declaration",
        type=Path,
        help="explicit caller-owned image declaration JSON (build safety, not RF admission)",
    )
    _ = parser.add_argument(
        "--rf-profile", type=Path, help="canonical RF profile JSON for the image"
    )
    return parser


def main() -> int:
    arguments = FirmwareArguments()
    _ = _parser().parse_args(namespace=arguments)
    try:
        build_firmware(
            resolve_current_settings(
                {"build_dir": arguments.build_dir},
                config_path=arguments.config,
            ),
            target_name=arguments.target,
            image_declaration=arguments.image_declaration,
            rf_profile=arguments.rf_profile,
        )
    except (ConfigError, FirmwareBuildError, SetupError) as error:
        print(f"firmware build error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
