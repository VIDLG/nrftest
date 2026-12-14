import hashlib
import json
import os
import zipfile
from collections.abc import Callable, Mapping
from dataclasses import replace
from pathlib import Path
from typing import TypedDict, cast
from unittest.mock import Mock

import pytest
from intelhex import IntelHex

from tests.unit.test_firmware_image import (
    caller_owned_documents,
    json_object,
    load_json_object,
    multifunction_document,
    multifunction_profile_document,
    write_fault_source_tree,
    write_sparse_dk_image,
)
from tools import build_firmware as firmware
from tools.build_firmware import (
    ATTESTATION_SLOT_MARKER,
    ATTESTATION_ZERO_DIGEST,
    DK_REQUIRED_CONFIG,
    NRF52840DK_TARGET,
    REQUIRED_CONFIG,
    FirmwareBuildError,
    _build_environment,
    _require_attestation_symbols,
    _write_manifest,
    normalized_sha256_file,
    parse_dotconfig,
    validate_attestation_config,
    validate_attested_artifacts,
    validate_attested_hex_snapshot,
    validate_flash_segments,
    validate_required_config,
)
from tools.config import ResolvedValue
from tools.firmware_image import (
    NOTIFICATION_OBSERVATION_CAPABILITY,
    NOTIFICATION_OBSERVATION_SETTINGS,
    REGRESSION_SETTING,
    FirmwareImageRequest,
)
from tools.multifunction_fixture_policy import MULTIFUNCTION_SETTINGS
from tools.setup_host_tools import load_dtc_pin, managed_dtc_path
from tools.setup_upstream import SetupError


class ImageRequestPaths(TypedDict, total=False):
    image_declaration: Path
    rf_profile: Path


def _staging_path(call: tuple[Path, Path | None, dict[str, str]]) -> Path:
    staging = call[1]
    assert staging is not None
    return staging


@pytest.fixture(autouse=True)
def mock_source_git(monkeypatch: pytest.MonkeyPatch) -> None:
    """Synthetic compilers never consult the developer's real Git checkout."""

    def git_bytes(_root: Path, *arguments: str) -> bytes:
        if arguments == ("rev-parse", "HEAD"):
            return firmware.load_upstream_pins().zephyr.commit.encode("ascii") + b"\n"
        if arguments[0] in {"status", "diff"}:
            return b""
        pytest.fail(f"unexpected Git audit call: {arguments}")

    monkeypatch.setattr(firmware, "_git_bytes", git_bytes)


@pytest.mark.skipif(os.name != "nt", reason="managed portable DTC is Windows-specific")
def test_build_uses_managed_windows_dtc_without_explicit_override(tmp_path: Path) -> None:
    settings = {
        "dtc": ResolvedValue(None, "unset"),
        "host_tools_root": ResolvedValue(str(tmp_path / "host-tools"), "test"),
        "downloads_dir": ResolvedValue(str(tmp_path / "downloads"), "test"),
    }
    dtc = managed_dtc_path(load_dtc_pin(), settings)
    dtc.parent.mkdir(parents=True)
    _ = dtc.write_bytes(b"test executable placeholder")

    environment = _build_environment(settings, tmp_path / "zephyr", tmp_path / "sdk")

    assert environment["PATH"].split(os.pathsep)[0] == str(dtc.parent)


def test_unaudited_manifest_does_not_claim_clean_release(tmp_path: Path) -> None:
    output = tmp_path / "zephyr"
    output.mkdir()
    for name in ("zephyr.elf", "zephyr.hex", "zephyr.bin"):
        _ = (output / name).write_bytes(name.encode("ascii"))

    manifest_path = _write_manifest(tmp_path, [(0x1000, 0x2000)], {})
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))

    assert manifest["zephyr"]["repository"].endswith("/zephyr.git")
    assert len(manifest["zephyr"]["commit"]) == 40
    assert "tag" not in manifest["zephyr"]
    assert manifest["inputs"]["tester_patch"] is None
    assert manifest["zephyr"]["source_audit"] is None
    assert "not a locked clean release" in manifest["license"]["notice"]

    profile = tmp_path / "profile.conf"
    profile.write_text("profile", encoding="utf-8")
    generated = tmp_path / "fixture-attestation.conf"
    generated.write_text("generated", encoding="utf-8")
    manifest_path = _write_manifest(
        tmp_path,
        [(0x1000, 0x2000)],
        {},
        attestation_profile=profile,
        normalized_image_sha256="ab" * 32,
    )
    attestation = json.loads(manifest_path.read_text(encoding="utf-8"))["attestation"]
    assert attestation["generated_config_sha256"]


def test_normalized_digest_zeroes_only_the_attestation_slot(tmp_path: Path) -> None:
    image = tmp_path / "zephyr.bin"
    image.write_bytes(b"prefix" + ATTESTATION_SLOT_MARKER + b"a" * 64 + b"suffix")

    expected = hashlib.sha256(
        b"prefix" + ATTESTATION_SLOT_MARKER + b"0" * 64 + b"suffix"
    ).hexdigest()
    assert normalized_sha256_file(image) == expected

    image.write_bytes(ATTESTATION_SLOT_MARKER * 2 + b"0" * 128)
    with pytest.raises(FirmwareBuildError, match="exactly once"):
        normalized_sha256_file(image)


@pytest.mark.parametrize("slot", [b"0" * 64, b"c" * 64])
def test_normalization_does_not_authorize_wrong_embedded_digest(
    tmp_path: Path, slot: bytes
) -> None:
    image = tmp_path / "zephyr.bin"
    image.write_bytes(ATTESTATION_SLOT_MARKER + slot)
    with pytest.raises(FirmwareBuildError, match="embedded image SHA-256 mismatch"):
        normalized_sha256_file(image, expected_embedded_sha256="ab" * 32)


def _write_artifacts(build_root: Path, slot: str) -> None:
    output = build_root / "zephyr"
    output.mkdir(parents=True, exist_ok=True)
    binary = b"prefix" + ATTESTATION_SLOT_MARKER + slot.encode("ascii") + b"\x00suffix"
    (output / "zephyr.bin").write_bytes(binary)
    (output / "zephyr.elf").write_bytes(b"test ELF")
    image = IntelHex()
    image.frombytes(binary, offset=NRF52840DK_TARGET.application_start)
    image.write_hex_file(str(output / "zephyr.hex"))


def test_flashable_hex_must_match_attested_binary(tmp_path: Path) -> None:
    _write_artifacts(tmp_path, "ab" * 32)
    expected = normalized_sha256_file(tmp_path / "zephyr" / "zephyr.bin")
    assert validate_attested_artifacts(tmp_path, NRF52840DK_TARGET, "ab" * 32) == expected
    hex_path = tmp_path / "zephyr" / "zephyr.hex"
    image = IntelHex(str(hex_path))
    image[0] = cast(int, image[0]) ^ 1
    image.write_hex_file(str(hex_path))
    with pytest.raises(FirmwareBuildError, match="HEX does not match"):
        validate_attested_artifacts(tmp_path, NRF52840DK_TARGET, "ab" * 32)


def test_final_dk_snapshot_uses_erased_padding_only_for_internal_gaps(tmp_path: Path) -> None:
    digest = write_sparse_dk_image(tmp_path)
    raw = (tmp_path / "zephyr/zephyr.hex").read_bytes()
    assert validate_attested_hex_snapshot(raw, digest) is None
    assert validate_attested_artifacts(tmp_path, NRF52840DK_TARGET, digest) == digest
    binary = tmp_path / "zephyr/zephyr.bin"
    content = binary.read_bytes()
    binary.write_bytes(content[:4] + b"\x00" + content[5:])
    with pytest.raises(FirmwareBuildError, match="HEX does not match"):
        validate_attested_artifacts(tmp_path, NRF52840DK_TARGET, digest)


@pytest.mark.parametrize("change", ["start", "end", "extra", "outside", "uicr", "data", "slot"])
def test_attested_dk_checks_the_complete_hex_map(tmp_path: Path, change: str) -> None:
    digest = write_sparse_dk_image(tmp_path)
    path = tmp_path / "zephyr/zephyr.hex"
    image = IntelHex(str(path))
    if change == "start":
        del image[0]
    elif change == "end":
        del image[image.maxaddr()]
    elif change == "data":
        image[1] = 0
    elif change == "slot":
        image.puts(16 + len(ATTESTATION_SLOT_MARKER), b"0" * 64)
    else:
        image[{"extra": 0x80000, "outside": 0x100000, "uicr": 0x10001000}[change]] = 0xFF
    image.write_hex_file(str(path))
    with pytest.raises(FirmwareBuildError):
        validate_attested_artifacts(tmp_path, NRF52840DK_TARGET, digest)
    with pytest.raises(FirmwareBuildError):
        validate_attested_hex_snapshot(path.read_bytes(), digest)


@pytest.mark.parametrize("name", ["zephyr.hex", "zephyr.bin"])
def test_attested_snapshot_rejects_replacement_at_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, name: str
) -> None:
    digest = write_sparse_dk_image(tmp_path)
    path = tmp_path / "zephyr" / name
    real_open = os.open

    def replace_at_open(selected: Path, flags: int) -> int:
        if selected == path:
            original = path.rename(tmp_path / name)
            path.symlink_to(original)
        return real_open(selected, flags)

    monkeypatch.setattr(os, "open", replace_at_open)
    with pytest.raises(FirmwareBuildError, match="unable to read|changed during snapshot|linked"):
        validate_attested_artifacts(tmp_path, NRF52840DK_TARGET, digest)
    assert path.is_symlink()


@pytest.mark.parametrize("slot", [ATTESTATION_ZERO_DIGEST, "A" * 64, "a" * 63, "a" * 64])
def test_final_hex_rejects_placeholder_invalid_or_copied_digest(tmp_path: Path, slot: str) -> None:
    _write_artifacts(tmp_path, slot)
    with pytest.raises(FirmwareBuildError, match="slot|normalized"):
        validate_attested_hex_snapshot((tmp_path / "zephyr/zephyr.hex").read_bytes(), slot)


def test_final_hex_rejects_duplicate_marker_and_ignored_records(tmp_path: Path) -> None:
    digest = write_sparse_dk_image(tmp_path)
    path = tmp_path / "zephyr/zephyr.hex"
    raw = path.read_bytes()
    for invalid in (raw + raw, raw.split(b":00000001FF")[0]):
        with pytest.raises(FirmwareBuildError, match="EOF"):
            validate_attested_hex_snapshot(invalid, digest)
    image = IntelHex(str(path))
    image.puts(256, ATTESTATION_SLOT_MARKER + digest.encode())
    image.write_hex_file(str(path))
    with pytest.raises(FirmwareBuildError, match="exactly once"):
        validate_attested_hex_snapshot(path.read_bytes(), digest)


@pytest.mark.parametrize("bad", [b"\xff", b":0000000100\n", b":0100000000FF\n" * 2])
def test_hex_parse_errors_are_build_errors(tmp_path: Path, bad: bytes) -> None:
    path = tmp_path / "broken.hex"
    path.write_bytes(bad)
    with pytest.raises(FirmwareBuildError, match="Intel HEX"):
        firmware.flash_segments_from_hex(path)
    with pytest.raises(FirmwareBuildError, match="Intel HEX"):
        validate_attested_hex_snapshot(bad, "ab" * 32)


@pytest.mark.parametrize(
    ("symbol", "replacement"),
    [
        ("CONFIG_BTTESTER_ATT_FAULT", "n"),
        ("CONFIG_BT_EATT", "y"),
        ("CONFIG_BTTESTER_FIXTURE_PROFILE_ID", chr(34) + "wrong-profile" + chr(34)),
        ("CONFIG_BTTESTER_FIXTURE_CAPABILITY_0", chr(34) + "diagnostic-btp" + chr(34)),
    ],
)
def test_resolved_attestation_profile_must_match_all_requested_settings(
    tmp_path: Path, symbol: str, replacement: str
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    generated = tmp_path / "rendered.conf"
    generated.write_text(
        FirmwareImageRequest.load(declaration, profile).render_attestation_config(),
        encoding="utf-8",
    )
    values = parse_dotconfig(generated)
    values[symbol] = replacement
    with pytest.raises(FirmwareBuildError, match=symbol):
        validate_attestation_config(values, generated, NRF52840DK_TARGET)


def _build_settings(tmp_path: Path) -> dict[str, ResolvedValue]:
    return {
        "build_dir": ResolvedValue(str(tmp_path / "build"), "test"),
        "zephyr_root": ResolvedValue(str(tmp_path / "zephyr"), "test"),
        "west_workspace": ResolvedValue(str(tmp_path / "west-workspace"), "test"),
        "zephyr_sdk_root": ResolvedValue(str(tmp_path / "sdk"), "test"),
    }


@pytest.mark.parametrize("failure_stage", ["upstream", "symbols", "build"])
def test_failed_rebuild_invalidates_previous_success(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_stage: str
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    root = tmp_path / "build/images/nrf-multifunction-rf-v2-a"
    root.mkdir(parents=True)
    manifest = root / "nrftest-build-manifest.json"
    manifest.write_text("previous success", encoding="utf-8")

    def fail(*args: object, **kwargs: object) -> None:
        raise FirmwareBuildError("injected failure")

    if failure_stage == "symbols":
        (tmp_path / "zephyr" / firmware.APPLICATION_RELATIVE_PATH / "Kconfig").write_text(
            "config OLD\n", encoding="utf-8"
        )
    else:
        monkeypatch.setattr(
            firmware,
            "verify_firmware_sources" if failure_stage == "upstream" else "_run_build",
            fail,
        )
    with pytest.raises(FirmwareBuildError):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert not manifest.exists()
    assert not calls


def test_development_rejects_declared_build_before_preflight_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    settings = {**_build_settings(tmp_path), "source_mode": ResolvedValue("development", "test")}
    old = tmp_path / "build/images/nrf-multifunction-rf-v2-a/nrftest-build-manifest.json"
    old.parent.mkdir(parents=True)
    old.write_bytes(b"previous success")
    verify = Mock()
    monkeypatch.setattr(firmware, "verify_firmware_sources", verify)
    with pytest.raises(FirmwareBuildError, match="source_mode=release"):
        firmware.build_firmware(settings, image_declaration=declaration, rf_profile=profile)
    verify.assert_not_called()
    assert not old.exists() and not calls
    transport = firmware.build_firmware(settings, NRF52840DK_TARGET.name)
    audit = json.loads(transport.read_bytes())["zephyr"]["source_audit"]
    assert audit["evidence"] == "development-input-audit"
    assert len(calls) == 1


@pytest.mark.parametrize("second_slot", [None, ATTESTATION_ZERO_DIGEST, "cd" * 32])
def test_two_pass_build_binds_final_identity_and_rejects_stale_slot(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, second_slot: str | None
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    run_build = firmware._run_build

    def corrupt(command: list[str], *, cwd: Path, environment: Mapping[str, str]) -> None:
        run_build(command, cwd=cwd, environment=environment)
        if len(calls) == 2 and second_slot is not None:
            _write_artifacts(calls[-1][0], second_slot)

    monkeypatch.setattr(firmware, "_run_build", corrupt)
    manifest = tmp_path / "build/images/nrf-multifunction-rf-v2-a/nrftest-build-manifest.json"
    if second_slot is not None:
        with pytest.raises(FirmwareBuildError, match="embedded image SHA-256 mismatch"):
            firmware.build_firmware(
                _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
            )
        assert not manifest.exists()
    else:
        assert (
            firmware.build_firmware(
                _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
            )
            == manifest
        )
        identity = json.loads(manifest.read_bytes())["attestation"]["installed_identity"]
        assert identity["image_version"] == "2"
        assert identity["capabilities"] == multifunction_document()["capabilities"]
    assert len(calls) == 2
    assert not _staging_path(calls[0]).parent.exists()


def test_attestation_profile_rejects_old_tester_source_before_build(
    tmp_path: Path,
) -> None:
    application = tmp_path / "tester"
    application.mkdir()
    _ = (application / "Kconfig").write_text("config BTTESTER_OTHER\n", encoding="utf-8")
    profile = tmp_path / "profile.conf"
    profile.write_text('CONFIG_BTTESTER_FIXTURE_ATTESTATION="y"\n', encoding="utf-8")

    with pytest.raises(FirmwareBuildError, match="missing Zephyr Tester Kconfig symbols"):
        _require_attestation_symbols(application, profile)


def test_attestation_preflight_accepts_menuconfig_declarations(tmp_path: Path) -> None:
    application = tmp_path / "tester"
    application.mkdir()
    (application / "Kconfig").write_text(
        "menuconfig BTTESTER_FIXTURE_ATTESTATION\nconfig BTTESTER_ATT_FAULT\n",
        encoding="utf-8",
    )
    profile = tmp_path / "profile.conf"
    profile.write_text(
        "CONFIG_BTTESTER_FIXTURE_ATTESTATION=y\nCONFIG_BTTESTER_ATT_FAULT=y\n",
        encoding="utf-8",
    )
    _require_attestation_symbols(application, profile)


def test_dk_profile_does_not_require_the_pca10059_bootloader() -> None:
    assert "CONFIG_BOARD_HAS_NRF5_BOOTLOADER" not in DK_REQUIRED_CONFIG
    assert NRF52840DK_TARGET.application_start == 0
    assert NRF52840DK_TARGET.output_directory == "nrf52840dk-tester"
    assert validate_flash_segments([(0, 0x2000), (0x10001000, 0x10001010)], NRF52840DK_TARGET) == [
        (0, 0x2000)
    ]


def test_generated_config_and_flash_preserve_bootloader_boundaries(tmp_path: Path) -> None:
    config = tmp_path / ".config"
    _ = config.write_text(
        "\n".join(
            (
                "CONFIG_BOARD_HAS_NRF5_BOOTLOADER=y",
                "# CONFIG_BOOTLOADER_MCUBOOT is not set",
                "# CONFIG_USE_DT_CODE_PARTITION is not set",
                "CONFIG_FLASH_LOAD_OFFSET=0x1000",
                "CONFIG_UART_PIPE=y",
                "# CONFIG_UART_CONSOLE is not set",
                "# CONFIG_CONSOLE is not set",
                "# CONFIG_PRINTK is not set",
                "CONFIG_HWINFO=y",
                "# CONFIG_BOOT_BANNER is not set",
                "# CONFIG_TEST_LOGGING_DEFAULTS is not set",
                "# CONFIG_LOG is not set",
                "CONFIG_BT=y",
                "CONFIG_BT_PERIPHERAL=y",
                "CONFIG_BT_GATT_DYNAMIC_DB=y",
                "CONFIG_BT_HCI=y",
                "CONFIG_BT_HCI_HOST=y",
                "CONFIG_BT_LL_SW_SPLIT=y",
                "CONFIG_HAS_BT_CTLR=y",
                "CONFIG_BT_CTLR_HCI=y",
            )
        )
        + "\n",
        encoding="utf-8",
    )

    values = parse_dotconfig(config)
    validate_required_config(values)
    assert validate_flash_segments([(0x1000, 0xDFFFF), (0x10001000, 0x10001010)]) == [
        (0x1000, 0xDFFFF)
    ]


@pytest.mark.parametrize(
    "symbol", ["CONFIG_CONSOLE", "CONFIG_PRINTK", "CONFIG_UART_CONSOLE", "CONFIG_LOG"]
)
def test_btp_build_rejects_text_output(symbol: str) -> None:
    values = dict(REQUIRED_CONFIG)
    values[symbol] = "y"

    with pytest.raises(FirmwareBuildError, match=f"{symbol}: expected n, found y"):
        validate_required_config(values)


@pytest.mark.parametrize("segments", [[(0x0, 0x1001)], [(0x1000, 0xE0001)], []])
def test_flash_validation_rejects_reserved_or_missing_application(
    segments: list[tuple[int, int]],
) -> None:
    with pytest.raises(FirmwareBuildError):
        _ = validate_flash_segments(segments)


def _image_inputs(tmp_path: Path, image_id: str = "nrf-multifunction-rf-v2-a") -> tuple[Path, Path]:
    slot = image_id[-1]
    declaration = tmp_path / f"{image_id}.json"
    declaration.write_text(json.dumps(multifunction_document(slot)), encoding="utf-8")
    profile = tmp_path / f"{image_id}-profile.json"
    profile.write_text(json.dumps(multifunction_profile_document(slot)), encoding="utf-8")
    return declaration, profile


def _mock_builder(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    declaration: Path,
    profile: Path,
    on_build: Callable[[int, dict[str, str]], None] | None = None,
) -> list[tuple[Path, Path | None, dict[str, str]]]:
    application = tmp_path / "zephyr" / firmware.APPLICATION_RELATIVE_PATH
    application.mkdir(parents=True)
    rendered = tmp_path / "symbols.conf"
    rendered.write_text(
        FirmwareImageRequest.load(declaration, profile).render_attestation_config(),
        encoding="utf-8",
    )
    symbols = parse_dotconfig(rendered)
    (application / "Kconfig").write_text(
        "\n".join("config " + name.removeprefix("CONFIG_") for name in symbols), encoding="utf-8"
    )
    write_fault_source_tree(tmp_path / "zephyr")
    west_workspace = tmp_path / "west-workspace"
    west_workspace.mkdir()
    (west_workspace / "zephyr").symlink_to(tmp_path / "zephyr", target_is_directory=True)
    calls: list[tuple[Path, Path | None, dict[str, str]]] = []

    def run_build(command: list[str], **_kwargs: object) -> None:
        build_root = Path(command[command.index("--build-dir") + 1])
        config_argument = next(value for value in command if value.startswith("-DEXTRA_CONF_FILE="))
        configs = config_argument.removeprefix("-DEXTRA_CONF_FILE=").split(";")
        staging = Path(configs[1]) if len(configs) == 2 else None
        values = dict(DK_REQUIRED_CONFIG)
        if staging is not None:
            values.update(parse_dotconfig(staging))
        if values.get("CONFIG_BTTESTER_NOTIFY_OBSERVATION") == "y":
            values["CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER"] = "y"
        calls.append((build_root, staging, dict(values)))
        if on_build is not None:
            on_build(len(calls), values)
        slot = json.loads(values.get("CONFIG_BTTESTER_FIXTURE_IMAGE_SHA256", '"' + "0" * 64 + '"'))
        _write_artifacts(build_root, slot)
        (build_root / "zephyr" / ".config").write_text(
            "\n".join(
                f"# {name} is not set" if value == "n" else f"{name}={value}"
                for name, value in values.items()
            ),
            encoding="utf-8",
        )

    monkeypatch.setattr(firmware, "verify_firmware_sources", lambda *_args: 1)
    monkeypatch.setattr(firmware, "verify_host_tools", lambda *_args: None)
    monkeypatch.setattr(firmware, "_build_environment", lambda *_args: {})
    monkeypatch.setattr(firmware, "_run_build", run_build)
    return calls


@pytest.mark.parametrize("fault", [False, True])
def test_two_pass_builder_accepts_caller_family_without_rf_admission(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fault: bool
) -> None:
    document, profile_document = caller_owned_documents(fault=fault)
    declaration, profile = tmp_path / "image.json", tmp_path / "profile.json"
    _ = declaration.write_text(json.dumps(document), encoding="utf-8")
    _ = profile.write_text(json.dumps(profile_document), encoding="utf-8")
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    manifest = firmware.build_firmware(
        _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
    )
    receipt = load_json_object(manifest)
    request = json_object(receipt["image_request"])
    identity = json_object(json_object(receipt["attestation"])["installed_identity"])
    assert manifest.parent.name == "lab-image"
    assert len(calls) == 2
    assert identity["image_id"] == "lab-image" and identity["image_version"] == "7"
    assert identity["capabilities"] == ["lab-observation"]
    assert request["settings"] == document["settings"]
    for _, _, resolved in calls:
        assert resolved["CONFIG_BT_MAX_CONN"] == "1" and resolved["CONFIG_BT_EATT"] == "n"
        if fault:
            assert resolved[REGRESSION_SETTING] == "n"


@pytest.mark.parametrize("mutation", ["replace", "delete"])
def test_declaration_two_pass_build_uses_exact_input_snapshots(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    image_id = "nrf-multifunction-rf-v2-a"
    declaration, profile = _image_inputs(tmp_path, image_id)
    selected = json.loads(declaration.read_bytes())
    declaration_bytes, profile_bytes = declaration.read_bytes(), profile.read_bytes()

    def mutate_source(call: int, _values: dict[str, str]) -> None:
        if call == 1:
            if mutation == "replace":
                declaration.write_text('{"image_id":"wrong"}', encoding="utf-8")
                profile.write_text('{"profile_id":"wrong"}', encoding="utf-8")
            else:
                declaration.unlink()
                profile.unlink()

    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile, mutate_source)
    manifest_path = firmware.build_firmware(
        _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
    )
    build_root = tmp_path / "build/images" / image_id
    assert manifest_path == build_root / "nrftest-build-manifest.json"
    assert len(calls) == 2
    first_values, second_values = calls[0][2], calls[1][2]
    digest_symbol = "CONFIG_BTTESTER_FIXTURE_IMAGE_SHA256"
    assert {**first_values, digest_symbol: second_values[digest_symbol]} == second_values
    assert json.loads(first_values[digest_symbol]) == ATTESTATION_ZERO_DIGEST
    manifest = json.loads(manifest_path.read_bytes())
    request = manifest["image_request"]
    assert request["image_id"] == image_id
    assert request["fixture_role"] == selected["fixture_role"]
    assert request["settings"] == selected["settings"]
    assert request["capabilities"] == selected["capabilities"]
    for name, content, source in (
        ("declaration", declaration_bytes, declaration),
        ("rf_profile", profile_bytes, profile),
    ):
        provenance = request[name]
        assert provenance["source_path"] == str(source)
        assert provenance["sha256"] == hashlib.sha256(content).hexdigest()
        assert (build_root / provenance["snapshot_path"]).read_bytes() == content
    attestation = manifest["attestation"]
    identity = attestation["installed_identity"]
    assert identity["image_sha256"] == attestation["normalized_image_sha256"]
    assert identity["profile_id"] == request["profile_id"]
    assert identity["service_uuid"] == request["service_uuid"]
    assert identity["local_name"] == request["local_name"]
    assert identity["capabilities"] == request["capabilities"]
    assert "cancellation" not in identity["capabilities"]
    for name, value in selected["settings"].items():
        assert attestation["validated_config"][name] == value
    assert attestation["profile_sha256"] == hashlib.sha256(profile_bytes).hexdigest()
    assert calls[0][1] == calls[1][1]
    assert not _staging_path(calls[0]).parent.exists()


@pytest.mark.parametrize("failure_pass", [1, 2])
@pytest.mark.parametrize("setting", ["CONFIG_BT_MAX_CONN", "CONFIG_BT_EATT", REGRESSION_SETTING])
def test_caller_owned_fault_build_cannot_bypass_resolved_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_pass: int, setting: str
) -> None:
    document, profile_document = caller_owned_documents(fault=True)
    declaration, profile = tmp_path / "image.json", tmp_path / "profile.json"
    _ = declaration.write_text(json.dumps(document), encoding="utf-8")
    _ = profile.write_text(json.dumps(profile_document), encoding="utf-8")

    def unsafe(call: int, values: dict[str, str]) -> None:
        if call == failure_pass:
            values[setting] = "2" if setting == "CONFIG_BT_MAX_CONN" else "y"

    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile, unsafe)
    with pytest.raises(FirmwareBuildError, match=setting):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert len(calls) == failure_pass
    assert not (calls[0][0] / "nrftest-build-manifest.json").exists()


@pytest.mark.parametrize("failure_pass", [1, 2])
def test_v2_rejects_obsolete_read_hold_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_pass: int
) -> None:
    declaration, profile = _image_inputs(tmp_path)

    def leak(call: int, values: dict[str, str]) -> None:
        if call == failure_pass:
            values["CONFIG_BTTESTER_GATT_READ_HOLD"] = "y"

    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile, leak)
    with pytest.raises(FirmwareBuildError, match="obsolete read-hold"):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert len(calls) == failure_pass
    assert not (calls[0][0] / "nrftest-build-manifest.json").exists()
    assert not _staging_path(calls[0]).parent.exists()


@pytest.mark.parametrize("observed", [False, True])
@pytest.mark.parametrize("failure_pass", [1, 2])
@pytest.mark.parametrize(
    "mutation",
    ["none", "capability", "tester", "hook-missing", "hook-wrong", "multiple", "flush"],
)
def test_compiled_notification_capability_truth_in_each_pass(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    observed: bool,
    failure_pass: int,
    mutation: str,
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    document = multifunction_document("a")
    if not observed:
        document["capabilities"] = [
            cap for cap in document["capabilities"] if cap != NOTIFICATION_OBSERVATION_CAPABILITY
        ]
        for key, _ in NOTIFICATION_OBSERVATION_SETTINGS:
            document["settings"].pop(key, None)
    declaration.write_text(json.dumps(document), encoding="utf-8")

    def resolve(call: int, values: dict[str, str]) -> None:
        # Kconfig defaults from the installed transport remain y/1.
        values.update(
            {
                "CONFIG_BT_GATT_NOTIFY_MULTIPLE": "y",
                "CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS": "1",
                "CONFIG_BTTESTER_NOTIFY_OBSERVATION": "y" if observed else "n",
                "CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER": "y" if observed else "n",
            }
        )
        if call != failure_pass:
            return
        if mutation == "capability":
            if observed:
                values["CONFIG_BTTESTER_FIXTURE_CAPABILITY_COUNT"] = "14"
                values["CONFIG_BTTESTER_FIXTURE_CAPABILITY_14"] = '""'
            else:
                values["CONFIG_BTTESTER_FIXTURE_CAPABILITY_COUNT"] = "15"
                values["CONFIG_BTTESTER_FIXTURE_CAPABILITY_14"] = json.dumps(
                    NOTIFICATION_OBSERVATION_CAPABILITY
                )
        elif mutation == "tester":
            values["CONFIG_BTTESTER_NOTIFY_OBSERVATION"] = "n" if observed else "y"
        elif mutation == "hook-missing":
            values.pop("CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER")
        elif mutation == "hook-wrong":
            values["CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER"] = "n" if observed else "y"
        elif mutation == "multiple":
            values["CONFIG_BT_GATT_NOTIFY_MULTIPLE"] = "n"
        elif mutation == "flush":
            values["CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS"] = "0"

    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile, resolve)
    accepted = mutation == "none" or (not observed and mutation == "hook-missing")
    if accepted:
        manifest = load_json_object(
            firmware.build_firmware(
                _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
            )
        )
        identity = json_object(json_object(manifest["attestation"])["installed_identity"])
        assert identity["capabilities"] == document["capabilities"]
        assert len(calls) == 2
    else:
        with pytest.raises(FirmwareBuildError):
            firmware.build_firmware(
                _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
            )
        assert len(calls) == failure_pass
        assert not (calls[0][0] / "nrftest-build-manifest.json").exists()


def test_observer_request_rejects_source_missing_the_optional_tester_symbol(tmp_path: Path) -> None:
    declaration, profile = _image_inputs(tmp_path)
    base = multifunction_document("a")
    base["capabilities"] = [
        cap for cap in base["capabilities"] if cap != NOTIFICATION_OBSERVATION_CAPABILITY
    ]
    for key, _ in NOTIFICATION_OBSERVATION_SETTINGS:
        base["settings"].pop(key, None)
    declaration.write_text(json.dumps(base), encoding="utf-8")
    request = FirmwareImageRequest.load(declaration, profile)
    generated = tmp_path / "rendered.conf"
    application = tmp_path / "tester"
    application.mkdir()
    # This source exposes only the base image symbols without notification observation.
    generated.write_text(request.render_attestation_config(), encoding="utf-8")
    symbols = parse_dotconfig(generated)
    (application / "Kconfig").write_text(
        "\n".join("config " + name.removeprefix("CONFIG_") for name in symbols), encoding="utf-8"
    )
    _require_attestation_symbols(application, generated)
    declaration.write_text(json.dumps(multifunction_document("a")), encoding="utf-8")
    generated.write_text(
        FirmwareImageRequest.load(declaration, profile).render_attestation_config(),
        encoding="utf-8",
    )
    with pytest.raises(FirmwareBuildError, match="CONFIG_BTTESTER_NOTIFY_OBSERVATION"):
        _require_attestation_symbols(application, generated)


@pytest.mark.parametrize("enabled", [False, True])
def test_compiled_observer_cannot_lie_even_with_matching_rendered_profile(
    tmp_path: Path, enabled: bool
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    generated = tmp_path / "rendered.conf"
    generated.write_text(
        FirmwareImageRequest.load(declaration, profile).render_attestation_config(),
        encoding="utf-8",
    )
    values = parse_dotconfig(generated)
    values.update(dict(NOTIFICATION_OBSERVATION_SETTINGS))
    values["CONFIG_BTTESTER_NOTIFY_OBSERVATION"] = "y" if enabled else "n"
    values["CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER"] = "y" if enabled else "n"
    if enabled:
        values["CONFIG_BTTESTER_FIXTURE_CAPABILITY_COUNT"] = "14"
        values["CONFIG_BTTESTER_FIXTURE_CAPABILITY_14"] = '""'
    # Mirror the forgery in the generated profile to exercise truth, not simple equality.
    generated.write_text(
        "\n".join(f"{key}={value}" for key, value in values.items()), encoding="utf-8"
    )
    with pytest.raises(FirmwareBuildError, match="capability must match"):
        validate_attestation_config(values, generated, NRF52840DK_TARGET)


def test_multifunction_two_pass_build_preserves_exact_identity_and_source_audit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    declaration, profile = _image_inputs(tmp_path, "nrf-multifunction-rf-v2-b")
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    manifest_path = firmware.build_firmware(
        _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
    )
    manifest = json.loads(manifest_path.read_bytes())
    assert len(calls) == 2
    assert manifest["image_request"]["fixture_role"] == "multifunction-rf"
    identity = manifest["attestation"]["installed_identity"]
    assert identity["profile_id"] == "nrf52840-multifunction-v2-b"
    assert identity["local_name"] == "RF-Test-B"
    assert identity["capabilities"] == multifunction_document()["capabilities"]
    audit = manifest["zephyr"]["source_audit"]
    assert audit["dirty"] is False
    assert audit["evidence"] == "clean-input-audit"
    snapshot = manifest_path.parent / audit["snapshot_path"]
    assert hashlib.sha256(snapshot.read_bytes()).hexdigest() == audit["snapshot_sha256"]
    assert audit["schema_version"] == firmware.SOURCE_AUDIT_SCHEMA
    assert audit["source_roots"] == list(firmware.SOURCE_AUDIT_ROOTS)
    assert {entry["path"] for entry in audit["files"]} >= firmware.FAULT_SOURCE_REQUIRED_FILES
    assert audit["upstream_lock_sha256"] == firmware.sha256_file(firmware.LOCK_PATH)
    assert (manifest_path.parent / "tester-local-changes.patch").read_bytes() == b""
    archive_path = manifest_path.parent / "tester-source-inputs.zip"
    assert (
        hashlib.sha256(archive_path.read_bytes()).hexdigest() == audit["source_archive"]["sha256"]
    )
    with zipfile.ZipFile(archive_path) as archive:
        assert archive.namelist() == [entry["path"] for entry in audit["files"]]
        for entry in audit["files"]:
            content = archive.read(entry["path"])
            assert len(content) == entry["size"]
            assert hashlib.sha256(content).hexdigest() == entry["sha256"]


@pytest.mark.parametrize("failure_pass", [1, 2])
@pytest.mark.parametrize(
    "setting",
    [
        *dict(MULTIFUNCTION_SETTINGS),
        REGRESSION_SETTING,
    ],
)
@pytest.mark.parametrize("mutation", ["wrong", "missing"])
def test_multifunction_rejects_unresolved_settings_in_both_passes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_pass: int, setting: str, mutation: str
) -> None:
    declaration, profile = _image_inputs(tmp_path, "nrf-multifunction-rf-v2-b")

    def leak(call: int, values: dict[str, str]) -> None:
        if call == failure_pass:
            if mutation == "missing":
                values.pop(setting)
            else:
                values[setting] = "wrong"

    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile, leak)
    with pytest.raises(FirmwareBuildError, match=setting):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert len(calls) == failure_pass
    assert not (calls[0][0] / "nrftest-build-manifest.json").exists()


@pytest.mark.parametrize("failure_pass", [1, 2])
@pytest.mark.parametrize(
    "mutation",
    [
        "edit",
        "add",
        "delete",
        "head",
        "status",
        "patch",
        "config",
        "overlay",
        "lock",
        "host-att",
        "host-header",
        "host-include",
        "host-kconfig",
        "public-header",
    ],
)
def test_source_drift_fails_closed_before_next_pass_or_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure_pass: int, mutation: str
) -> None:
    declaration, profile = _image_inputs(tmp_path, "nrf-multifunction-rf-v2-b")
    application = tmp_path / "zephyr" / firmware.APPLICATION_RELATIVE_PATH
    lock = tmp_path / "upstream.lock.toml"
    lock.write_bytes(firmware.LOCK_PATH.read_bytes())
    monkeypatch.setattr(firmware, "LOCK_PATH", lock)
    target = replace(
        NRF52840DK_TARGET, config_path=tmp_path / "config.conf", overlay_path=tmp_path / "overlay"
    )
    target.config_path.write_text("config", encoding="utf-8")
    target.overlay_path.write_text("overlay", encoding="utf-8")
    monkeypatch.setitem(firmware.FIRMWARE_TARGETS, target.name, target)

    def mutate(call: int, _values: dict[str, str]) -> None:
        if call != failure_pass:
            return
        if mutation == "edit":
            path = application / "Kconfig"
            path.write_bytes(path.read_bytes() + b"\n")
        elif mutation == "add":
            (application / "extra.c").write_bytes(b"extra")
        elif mutation == "delete":
            (application / "Kconfig").unlink()
        elif mutation in {
            "host-att",
            "host-header",
            "host-include",
            "host-kconfig",
            "public-header",
        }:
            relative = {
                "host-att": "subsys/bluetooth/host/att.c",
                "host-header": "subsys/bluetooth/host/att_fault.h",
                "host-include": "subsys/bluetooth/host/att_fault.inc",
                "host-kconfig": "subsys/bluetooth/host/Kconfig",
                "public-header": "include/zephyr/bluetooth/att.h",
            }[mutation]
            path = tmp_path / "zephyr" / relative
            path.write_bytes(path.read_bytes() + b"changed host input")
        elif mutation in {"config", "overlay", "lock"}:
            path = (
                lock
                if mutation == "lock"
                else target.config_path
                if mutation == "config"
                else target.overlay_path
            )
            path.write_bytes(b"changed")
        else:
            original = firmware._git_bytes

            def changed(root: Path, *args: str) -> bytes:
                if mutation == "head" and args[0] == "rev-parse":
                    return b"a" * 40
                if mutation == "status" and args[0] == "status":
                    return b" M tests/bluetooth/tester/Kconfig\0"
                if mutation == "patch" and args[0] == "diff":
                    return b"changed patch"
                return original(root, *args)

            monkeypatch.setattr(firmware, "_git_bytes", changed)

    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile, mutate)
    with pytest.raises(FirmwareBuildError, match="drift"):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert len(calls) == failure_pass
    assert not (calls[0][0] / "nrftest-build-manifest.json").exists()
    assert not _staging_path(calls[0]).parent.exists()


@pytest.mark.parametrize("location", ["images", "image-root", "config", "manifest", "snapshot"])
def test_image_build_rejects_existing_linked_output_without_writes(
    tmp_path: Path, location: str
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    build_root = tmp_path / "build/images/nrf-multifunction-rf-v2-a"
    build_root.mkdir(parents=True)
    external = tmp_path / "external"
    external.mkdir()
    sentinel = external / "sentinel"
    sentinel.write_bytes(b"must not change")
    if location == "images":
        build_root.rmdir()
        build_root.parent.rmdir()
        link = build_root.parent
        destination = external
    elif location == "image-root":
        build_root.rmdir()
        link = build_root
        destination = external
    elif location == "config":
        (build_root / "zephyr").mkdir()
        link = build_root / "zephyr/.config"
        destination = sentinel
    elif location == "manifest":
        link = build_root / "nrftest-build-manifest.json"
        destination = sentinel
    else:
        link = build_root / "rf-profile.json"
        destination = sentinel
    old = build_root / "nrftest-build-manifest.json"
    if location in {"config", "snapshot"}:
        old.write_bytes(b"previous success")
    try:
        link.symlink_to(destination, target_is_directory=destination.is_dir())
    except OSError:
        pytest.skip("symlink creation is unavailable")
    with pytest.raises(FirmwareBuildError, match="linked"):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert sentinel.read_bytes() == b"must not change"
    assert link.is_symlink()
    if location in {"config", "snapshot"}:
        assert not old.exists()


def test_replaced_hard_link_is_rejected_before_truncation(tmp_path: Path) -> None:
    external = tmp_path / "external"
    external.write_bytes(b"unchanged")
    output = tmp_path / "fixture-attestation.conf"
    output.hardlink_to(external)
    with pytest.raises(FirmwareBuildError, match="linked"):
        firmware._safe_write(output, b"new candidate")
    assert external.read_bytes() == b"unchanged"


@pytest.mark.parametrize("preexisting", [False, True])
def test_two_pass_build_accepts_generated_syscall_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, preexisting: bool
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    build_root = tmp_path / "build/images/nrf-multifunction-rf-v2-a"
    syscall_source = tmp_path / "include/zephyr/drivers/i2c_target.h"
    syscall_source.parent.mkdir(parents=True)
    syscall_source.write_text("/* syscall source */\n", encoding="utf-8")
    syscall_link = (
        build_root / "zephyr/misc/generated/syscalls_links/include_zephyr_drivers_i2c_target"
    )

    def generate_syscall_link(_call: int, _values: dict[str, str]) -> None:
        syscall_link.parent.mkdir(parents=True, exist_ok=True)
        if not syscall_link.is_symlink():
            try:
                syscall_link.symlink_to(syscall_source)
            except OSError:
                pytest.skip("symlink creation is unavailable")

    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile, generate_syscall_link)
    if preexisting:
        generate_syscall_link(0, {})
    manifest_path = firmware.build_firmware(
        _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
    )
    assert len(calls) == 2
    assert manifest_path.is_file()
    assert syscall_link.is_symlink()
    assert syscall_link.read_bytes() == syscall_source.read_bytes()
    manifest = json.loads(manifest_path.read_bytes())
    assert (
        manifest["attestation"]["installed_identity"]["image_sha256"]
        == (manifest["attestation"]["normalized_image_sha256"])
    )


@pytest.mark.parametrize(
    "relative_path",
    [
        "zephyr/.config",
        "zephyr/zephyr.elf",
        "zephyr/zephyr.hex",
        "zephyr/zephyr.bin",
        "fixture-attestation.conf",
        "nrftest-build-manifest.json",
        "image-declaration.json",
        "rf-profile.json",
    ],
)
def test_build_rejects_consumed_or_published_symlink_after_first_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative_path: str
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    run_build = firmware._run_build
    external = tmp_path / "external-artifact"

    def link_output(command: list[str], *, cwd: Path, environment: Mapping[str, str]) -> None:
        run_build(command, cwd=cwd, environment=environment)
        path = calls[-1][0] / relative_path
        if path.exists():
            path.rename(external)
        else:
            external.write_bytes(b"must not change")
        try:
            path.symlink_to(external)
        except OSError:
            pytest.skip("symlink creation is unavailable")

    monkeypatch.setattr(firmware, "_run_build", link_output)
    with pytest.raises(FirmwareBuildError, match="linked") as error:
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert str(Path(relative_path)) in str(error.value)
    assert len(calls) == 1
    assert (calls[0][0] / relative_path).is_symlink()
    assert not _staging_path(calls[0]).parent.exists()
    if relative_path != "nrftest-build-manifest.json":
        assert not (calls[0][0] / "nrftest-build-manifest.json").exists()


@pytest.mark.parametrize("failure", ["profile-id", "read-hold", "target", "board"])
def test_invalid_image_request_fails_before_any_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, failure: str
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    document = json.loads(declaration.read_bytes())
    if failure == "profile-id":
        document["profile_id"] = "mismatched"
    elif failure == "read-hold":
        document["settings"]["CONFIG_BTTESTER_GATT_READ_HOLD"] = "y"
    elif failure == "board":
        document["board"] = "unsupported/board"
    declaration.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(
        firmware,
        "verify_firmware_sources",
        lambda *_args: pytest.fail("preflight should fail first"),
    )
    with pytest.raises(FirmwareBuildError):
        firmware.build_firmware(
            _build_settings(tmp_path),
            target_name="pca10059" if failure == "target" else None,
            image_declaration=declaration,
            rf_profile=profile,
        )
    assert not (tmp_path / "build").exists()


@pytest.mark.parametrize(
    "arguments",
    [
        {"image_declaration": Path("image.json")},
        {"rf_profile": Path("profile.json")},
    ],
)
def test_image_api_requires_declaration_profile_pair(arguments: ImageRequestPaths) -> None:
    with pytest.raises(FirmwareBuildError):
        firmware.build_firmware({}, **arguments)


def test_image_cli_accepts_explicit_declaration_profile_paths() -> None:
    parser = firmware._parser()
    arguments = parser.parse_args(
        ["--image-declaration", "image.json", "--rf-profile", "profile.json"]
    )
    assert arguments.image_declaration == Path("image.json")
    assert arguments.rf_profile == Path("profile.json")
    assert arguments.target is None
    assert parser.parse_args([]).image_declaration is None


@pytest.mark.parametrize(
    "arguments",
    [
        ["--image-declaration", "image.json"],
        ["--rf-profile", "profile.json"],
    ],
)
def test_image_cli_rejects_incomplete_requests(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str], arguments: list[str]
) -> None:
    monkeypatch.setattr(firmware.sys, "argv", ["build_firmware", *arguments])
    monkeypatch.setattr(firmware, "resolve_current_settings", lambda *_args, **_kwargs: {})
    assert firmware.main() == 2
    assert "must be supplied together" in capsys.readouterr().err


@pytest.mark.parametrize(
    "removed_arguments",
    [
        ["--allow-local-tester-changes"],
        ["--attestation-profile", "obsolete-v1.conf"],
    ],
)
def test_v1_fault_cli_cannot_bypass_declaration_policy(removed_arguments: list[str]) -> None:
    with pytest.raises(SystemExit):
        firmware._parser().parse_args(
            [
                "--image-declaration",
                "image.json",
                "--rf-profile",
                "profile.json",
                *removed_arguments,
            ]
        )


@pytest.mark.parametrize(
    "status",
    [
        b" M tests/bluetooth/tester/Kconfig\0",
        b"M  tests/bluetooth/tester/src/btp_gatt.c\0",
        b"MM subsys/bluetooth/host/att.c\0",
        b"?? tests/bluetooth/tester/read_hold/main.c\0",
        b"A  subsys/bluetooth/host/att_fault.c\0",
        b" D tests/bluetooth/tester/Kconfig\0",
        b"R  tests/bluetooth/tester/Kconfig\0old\0",
    ],
)
def test_no_dirty_checkout_can_authorize_a_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, status: bytes
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    original = firmware._git_bytes
    monkeypatch.setattr(
        firmware,
        "_git_bytes",
        lambda root, *args: status if args[0] == "status" else original(root, *args),
    )
    root = tmp_path / "build/images/nrf-multifunction-rf-v2-a"
    root.mkdir(parents=True)
    manifest = root / "nrftest-build-manifest.json"
    manifest.write_bytes(b"old success")
    with pytest.raises(FirmwareBuildError, match="clean locked"):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert not manifest.exists()
    assert not calls


def test_images_a_b_and_unattested_transport_outputs_are_isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    declaration_a, profile_a = _image_inputs(tmp_path)
    declaration_b, profile_b = _image_inputs(tmp_path, "nrf-multifunction-rf-v2-b")
    calls = _mock_builder(tmp_path, monkeypatch, declaration_a, profile_a)
    settings = _build_settings(tmp_path)
    a = firmware.build_firmware(settings, image_declaration=declaration_a, rf_profile=profile_a)
    a_bytes = a.read_bytes()
    b = firmware.build_firmware(settings, image_declaration=declaration_b, rf_profile=profile_b)
    b_bytes = b.read_bytes()
    transport = firmware.build_firmware(settings, NRF52840DK_TARGET.name)
    assert a.parent.name == "nrf-multifunction-rf-v2-a"
    assert b.parent.name == "nrf-multifunction-rf-v2-b"
    assert transport.parent == tmp_path / "build" / NRF52840DK_TARGET.output_directory
    assert a.read_bytes() == a_bytes and b.read_bytes() == b_bytes
    assert calls[0][1] != calls[2][1] and calls[4][1] is None
    assert all(staging is None or not staging.parent.exists() for _, staging, _ in calls)

    def fail(*_args: object) -> None:
        raise SetupError("upstream verification failed")

    monkeypatch.setattr(firmware, "verify_firmware_sources", fail)
    with pytest.raises(SetupError):
        firmware.build_firmware(settings, image_declaration=declaration_a, rf_profile=profile_a)
    assert not a.exists()
    assert b.read_bytes() == b_bytes and transport.exists()


@pytest.mark.parametrize(
    "relative",
    [
        "subsys/bluetooth/host/att.c",
        "subsys/bluetooth/host/att_fault.h",
        "subsys/bluetooth/host/att_fault.inc",
        "include/zephyr/bluetooth/att.h",
    ],
)
def test_attested_build_requires_host_fault_inventory_before_compilation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, relative: str
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    (tmp_path / "zephyr" / relative).unlink()
    with pytest.raises(FirmwareBuildError, match="source inventory omits fault inputs"):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert calls == []
    assert not (
        tmp_path / "build/images/nrf-multifunction-rf-v2-a/nrftest-build-manifest.json"
    ).exists()


def test_candidate_build_keeps_setup_clean_gate_for_untracked_read_hold(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from tools import setup_upstream

    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    (tmp_path / "zephyr/.git").mkdir()
    pins = firmware.load_upstream_pins()

    repository = Mock(
        origin_url=pins.zephyr.repository,
        head_sha=pins.zephyr.commit,
        status_porcelain="?? tests/bluetooth/tester/read_hold/main.c",
    )
    monkeypatch.setattr(
        setup_upstream.GitRepository,
        "open",
        staticmethod(lambda path: repository),
    )
    monkeypatch.setattr(setup_upstream, "_require_commands", lambda: None)
    monkeypatch.setattr(firmware, "verify_firmware_sources", setup_upstream.verify_firmware_sources)
    settings = _build_settings(tmp_path)
    root = tmp_path / "build/images/nrf-multifunction-rf-v2-a"
    root.mkdir(parents=True)
    manifest = root / "nrftest-build-manifest.json"
    manifest.write_bytes(b"previous success")
    with pytest.raises(SetupError, match="read_hold/main.c"):
        firmware.build_firmware(settings, image_declaration=declaration, rf_profile=profile)
    assert not calls
    assert not manifest.exists()


def test_firmware_rechecks_west_before_publishing_without_autopts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from tools import setup_upstream

    pins = firmware.load_upstream_pins()
    declaration, profile = _image_inputs(tmp_path)
    zephyr = Mock(
        origin_url=pins.zephyr.repository, head_sha=pins.zephyr.commit, status_porcelain=""
    )
    module = Mock(head_sha="locked", status_porcelain="")
    module.resolve.return_value = "locked"

    def change_module(pass_number: int, _values: dict[str, str]) -> None:
        if pass_number == 2:
            module.status_porcelain = " M module.c"

    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile, change_module)
    workspace = tmp_path / "west-workspace"
    (workspace / setup_upstream.SOURCES_READY_MARKER).write_text(
        f"zephyr={pins.zephyr.commit}\n", encoding="utf-8"
    )
    repositories = {
        tmp_path / "zephyr": zephyr,
        workspace / "zephyr": zephyr,
        workspace / "hal": module,
    }
    monkeypatch.setattr(
        setup_upstream.GitRepository, "open", staticmethod(repositories.__getitem__)
    )
    monkeypatch.setattr(setup_upstream, "_require_commands", lambda: None)
    monkeypatch.setattr(
        setup_upstream, "_capture", Mock(return_value=f"hal|{workspace / 'hal'}|pin")
    )
    monkeypatch.setattr(setup_upstream, "_validate_sdk", Mock())
    monkeypatch.setattr(firmware, "verify_firmware_sources", setup_upstream.verify_firmware_sources)

    with pytest.raises(SetupError, match="West project hal contains local changes"):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert len(calls) == 2
    assert module.resolve.call_count == 2
    assert not (calls[0][0] / "nrftest-build-manifest.json").exists()


@pytest.mark.parametrize("mutation", ["extra", "changed-pair", "linked"])
def test_manifest_rechecks_final_artifacts_after_source_verification(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)

    def late_change(*_args: object) -> None:
        if len(calls) != 2:
            return
        directory = calls[-1][0] / "zephyr"
        path = directory / "zephyr.hex"
        if mutation == "linked":
            original = path.rename(tmp_path / "saved.hex")
            path.symlink_to(original)
            return
        image = IntelHex(str(path))
        if mutation == "extra":
            image[0x10001000] = 1
        else:
            binary = directory / "zephyr.bin"
            binary.write_bytes(b"X" + binary.read_bytes()[1:])
            image[0] = ord("X")
        image.write_hex_file(str(path))

    monkeypatch.setattr(firmware, "verify_firmware_sources", late_change)
    with pytest.raises(FirmwareBuildError, match="HEX|normalized|linked"):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert len(calls) == 2
    assert not (calls[0][0] / "nrftest-build-manifest.json").exists()


def test_two_pass_build_rejects_normalized_content_drift(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    declaration, profile = _image_inputs(tmp_path)
    calls = _mock_builder(tmp_path, monkeypatch, declaration, profile)
    run_build = firmware._run_build

    def change_content(command: list[str], *, cwd: Path, environment: Mapping[str, str]) -> None:
        run_build(command, cwd=cwd, environment=environment)
        if len(calls) == 2:
            output = calls[-1][0] / "zephyr"
            binary = (output / "zephyr.bin").read_bytes() + b"changed non-slot content"
            (output / "zephyr.bin").write_bytes(binary)
            image = IntelHex()
            image.frombytes(binary, offset=NRF52840DK_TARGET.application_start)
            image.write_hex_file(str(output / "zephyr.hex"))

    monkeypatch.setattr(firmware, "_run_build", change_content)
    with pytest.raises(FirmwareBuildError, match="normalized image SHA-256 changed between"):
        firmware.build_firmware(
            _build_settings(tmp_path), image_declaration=declaration, rf_profile=profile
        )
    assert len(calls) == 2
    assert not (calls[0][0] / "nrftest-build-manifest.json").exists()
    assert not _staging_path(calls[0]).parent.exists()
