from __future__ import annotations

import hashlib
import io
import json
import zipfile
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from unittest.mock import patch

import pytest
from intelhex import IntelHex

from tests.unit.test_firmware_image import (
    caller_owned_documents,
    multifunction_document,
    multifunction_profile_document,
    write_fault_source_tree,
    write_sparse_dk_image,
)
from tools import build_firmware as firmware
from tools import export_fixture_contract as exporter
from tools.build_firmware import (
    NRF52840DK_TARGET,
    FirmwareBuildError,
    _write_manifest,
    flash_segments_from_hex,
    parse_dotconfig,
    validate_attestation_config,
    validate_attested_artifacts,
)
from tools.firmware_image import REGRESSION_SETTING, FirmwareImageError, FirmwareImageRequest
from tools.multifunction_fixture_policy import MULTIFUNCTION_SETTINGS


@dataclass(frozen=True)
class BuildEvidence:
    manifest: Path
    declaration: Path
    profile: Path
    output: Path
    identity: dict[str, object]

    @property
    def root(self) -> Path:
        return self.manifest.parent

    def export(self, *, check: bool = False) -> dict[str, object]:
        return exporter.export_fixture_contract(
            self.manifest, self.declaration, self.profile, self.output, check=check
        )


def _json_write(path: Path, document: object) -> None:
    path.write_text(json.dumps(document, indent=2) + "\n", encoding="utf-8")


def _json_read(path: Path) -> dict[str, Any]:
    return json.loads(path.read_bytes())


def _hex_write(root: Path, binary: bytes) -> None:
    image = IntelHex()
    image.frombytes(binary, offset=NRF52840DK_TARGET.application_start)
    image.write_hex_file(str(root / "zephyr/zephyr.hex"))


def _build(
    parent: Path,
    image_id: str = "nrf-multifunction-rf-v2-a",
    *,
    local_name: str | None = None,
) -> BuildEvidence:
    """Synthetic artifacts and mocked Git only: no compiler or physical device."""
    parent.mkdir(parents=True, exist_ok=True)
    declaration = parent / "selected-image.json"
    profile = parent / "selected-profile.json"
    slot = image_id[-1]
    image = multifunction_document(slot)
    rf_profile = multifunction_profile_document(slot)
    if local_name is not None:
        rf_profile["advertising"]["local_name"] = local_name
    _json_write(declaration, image)
    _json_write(profile, rf_profile)
    request = FirmwareImageRequest.load(declaration, profile)
    root = parent / "build" / "images" / image_id
    digest = write_sparse_dk_image(root)
    (root / "zephyr/zephyr.elf").write_bytes(b"synthetic ELF for hash validation only")
    assert validate_attested_artifacts(root, NRF52840DK_TARGET, digest) == digest
    generated = root / "fixture-attestation.conf"
    generated.write_text(request.render_attestation_config(digest), encoding="utf-8")
    values = {**NRF52840DK_TARGET.required_config, **parse_dotconfig(generated)}
    if values.get("CONFIG_BTTESTER_NOTIFY_OBSERVATION") == "y":
        values["CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER"] = "y"
    (root / "zephyr/.config").write_text(
        "\n".join(
            f"# {name} is not set" if value == "n" else f"{name}={value}"
            for name, value in values.items()
        )
        + "\n",
        encoding="utf-8",
    )
    identity = validate_attestation_config(values, generated, NRF52840DK_TARGET)
    (root / "image-declaration.json").write_bytes(request.declaration_source.content)
    (root / "rf-profile.json").write_bytes(request.profile_source.content)
    source = parent / "source"
    application = source / firmware.APPLICATION_RELATIVE_PATH
    application.mkdir(parents=True)
    (application / "Kconfig").write_bytes(b"synthetic committed Tester input")
    write_fault_source_tree(source)
    pins = firmware.load_upstream_pins()
    with patch.object(
        firmware,
        "_git_bytes",
        side_effect=lambda _root, *args: (
            pins.zephyr.commit.encode() if args[0] == "rev-parse" else b""
        ),
    ):
        inputs = firmware._capture_build_inputs(source, NRF52840DK_TARGET, pins.zephyr.commit)
    inputs.publish(root)
    manifest = _write_manifest(
        root,
        flash_segments_from_hex(root / "zephyr/zephyr.hex"),
        values,
        NRF52840DK_TARGET,
        attestation_profile=profile,
        normalized_image_sha256=digest,
        installed_identity=identity,
        image_request=request.provenance(),
        build_inputs=inputs,
    )
    return BuildEvidence(manifest, declaration, profile, parent / "contract.json", identity)


@pytest.fixture
def build(tmp_path: Path) -> BuildEvidence:
    return _build(tmp_path)


def _mutate_manifest(build: BuildEvidence, mutate: Callable[[dict[str, Any]], None]) -> None:
    document = _json_read(build.manifest)
    mutate(document)
    _json_write(build.manifest, document)


def _refresh_artifact_entries(build: BuildEvidence) -> None:
    def refresh(document: dict[str, Any]) -> None:
        for entry in document["artifacts"]:
            content = (build.root / entry["path"]).read_bytes()
            entry.update(size=len(content), sha256=hashlib.sha256(content).hexdigest())

    _mutate_manifest(build, refresh)


def _assert_rejected(build: BuildEvidence, match: str | None = None) -> None:
    with pytest.raises(
        (exporter.FixtureContractError, FirmwareImageError, FirmwareBuildError), match=match
    ):
        build.export()
    assert not build.output.exists()


def test_generic_build_request_is_not_multifunction_contract_admission(tmp_path: Path) -> None:
    declaration, profile = caller_owned_documents(fault=True)
    declaration_path, profile_path = tmp_path / "image.json", tmp_path / "profile.json"
    _ = declaration_path.write_text(json.dumps(declaration), encoding="utf-8")
    _ = profile_path.write_text(json.dumps(profile), encoding="utf-8")
    _ = FirmwareImageRequest.load(declaration_path, profile_path)
    output = tmp_path / "contract.json"
    with pytest.raises(FirmwareImageError, match="image_id"):
        _ = exporter.export_fixture_contract(
            tmp_path / "unread-manifest.json", declaration_path, profile_path, output
        )
    assert not output.exists()


def test_synthetic_hex_bin_export_is_only_expected_identity(
    build: BuildEvidence, capsys: pytest.CaptureFixture[str]
) -> None:
    contract = build.export()
    assert contract == {**build.identity, "fixture_role": "multifunction-rf"}
    assert _json_read(build.output) == contract
    assert set(contract) == {
        "schema_version",
        "fixture_role",
        "image_id",
        "image_version",
        "image_sha256",
        "board",
        "profile_id",
        "local_name",
        "service_uuid",
        "capabilities",
    }
    assert "proof='expected-build-identity; installed-proof=none'" in capsys.readouterr().out
    content, mtime = build.output.read_bytes(), build.output.stat().st_mtime_ns
    assert build.export(check=True) == contract
    assert (build.output.read_bytes(), build.output.stat().st_mtime_ns) == (content, mtime)


@pytest.mark.parametrize("schema", [1, 2])
def test_tester_only_audit_cannot_authorize_v2_even_with_rehashed_inventory(
    build: BuildEvidence, schema: int
) -> None:
    def trim(document: dict[str, Any]) -> None:
        audit = document["zephyr"]["source_audit"]
        audit["schema_version"] = schema
        audit["files"] = [
            entry for entry in audit["files"] if entry["path"].startswith("tests/bluetooth/tester/")
        ]
        tree = json.dumps(audit["files"], sort_keys=True, separators=(",", ":")).encode()
        audit["inputs_sha256"] = hashlib.sha256(tree).hexdigest()

    _mutate_manifest(build, trim)
    _assert_rejected(build, "provenance|inventory")


@pytest.mark.parametrize(
    "relative",
    [
        "subsys/bluetooth/host/att.c",
        "subsys/bluetooth/host/att_fault.h",
        "subsys/bluetooth/host/att_fault.inc",
        "include/zephyr/bluetooth/att.h",
    ],
)
def test_export_rechecks_archived_host_bytes_not_just_tester(
    build: BuildEvidence, relative: str
) -> None:
    archive_path = build.root / "tester-source-inputs.zip"
    with zipfile.ZipFile(io.BytesIO(archive_path.read_bytes())) as archive:
        files = [(name, archive.read(name)) for name in archive.namelist()]
    with zipfile.ZipFile(archive_path, "w") as archive:
        for name, content in files:
            archive.writestr(name, content + b"changed" if name == relative else content)
    snapshot_path = build.root / "tester-source-snapshot.json"
    snapshot = _json_read(snapshot_path)
    content = archive_path.read_bytes()
    snapshot["source_archive"].update(sha256=hashlib.sha256(content).hexdigest(), size=len(content))
    _json_write(snapshot_path, snapshot)
    audit = {
        **snapshot,
        "snapshot_path": snapshot_path.name,
        "snapshot_sha256": hashlib.sha256(snapshot_path.read_bytes()).hexdigest(),
    }
    _mutate_manifest(build, lambda document: document["zephyr"].update(source_audit=audit))
    _assert_rejected(build, "Tester file SHA-256")


@pytest.mark.parametrize(("slot", "service"), [("a", "fd600000"), ("b", "fd700000")])
def test_multifunction_contract_export_and_check_preserve_exact_role(
    tmp_path: Path, slot: str, service: str
) -> None:
    build = _build(tmp_path, f"nrf-multifunction-rf-v2-{slot}")
    contract = build.export()
    assert contract == {**build.identity, "fixture_role": "multifunction-rf"}
    assert contract["capabilities"] == multifunction_document(slot)["capabilities"]
    assert contract["image_id"] == f"nrf-multifunction-rf-v2-{slot}"
    assert contract["profile_id"] == f"nrf52840-multifunction-v2-{slot}"
    assert contract["local_name"] == f"RF-Test-{slot.upper()}"
    assert contract["service_uuid"] == f"{service}-0000-4000-8000-000000000000"
    assert build.export(check=True) == contract


@pytest.mark.parametrize("slot", ["a", "b"])
def test_custom_profile_name_survives_export_and_must_match_manifest(
    tmp_path: Path, slot: str
) -> None:
    name = "Lab node 07"
    build = _build(tmp_path, f"nrf-multifunction-rf-v2-{slot}", local_name=name)
    assert build.identity["local_name"] == name
    assert build.export()["local_name"] == name
    assert build.export(check=True)["local_name"] == name

    manifest = _json_read(build.manifest)
    manifest["image_request"]["local_name"] = "Lab node 08"
    _json_write(build.manifest, manifest)
    with pytest.raises(exporter.FixtureContractError, match="image_request local_name"):
        build.export(check=True)


@pytest.mark.parametrize("role", ["read-only", "updates"])
def test_host_values_affect_only_the_profile_snapshot(build: BuildEvidence, role: str) -> None:
    original = FirmwareImageRequest.load(build.declaration, build.profile)
    profile = _json_read(build.profile)
    chars = profile["services"][0]["characteristics"]
    field = next(item for item in chars if item["role"] == role)
    if role == "updates":
        field = field["descriptors"][0]
        assert field["uuid"] == "00002901-0000-1000-8000-00805f9b34fb"
        assert bytes.fromhex(field["initial_value_hex"]) == b"Events"
    field["initial_value_hex"] = b"Changed".hex()
    _json_write(build.profile, profile)
    changed = FirmwareImageRequest.load(build.declaration, build.profile)
    assert changed.render_attestation_config() == original.render_attestation_config()
    _assert_rejected(build, match="rf-profile.json SHA-256")


@pytest.mark.parametrize("mutation", ["caps", "runtime", "timeout", "auth", "context", "roles"])
def test_multifunction_contract_rejects_wrong_declaration_config_and_profile(
    tmp_path: Path, mutation: str
) -> None:
    build = _build(tmp_path, "nrf-multifunction-rf-v2-b")
    if mutation == "caps":
        declaration = _json_read(build.declaration)
        declaration["capabilities"].reverse()
        _json_write(build.declaration, declaration)
    elif mutation in {"runtime", "timeout"}:
        setting = "CONFIG_BTTESTER_ATT_FAULT" if mutation == "runtime" else "CONFIG_BT_MAX_CONN"
        config = build.root / "zephyr/.config"
        wrong = "n" if mutation == "runtime" else "2"
        config.write_text(
            config.read_text(encoding="utf-8") + f"{setting}={wrong}\n", encoding="utf-8"
        )
    else:
        profile = _json_read(build.profile)
        if mutation == "auth":
            profile["services"][0]["characteristics"][0]["read_authorization"] = True
        elif mutation == "context":
            profile["read_authorization"] = False
        else:
            profile["services"][0]["characteristics"].pop(2)
        _json_write(build.profile, profile)
    _assert_rejected(build)


@pytest.mark.parametrize(
    "tamper", [None, "patch", "snapshot", "archive", "dirty", "tree", "missing", "revision", "lock"]
)
def test_export_requires_clean_locked_source_and_exact_archive(
    build: BuildEvidence, tamper: str | None
) -> None:
    if tamper in {"patch", "snapshot", "archive"}:
        path = (
            build.root
            / {
                "patch": "tester-local-changes.patch",
                "snapshot": "tester-source-snapshot.json",
                "archive": "tester-source-inputs.zip",
            }[tamper]
        )
        path.write_bytes(path.read_bytes() + b"\n")
    elif tamper is not None:

        def change(doc: dict[str, Any]) -> None:
            audit = doc["zephyr"]["source_audit"]
            if tamper == "missing":
                doc["zephyr"]["source_audit"] = None
            elif tamper == "revision":
                doc["zephyr"]["commit"] = "a" * 40
            else:
                key = {"dirty": "dirty", "tree": "inputs_sha256", "lock": "upstream_lock_sha256"}[
                    tamper
                ]
                audit[key] = True if tamper == "dirty" else "a" * 64

        _mutate_manifest(build, change)
    if tamper is None:
        assert build.export()["fixture_role"] == "multifunction-rf"
        assert build.export(check=True)["capabilities"] == multifunction_document()["capabilities"]
    else:
        _assert_rejected(build, "Tester|Zephyr")


@pytest.mark.parametrize("location", ["generated", "resolved", "manifest"])
@pytest.mark.parametrize(
    ("setting", "wrong"),
    [
        ("CONFIG_BTTESTER_ATT_FAULT", "n"),
        ("CONFIG_BT_MAX_CONN", "2"),
    ],
)
def test_v2_export_rejects_wrong_role_config(
    tmp_path: Path, location: str, setting: str, wrong: str
) -> None:
    build = _build(tmp_path)
    if location == "manifest":
        _mutate_manifest(
            build, lambda doc: doc["attestation"]["validated_config"].update({setting: wrong})
        )
    else:
        path = build.root / (
            "fixture-attestation.conf" if location == "generated" else "zephyr/.config"
        )
        path.write_text(path.read_text(encoding="utf-8") + f"{setting}={wrong}\n", encoding="utf-8")
    _assert_rejected(build)


@pytest.mark.parametrize("setting", [*dict(MULTIFUNCTION_SETTINGS), REGRESSION_SETTING])
def test_v2_export_rejects_missing_resolved_settings(tmp_path: Path, setting: str) -> None:
    build = _build(tmp_path)
    config = build.root / "zephyr/.config"
    config.write_text(
        "\n".join(
            line
            for line in config.read_text(encoding="utf-8").splitlines()
            if not line.startswith(setting + "=") and line != f"# {setting} is not set"
        )
        + "\n",
        encoding="utf-8",
    )
    _assert_rejected(build, setting)


@pytest.mark.parametrize("mutation", ["role", "auth", "context"])
def test_export_rejects_wrong_role_or_raw_authorization(tmp_path: Path, mutation: str) -> None:
    build = _build(tmp_path)
    if mutation == "role":
        document = _json_read(build.declaration)
        document["fixture_role"] = "diagnostic-watchdog"
        _json_write(build.declaration, document)
    else:
        profile = _json_read(build.profile)
        if mutation == "context":
            profile["services"][0]["read_authorization"] = True
        else:
            chars = profile["services"][0]["characteristics"]
            chars[0]["read_authorization"] = True
        _json_write(build.profile, profile)
    _assert_rejected(build)


@pytest.mark.parametrize("selection", ["declaration", "profile", "both", "manifest"])
def test_wrong_a_b_selection_is_rejected(tmp_path: Path, selection: str) -> None:
    a, b = _build(tmp_path / "a"), _build(tmp_path / "b", "nrf-multifunction-rf-v2-b")
    with pytest.raises((exporter.FixtureContractError, FirmwareImageError)):
        exporter.export_fixture_contract(
            b.manifest if selection == "manifest" else a.manifest,
            b.declaration if selection in {"declaration", "both"} else a.declaration,
            b.profile if selection in {"profile", "both"} else a.profile,
            a.output,
        )
    assert not a.output.exists()


@pytest.mark.parametrize(
    "file_name", ["declaration", "profile", "image-declaration.json", "rf-profile.json"]
)
def test_changed_source_or_snapshot_bytes_are_rejected(
    build: BuildEvidence, file_name: str
) -> None:
    path = (
        getattr(build, file_name)
        if file_name in {"declaration", "profile"}
        else build.root / file_name
    )
    path.write_bytes(path.read_bytes() + b"\n")
    _assert_rejected(build)


@pytest.mark.parametrize("source", ["declaration", "rf_profile"])
@pytest.mark.parametrize("field", ["sha256", "size", "snapshot_path"])
def test_request_provenance_cannot_be_faked(build: BuildEvidence, source: str, field: str) -> None:
    _mutate_manifest(
        build,
        lambda doc: doc["image_request"][source].update(
            {field: 999 if field == "size" else "../untrusted.json"}
        ),
    )
    _assert_rejected(build)


@pytest.mark.parametrize(
    ("section", "field", "value"),
    [
        (None, "schema_version", True),
        (None, "schema_version", 1.0),
        (None, "target", "pca10059"),
        (None, "board", "nrf52840dongle/nrf52840"),
        (None, "image_request", None),
        (None, "attestation", None),
        (None, "validated_config", {}),
        (None, "nrf52840_flash_segments", []),
        ("image_request", "image_id", "nrf-multifunction-rf-v2-b"),
        ("image_request", "image_version", "stale-version"),
        ("image_request", "capabilities", ["normal-rf"]),
        ("image_request", "extra", "not formal"),
        ("attestation", "normalized_image_sha256", "A" * 64),
        ("attestation", "normalized_image_sha256", "not-a-digest"),
        ("attestation", "profile_sha256", "0" * 64),
        ("attestation", "profile_path", "/arbitrary/profile.json"),
        ("attestation", "generated_config_path", "../arbitrary.conf"),
        ("attestation", "generated_config_sha256", "0" * 64),
        ("attestation", "validated_config", {}),
        ("attestation", "installed_identity", {}),
    ],
)
def test_stale_or_nonformal_manifest_is_rejected(
    build: BuildEvidence, section: str | None, field: str, value: object
) -> None:
    def mutate(document: dict[str, Any]) -> None:
        (document if section is None else document[section])[field] = value

    _mutate_manifest(build, mutate)
    _assert_rejected(build)


@pytest.mark.parametrize(
    "field",
    [
        "image_id",
        "image_version",
        "image_sha256",
        "board",
        "profile_id",
        "local_name",
        "service_uuid",
        "capabilities",
    ],
)
def test_installed_identity_is_not_contract_authority(build: BuildEvidence, field: str) -> None:
    _mutate_manifest(
        build,
        lambda doc: doc["attestation"]["installed_identity"].update(
            {field: ["normal-rf"] if field == "capabilities" else "foreign-identity"}
        ),
    )
    _assert_rejected(build, "installed_identity")


@pytest.mark.parametrize("location", ["declaration", "generated", "resolved", "manifest"])
def test_read_hold_y_is_rejected(build: BuildEvidence, location: str) -> None:
    if location == "declaration":
        document = _json_read(build.declaration)
        document["settings"]["CONFIG_BTTESTER_GATT_READ_HOLD"] = "y"
        _json_write(build.declaration, document)
    elif location == "manifest":
        _mutate_manifest(
            build,
            lambda doc: doc["attestation"]["validated_config"].update(
                CONFIG_BTTESTER_GATT_READ_HOLD="y"
            ),
        )
    else:
        path = build.root / (
            "fixture-attestation.conf" if location == "generated" else "zephyr/.config"
        )
        content = path.read_text(encoding="utf-8") + "CONFIG_BTTESTER_GATT_READ_HOLD=y\n"
        path.write_text(content, encoding="utf-8")
    _assert_rejected(build)


@pytest.mark.parametrize(
    "mutation", ["bytes", "rehash", "attestation-off", "capabilities", "board-config"]
)
def test_config_must_match_selected_request_and_resolved_validation(
    build: BuildEvidence, mutation: str
) -> None:
    generated = build.root / "fixture-attestation.conf"
    if mutation in {"bytes", "rehash"}:
        generated.write_bytes(generated.read_bytes() + b"# changed\n")
        if mutation == "rehash":
            _mutate_manifest(
                build,
                lambda doc: doc["attestation"].update(
                    generated_config_sha256=hashlib.sha256(generated.read_bytes()).hexdigest()
                ),
            )
    else:
        config = build.root / "zephyr/.config"
        config.write_text(
            config.read_text(encoding="utf-8")
            + {
                "attestation-off": "CONFIG_BTTESTER_FIXTURE_ATTESTATION=n\n",
                "capabilities": 'CONFIG_BTTESTER_FIXTURE_CAPABILITY_0="att-read-hold"\n',
                "board-config": "CONFIG_BT_PERIPHERAL=n\n",
            }[mutation],
            encoding="utf-8",
        )
    _assert_rejected(build)


@pytest.mark.parametrize("name", ["zephyr.elf", "zephyr.hex", "zephyr.bin"])
@pytest.mark.parametrize("mutation", ["bytes", "hash", "size", "path", "missing"])
def test_artifacts_require_fixed_paths_and_current_hashes(
    build: BuildEvidence, name: str, mutation: str
) -> None:
    path = build.root / "zephyr" / name
    if mutation == "bytes":
        path.write_bytes(path.read_bytes() + b"changed")
    elif mutation == "missing":
        path.unlink()
    else:

        def mutate(document: dict[str, Any]) -> None:
            entry = next(item for item in document["artifacts"] if item["path"] == "zephyr/" + name)
            entry.update(
                {
                    mutation if mutation != "hash" else "sha256": {
                        "hash": "0" * 64,
                        "size": 1,
                        "path": "../outside/" + name,
                    }[mutation]
                }
            )

        _mutate_manifest(build, mutate)
    _assert_rejected(build)


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "extra"])
def test_artifact_allowlist_is_exact(build: BuildEvidence, mutation: str) -> None:
    def mutate(document: dict[str, Any]) -> None:
        artifacts = document["artifacts"]
        if mutation == "missing":
            artifacts.pop()
        elif mutation == "duplicate":
            artifacts[1] = artifacts[0]
        else:
            artifacts.append({"path": "zephyr/extra.bin", "size": 0, "sha256": "0" * 64})

    _mutate_manifest(build, mutate)
    _assert_rejected(build)


@pytest.mark.parametrize("mutation", ["hex", "slot", "normalized"])
def test_rehashed_artifacts_still_require_real_hex_bin_and_normalized_digest(
    build: BuildEvidence, mutation: str
) -> None:
    binary_path = build.root / "zephyr/zephyr.bin"
    binary = binary_path.read_bytes()
    if mutation == "hex":
        _hex_write(build.root, b"X" + binary[1:])
    elif mutation == "slot":
        binary_path.write_bytes(
            binary.replace(str(build.identity["image_sha256"]).encode(), b"1" * 64)
        )
    else:
        binary = b"X" + binary[1:]
        binary_path.write_bytes(binary)
        _hex_write(build.root, binary)
    _refresh_artifact_entries(build)
    _assert_rejected(build, "HEX|embedded|normalized")


@pytest.mark.parametrize("address", [0x80000, 0x100000, 0x10001000])
def test_rehashed_extra_hex_data_cannot_be_authorized_by_a_matching_segment_list(
    build: BuildEvidence, address: int
) -> None:
    path = build.root / "zephyr/zephyr.hex"
    image = IntelHex(str(path))
    image[address] = 0xFF
    image.write_hex_file(str(path))
    _refresh_artifact_entries(build)
    segments = firmware.validate_flash_segments(flash_segments_from_hex(path), NRF52840DK_TARGET)
    _mutate_manifest(
        build,
        lambda doc: doc.update(
            nrf52840_flash_segments=[
                {"start": hex(start), "end_exclusive": hex(end)} for start, end in segments
            ]
        ),
    )
    _assert_rejected(build, "HEX")


@pytest.mark.parametrize("mutation", ["linked", "replaced"])
def test_export_rejects_replacement_after_raw_hash_check(
    build: BuildEvidence, monkeypatch: pytest.MonkeyPatch, mutation: str
) -> None:
    path = build.root / "zephyr/zephyr.hex"
    original = path.with_suffix(".original")
    expect = exporter._expect

    def replace_after_hash(actual: object, expected: object, description: str) -> None:
        expect(actual, expected, description)
        if description == "zephyr/zephyr.hex artifact hash/size":
            path.rename(original)
            if mutation == "linked":
                path.symlink_to(original)
            else:
                path.write_bytes(original.read_bytes().lower())

    monkeypatch.setattr(exporter, "_expect", replace_after_hash)
    _assert_rejected(build, "linked|changed during snapshot")


def test_copied_digest_cannot_authorize_a_fake_manifest(build: BuildEvidence) -> None:
    fake_digest = "1" * 64
    request = FirmwareImageRequest.load(build.declaration, build.profile)
    generated = build.root / "fixture-attestation.conf"
    generated.write_text(request.render_attestation_config(fake_digest), encoding="utf-8")
    config = build.root / "zephyr/.config"
    config.write_text(
        config.read_text(encoding="utf-8").replace(
            str(build.identity["image_sha256"]), fake_digest
        ),
        encoding="utf-8",
    )

    def mutate(document: dict[str, Any]) -> None:
        attestation = document["attestation"]
        attestation["normalized_image_sha256"] = fake_digest
        attestation["installed_identity"]["image_sha256"] = fake_digest
        attestation["generated_config_sha256"] = hashlib.sha256(generated.read_bytes()).hexdigest()
        attestation["validated_config"] = parse_dotconfig(generated)

    _mutate_manifest(build, mutate)
    _assert_rejected(build, "embedded image SHA-256 mismatch")


@pytest.mark.parametrize("mutation", ["extra", "capabilities", "schema-type", "missing"])
def test_check_requires_exact_parsed_contract_and_never_writes(
    build: BuildEvidence, mutation: str
) -> None:
    build.export()
    document = _json_read(build.output)
    if mutation == "extra":
        document["installed_proof"] = "fabricated"
    elif mutation == "capabilities":
        document["capabilities"].append("att-read-hold")
    elif mutation == "schema-type":
        document["schema_version"] = True
    else:
        del document["service_uuid"]
    _json_write(build.output, document)
    content, mtime = build.output.read_bytes(), build.output.stat().st_mtime_ns
    with pytest.raises(exporter.FixtureContractError, match="existing fixture contract"):
        build.export(check=True)
    assert (build.output.read_bytes(), build.output.stat().st_mtime_ns) == (content, mtime)


def test_check_accepts_formatting_but_revalidates_build(build: BuildEvidence) -> None:
    contract = build.export()
    build.output.write_text(json.dumps(contract, sort_keys=False), encoding="utf-8")
    content = build.output.read_bytes()
    build.export(check=True)
    assert build.output.read_bytes() == content
    (build.root / "zephyr/zephyr.bin").write_bytes(b"stale")
    with pytest.raises(exporter.FixtureContractError):
        build.export(check=True)
    assert build.output.read_bytes() == content


def test_output_requires_exclusive_create_or_explicit_check(build: BuildEvidence) -> None:
    build.output.write_bytes(b"existing output")
    with pytest.raises(FileExistsError):
        build.export()
    assert build.output.read_bytes() == b"existing output"
    build.output.unlink()
    with pytest.raises(FirmwareImageError):
        build.export(check=True)
    assert not build.output.exists()


@pytest.mark.parametrize("mode", ["existing", "dangling", "ancestor"])
@pytest.mark.parametrize("check", [False, True])
def test_output_symlinks_are_never_followed(build: BuildEvidence, mode: str, check: bool) -> None:
    target = build.output.parent / "untouched.json"
    if mode == "existing":
        target.write_bytes(b"untouched")
    if mode == "ancestor":
        linked_parent = build.output.parent / "linked"
        linked_parent.symlink_to(build.output.parent, target_is_directory=True)
        output = linked_parent / target.name
    else:
        build.output.symlink_to(target)
        output = build.output
    with pytest.raises(exporter.FixtureContractError, match="linked"):
        exporter.export_fixture_contract(
            build.manifest, build.declaration, build.profile, output, check=check
        )
    assert target.read_bytes() == b"untouched" if mode == "existing" else not target.exists()


@pytest.mark.parametrize(
    "name",
    [
        "manifest",
        "declaration",
        "profile",
        "image-declaration.json",
        "rf-profile.json",
        "fixture-attestation.conf",
        "zephyr/.config",
        "zephyr/zephyr.elf",
        "zephyr/zephyr.hex",
        "zephyr/zephyr.bin",
    ],
)
def test_linked_inputs_are_rejected(build: BuildEvidence, name: str) -> None:
    path = (
        getattr(build, name)
        if name in {"manifest", "declaration", "profile"}
        else build.root / name
    )
    target = path.with_name(path.name + ".original")
    path.rename(target)
    path.symlink_to(target)
    _assert_rejected(build, "linked")


@pytest.mark.parametrize("name", ["manifest", "declaration", "profile"])
def test_ambiguous_json_is_rejected(build: BuildEvidence, name: str) -> None:
    path = getattr(build, name)
    path.write_bytes(b'{"schema_version":1,"schema_version":1}')
    _assert_rejected(build)


def test_cli_required_inputs_errors_and_expected_only_publication(
    build: BuildEvidence, capsys: pytest.CaptureFixture[str]
) -> None:
    arguments = [
        "--manifest",
        str(build.manifest),
        "--image-declaration",
        str(build.declaration),
        "--rf-profile",
        str(build.profile),
        "--output",
        str(build.output),
    ]
    for index in range(0, len(arguments), 2):
        with pytest.raises(SystemExit) as error:
            exporter.main(arguments[:index] + arguments[index + 2 :])
        assert error.value.code == 2
    capsys.readouterr()
    assert exporter.main(arguments) == 0
    assert "proof='expected-build-identity; installed-proof=none'" in capsys.readouterr().out
    assert exporter.main([*arguments, "--check"]) == 0
    capsys.readouterr()
    assert exporter.main(arguments) == 2
    captured = capsys.readouterr()
    assert "Fixture contract error" in captured.err
    assert not captured.out
    (build.root / "rf-profile.json").write_bytes(b"stale")
    assert exporter.main([*arguments, "--check"]) == 2
    assert not capsys.readouterr().out
