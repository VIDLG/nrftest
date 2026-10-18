"""Export a BleHub-admitted expected fixture identity, never installed-device proof."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import Path
from typing import cast

from tools.blehub_fixture_policy import validate_blehub_fixture_request
from tools.build_firmware import (
    NRF52840DK_TARGET,
    SOURCE_AUDIT_SCHEMA,
    FirmwareBuildError,
    flash_segments_from_hex,
    parse_dotconfig,
    validate_attestation_config,
    validate_attested_artifacts,
    validate_flash_segments,
    validate_locked_source_manifest,
    validate_required_config,
)
from tools.firmware_image import FirmwareImageError, FirmwareImageRequest, JsonSource

ARTIFACT_PATHS = ("zephyr/zephyr.elf", "zephyr/zephyr.hex", "zephyr/zephyr.bin")
PROOF = "expected-build-identity; installed-proof=none"


class FixtureContractError(ValueError):
    """Raised when selected build evidence cannot authorize an expected contract."""


def _reject_links(path: Path) -> None:
    for component in (*reversed(path.absolute().parents), path.absolute()):
        if component.is_symlink():
            raise FixtureContractError(f"linked path is not allowed: {component}")


def _read_bytes(path: Path) -> bytes:
    _reject_links(path)
    if not path.is_file():
        raise FixtureContractError(f"required file is missing: {path}")
    return path.read_bytes()


def _object(value: object, description: str) -> dict[str, object]:
    if not isinstance(value, dict):
        raise FixtureContractError(f"{description} must be an object")
    return cast(dict[str, object], value)


def _load_object(path: Path) -> dict[str, object]:
    _reject_links(path)
    return _object(JsonSource.load(path).document(), str(path))


def _expect(actual: object, expected: object, description: str) -> None:
    # JSON equality must not treat booleans or floats as integer schema/size values.
    if isinstance(expected, bytes):
        matches = isinstance(actual, bytes) and actual == expected
    else:
        matches = json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True)
    if not matches:
        raise FixtureContractError(f"{description} mismatch")


def _digest(value: object) -> str:
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise FixtureContractError("normalized image SHA-256 must be canonical")
    return value


def _validate_source(
    recorded: object, source: JsonSource, build_root: Path, snapshot_name: str
) -> dict[str, object]:
    provenance = _object(recorded, snapshot_name + " provenance")
    if set(provenance) != {"source_path", "sha256", "snapshot_path", "size"}:
        raise FixtureContractError(f"{snapshot_name} provenance fields mismatch")
    if not isinstance(provenance["source_path"], str) or not provenance["source_path"]:
        raise FixtureContractError(f"{snapshot_name} source_path must be nonempty text")
    _expect(provenance["snapshot_path"], snapshot_name, snapshot_name + " path")
    _expect(
        provenance["sha256"], hashlib.sha256(source.content).hexdigest(), snapshot_name + " SHA-256"
    )
    _expect(provenance["size"], len(source.content), snapshot_name + " size")
    _expect(_read_bytes(build_root / snapshot_name), source.content, snapshot_name + " bytes")
    return provenance


def _validate_tester_source_audit(manifest: dict[str, object], build_root: Path) -> None:
    validate_locked_source_manifest(manifest)
    zephyr = _object(manifest.get("zephyr"), "Zephyr provenance")
    audit = _object(zephyr["source_audit"], "Tester source audit")
    _expect(audit.get("snapshot_path"), "tester-source-snapshot.json", "Tester snapshot path")
    content = _read_bytes(build_root / "tester-source-snapshot.json")
    _expect(
        audit.get("snapshot_sha256"), hashlib.sha256(content).hexdigest(), "Tester snapshot SHA-256"
    )
    snapshot = _load_object(build_root / "tester-source-snapshot.json")
    _expect(
        snapshot,
        {
            key: value
            for key, value in audit.items()
            if key not in {"snapshot_path", "snapshot_sha256"}
        },
        "Tester snapshot audit",
    )
    _expect(snapshot.get("head"), zephyr.get("commit"), "Tester source HEAD")
    _expect(snapshot.get("schema_version"), SOURCE_AUDIT_SCHEMA, "Tester/host audit schema")
    if type(snapshot.get("dirty")) is not bool:
        raise FixtureContractError("Tester audit dirty must be boolean")
    _expect(
        snapshot.get("evidence"),
        "clean-input-audit",
        "Tester evidence classification",
    )
    files = snapshot.get("files")
    if not isinstance(files, list) or not files:
        raise FixtureContractError("Tester audit files must be nonempty")
    tree = json.dumps(files, sort_keys=True, separators=(",", ":")).encode("utf-8")
    _expect(
        snapshot.get("inputs_sha256"), hashlib.sha256(tree).hexdigest(), "Tester input tree SHA-256"
    )
    source_archive = _object(snapshot.get("source_archive"), "Tester source archive")
    _expect(source_archive.get("snapshot_path"), "tester-source-inputs.zip", "Tester archive path")
    archive_bytes = _read_bytes(build_root / "tester-source-inputs.zip")
    _expect(
        source_archive.get("sha256"),
        hashlib.sha256(archive_bytes).hexdigest(),
        "Tester archive SHA-256",
    )
    _expect(source_archive.get("size"), len(archive_bytes), "Tester archive size")
    try:
        with zipfile.ZipFile(io.BytesIO(archive_bytes)) as archive:
            entries = [_object(entry, "Tester file input") for entry in files]
            _expect(
                archive.namelist(),
                [entry.get("path") for entry in entries],
                "Tester archive inputs",
            )
            for entry in entries:
                name = entry.get("path")
                if not isinstance(name, str):
                    raise FixtureContractError("Tester file input path must be text")
                content = archive.read(name)
                _expect(
                    entry.get("sha256"), hashlib.sha256(content).hexdigest(), "Tester file SHA-256"
                )
                _expect(entry.get("size"), len(content), "Tester file size")
    except (zipfile.BadZipFile, KeyError, RuntimeError) as error:
        raise FixtureContractError(f"invalid Tester source archive: {error}") from error
    patch = _object(snapshot.get("local_changes"), "Tester local changes")
    _expect(patch.get("snapshot_path"), "tester-local-changes.patch", "Tester patch path")
    patch_bytes = _read_bytes(build_root / "tester-local-changes.patch")
    _expect(patch.get("sha256"), hashlib.sha256(patch_bytes).hexdigest(), "Tester patch SHA-256")
    _expect(patch.get("size"), len(patch_bytes), "Tester patch size")
    _expect(patch_bytes, b"", "Tester clean source patch")


def expected_fixture_contract(
    manifest_path: Path, image_declaration_path: Path, rf_profile_path: Path
) -> dict[str, object]:
    """Validate formal request, snapshots, resolved config and actual artifacts before export."""
    _reject_links(image_declaration_path)
    _reject_links(rf_profile_path)
    request = FirmwareImageRequest.load(image_declaration_path, rf_profile_path)
    validate_blehub_fixture_request(request)
    manifest = _load_object(manifest_path)
    build_root = manifest_path.parent
    target = NRF52840DK_TARGET
    _expect(manifest.get("schema_version"), 1, "manifest schema_version")
    _expect(manifest.get("target"), target.name, "manifest target")
    _expect(manifest.get("board"), target.board, "manifest board")
    _expect(request.declaration.board, target.board, "selected declaration board")
    _validate_tester_source_audit(manifest, build_root)

    recorded_request = _object(manifest.get("image_request"), "formal image_request")
    selected_request = request.provenance()
    _expect(sorted(recorded_request), sorted(selected_request), "image_request fields")
    for field in selected_request.keys() - {"declaration", "rf_profile"}:
        _expect(recorded_request[field], selected_request[field], "image_request " + field)
    _validate_source(
        recorded_request["declaration"],
        request.declaration_source,
        build_root,
        "image-declaration.json",
    )
    profile_provenance = _validate_source(
        recorded_request["rf_profile"], request.profile_source, build_root, "rf-profile.json"
    )

    attestation = _object(manifest.get("attestation"), "manifest attestation")
    digest = _digest(attestation.get("normalized_image_sha256"))
    _expect(
        attestation.get("profile_sha256"), profile_provenance["sha256"], "attestation profile hash"
    )
    _expect(
        attestation.get("profile_path"),
        profile_provenance["source_path"],
        "attestation profile path",
    )
    _expect(
        attestation.get("generated_config_path"), "blehub-attestation.conf", "generated config path"
    )
    generated_path = build_root / "blehub-attestation.conf"
    generated_bytes = _read_bytes(generated_path)
    _expect(
        attestation.get("generated_config_sha256"),
        hashlib.sha256(generated_bytes).hexdigest(),
        "generated config SHA-256",
    )
    _expect(
        generated_bytes,
        request.render_attestation_config(digest).encode("utf-8"),
        "selected request generated config",
    )
    config_path = build_root / "zephyr" / ".config"
    _read_bytes(config_path)
    resolved = parse_dotconfig(config_path)
    validate_required_config(resolved, target.required_config)
    validate_required_config(resolved, dict(request.declaration.settings))
    identity = validate_attestation_config(resolved, generated_path, target)
    _expect(
        manifest.get("validated_config"),
        {name: resolved.get(name, "n") for name in target.required_config},
        "manifest validated_config",
    )
    _expect(
        attestation.get("validated_config"),
        {name: resolved.get(name, "n") for name in parse_dotconfig(generated_path)},
        "attestation validated_config",
    )

    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or len(artifacts) != len(ARTIFACT_PATHS):
        raise FixtureContractError("manifest must record exactly ELF, HEX and BIN artifacts")
    seen: set[str] = set()
    for raw in artifacts:
        entry = _object(raw, "artifact entry")
        name = entry.get("path")
        if not isinstance(name, str) or name not in ARTIFACT_PATHS or name in seen:
            raise FixtureContractError("artifact path is not a unique fixed ELF/HEX/BIN path")
        seen.add(name)
        content = _read_bytes(build_root / name)
        _expect(
            entry,
            {"path": name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest()},
            name + " artifact hash/size",
        )
    actual_digest = validate_attested_artifacts(build_root, target, digest)
    _expect(actual_digest, digest, "actual normalized image SHA-256")
    segments = validate_flash_segments(
        flash_segments_from_hex(build_root / "zephyr/zephyr.hex"), target
    )
    _expect(
        manifest.get("nrf52840_flash_segments"),
        [{"start": f"0x{start:x}", "end_exclusive": f"0x{end:x}"} for start, end in segments],
        "manifest flash segments",
    )

    expected_identity = {
        "schema_version": 1,
        "image_id": request.declaration.image_id,
        "image_version": request.declaration.image_version,
        "image_sha256": actual_digest,
        "board": request.declaration.board,
        "profile_id": request.profile.profile_id,
        "local_name": request.profile.local_name,
        "service_uuid": request.profile.service.uuid,
        "capabilities": list(request.declaration.capabilities),
    }
    _expect(identity, expected_identity, "resolved build identity")
    _expect(attestation.get("installed_identity"), expected_identity, "manifest installed_identity")
    return {**expected_identity, "fixture_role": request.declaration.fixture_role}


def export_fixture_contract(
    manifest_path: Path,
    image_declaration_path: Path,
    rf_profile_path: Path,
    output_path: Path,
    *,
    check: bool = False,
) -> dict[str, object]:
    """Publish once, or check an exact parsed contract without touching existing output."""
    contract = expected_fixture_contract(manifest_path, image_declaration_path, rf_profile_path)
    _reject_links(output_path)
    if check:
        _expect(_load_object(output_path), contract, "existing fixture contract")
    else:
        content = json.dumps(contract, indent=2, sort_keys=True) + "\n"
        with output_path.open("x", encoding="utf-8") as stream:
            stream.write(content)
    print(f"Fixture contract {'checked' if check else 'exported'}: {output_path}; proof='{PROOF}'")
    return contract


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--image-declaration", type=Path, required=True)
    parser.add_argument("--rf-profile", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument(
        "--check", action="store_true", help="compare existing contract; never write"
    )
    arguments = parser.parse_args(argv)
    try:
        export_fixture_contract(
            arguments.manifest,
            arguments.image_declaration,
            arguments.rf_profile,
            arguments.output,
            check=arguments.check,
        )
    except (
        FixtureContractError,
        FirmwareImageError,
        FirmwareBuildError,
        OSError,
        UnicodeError,
    ) as error:
        print(f"Fixture contract error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
