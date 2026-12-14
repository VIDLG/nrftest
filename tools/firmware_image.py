"""Explicit, caller-owned fixture image declarations; no cross-repository defaults."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import cast

from host.nrftest_fixture.fixture_contract import NOTIFICATION_OBSERVATION_CAPABILITY
from host.nrftest_fixture.image_identity import (
    ATTESTATION_CAPABILITY_SLOTS,
    FirmwareImageError,
    validate_attestation_envelope,
    validate_image_identity,
)
from host.nrftest_fixture.image_identity import safe_image_text as _text
from host.nrftest_fixture.profile_schema import PeripheralProfile, ProfileError

REGRESSION_SETTING = "CONFIG_BT_TESTING_ATT_FAULT_REGRESSION"
NOTIFICATION_OBSERVATION_SETTINGS = (
    ("CONFIG_BTTESTER_NOTIFY_OBSERVATION", "y"),
    ("CONFIG_BT_GATT_NOTIFY_MULTIPLE", "y"),
    ("CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS", "1"),
)
_IMAGE_SETTING_VALUES = {
    "CONFIG_BT_TESTING_ATT_FAULT": frozenset({"y", "n"}),
    "CONFIG_BTTESTER_ATT_FAULT": frozenset({"y", "n"}),
    "CONFIG_BTTESTER_FIXTURE_ATTESTATION": frozenset({"y"}),
    "CONFIG_BT_MAX_CONN": frozenset({"1"}),
    "CONFIG_BT_EATT": frozenset({"n"}),
    REGRESSION_SETTING: frozenset({"n"}),
    "CONFIG_BTTESTER_NOTIFY_OBSERVATION": frozenset({"y", "n"}),
    "CONFIG_BT_GATT_NOTIFY_MULTIPLE": frozenset({"y"}),
    "CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS": frozenset({"1"}),
}
IMAGE_SETTING_KEYS = frozenset(_IMAGE_SETTING_VALUES)
_REQUIRED_IMAGE_SETTINGS = IMAGE_SETTING_KEYS - {
    REGRESSION_SETTING,
    *(key for key, _ in NOTIFICATION_OBSERVATION_SETTINGS),
}
_DECLARATION_FIELDS = frozenset(
    {
        "schema_version",
        "image_id",
        "image_version",
        "board",
        "profile_id",
        "fixture_role",
        "capabilities",
        "settings",
    }
)


def _json_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise FirmwareImageError(f"duplicate JSON field: {key}")
        result[key] = value
    return result


def _reject_constant(value: str) -> object:
    raise FirmwareImageError(f"invalid JSON constant: {value}")


@dataclass(frozen=True)
class JsonSource:
    """Exact input bytes and their absolute source path, captured once before building."""

    path: Path
    content: bytes

    @classmethod
    def load(cls, path: Path) -> JsonSource:
        if path.is_symlink() or not path.is_file():
            raise FirmwareImageError(f"JSON input is missing or linked: {path}")
        try:
            return cls(path.absolute(), path.read_bytes())
        except OSError as error:
            raise FirmwareImageError(f"unable to read JSON input {path}: {error}") from error

    def document(self) -> object:
        try:
            return cast(
                object,
                json.loads(
                    self.content.decode("utf-8"),
                    object_pairs_hook=_json_object,
                    parse_constant=_reject_constant,
                ),
            )
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise FirmwareImageError(f"invalid UTF-8 JSON in {self.path}: {error}") from error

    def provenance(self, snapshot_path: str) -> dict[str, object]:
        return {
            "source_path": str(self.path),
            "sha256": hashlib.sha256(self.content).hexdigest(),
            "snapshot_path": snapshot_path,
            "size": len(self.content),
        }


def validate_image_settings(raw: object) -> tuple[tuple[str, str], ...]:
    """Allow only bounded scalar switches; never render arbitrary Kconfig input."""
    if not isinstance(raw, dict):
        raise FirmwareImageError("image settings must be an object")
    settings = cast(dict[object, object], raw)
    if not _REQUIRED_IMAGE_SETTINGS <= settings.keys() <= _IMAGE_SETTING_VALUES.keys():
        raise FirmwareImageError(
            "image settings must contain the five required keys and only known optional settings"
        )
    result: list[tuple[str, str]] = []
    for key, value in settings.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise FirmwareImageError("image settings keys and values must be strings")
        if value not in _IMAGE_SETTING_VALUES[key]:
            raise FirmwareImageError(f"unsafe image settings value for {key}: {value!r}")
        result.append((key, value))
    if settings["CONFIG_BT_TESTING_ATT_FAULT"] != settings["CONFIG_BTTESTER_ATT_FAULT"]:
        raise FirmwareImageError("image settings fault switches must agree")
    if settings.get("CONFIG_BTTESTER_NOTIFY_OBSERVATION") == "y" and (
        settings["CONFIG_BTTESTER_ATT_FAULT"] != "y"
        or any(settings.get(key) != value for key, value in NOTIFICATION_OBSERVATION_SETTINGS)
    ):
        raise FirmwareImageError(
            "notification observation settings require the fault engine and explicit "
            "CONFIG_BT_GATT_NOTIFY_MULTIPLE=y, CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS=1"
        )
    return tuple(result)


@dataclass(frozen=True)
class ImageDeclaration:
    image_id: str
    image_version: str
    board: str
    profile_id: str
    capabilities: tuple[str, ...]
    fixture_role: str
    settings: tuple[tuple[str, str], ...]

    @classmethod
    def from_document(cls, raw: object) -> ImageDeclaration:
        if not isinstance(raw, dict):
            raise FirmwareImageError("image declaration must be an object")
        fields = cast(dict[object, object], raw)
        if set(fields) != set(_DECLARATION_FIELDS):
            raise FirmwareImageError(
                "image declaration must contain exactly: " + ", ".join(sorted(_DECLARATION_FIELDS))
            )
        document = cast(dict[str, object], fields)
        return cls._from_fields(document)

    @classmethod
    def _from_fields(cls, raw: dict[str, object]) -> ImageDeclaration:
        if type(raw["schema_version"]) is not int or raw["schema_version"] != 1:
            raise FirmwareImageError("image declaration schema_version must be 1")
        fixture_role = _text(raw["fixture_role"], "fixture_role")
        settings = validate_image_settings(raw["settings"])
        validate_image_identity(raw)
        image_id = _text(raw["image_id"], "image_id")
        raw_capabilities = raw["capabilities"]
        if not isinstance(raw_capabilities, list):
            raise FirmwareImageError("capabilities must be a non-empty list of strings")
        capabilities = [_text(item, "capability") for item in cast(list[object], raw_capabilities)]
        if (NOTIFICATION_OBSERVATION_CAPABILITY in capabilities) != (
            dict(settings).get("CONFIG_BTTESTER_NOTIFY_OBSERVATION") == "y"
        ):
            raise FirmwareImageError(
                "notification observation capability must match "
                "CONFIG_BTTESTER_NOTIFY_OBSERVATION=y"
            )
        # The actual local name is checked when its profile snapshot is loaded.
        _ = validate_attestation_envelope({**raw, "local_name": "x"})
        return cls(
            image_id,
            _text(raw["image_version"], "image_version"),
            _text(raw["board"], "board"),
            _text(raw["profile_id"], "profile_id"),
            tuple(capabilities),
            fixture_role,
            settings,
        )

    def document(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "image_id": self.image_id,
            "image_version": self.image_version,
            "board": self.board,
            "profile_id": self.profile_id,
            "fixture_role": self.fixture_role,
            "capabilities": list(self.capabilities),
            "settings": dict(self.settings),
        }


@dataclass(frozen=True)
class FirmwareImageRequest:
    declaration: ImageDeclaration
    declaration_source: JsonSource
    profile_source: JsonSource
    profile: PeripheralProfile

    @classmethod
    def load(cls, declaration_path: Path, profile_path: Path) -> FirmwareImageRequest:
        declaration_source = JsonSource.load(declaration_path)
        profile_source = JsonSource.load(profile_path)
        declaration = ImageDeclaration.from_document(declaration_source.document())
        raw_profile = profile_source.document()
        try:
            # Reuse the existing canonical profile parser without re-reading the original file.
            profile = PeripheralProfile.from_document(raw_profile)
        except ProfileError as error:
            raise FirmwareImageError(f"invalid RF profile: {error}") from error
        if declaration.profile_id != profile.profile_id:
            raise FirmwareImageError("image declaration profile_id does not match RF profile")
        _ = _text(profile.local_name, "RF profile local_name")

        _ = validate_attestation_envelope(
            {**declaration.document(), "local_name": profile.local_name}
        )
        return cls(declaration, declaration_source, profile_source, profile)

    def render_attestation_config(self, image_sha256: str = "0" * 64) -> str:
        # Revalidate even directly constructed/replaced dataclasses at the rendering boundary.
        _ = ImageDeclaration.from_document(self.declaration.document())
        if re.fullmatch(r"[0-9a-f]{64}", image_sha256) is None:
            raise FirmwareImageError("image SHA-256 must be lowercase hexadecimal")
        fields = {
            "IMAGE_ID": self.declaration.image_id,
            "IMAGE_VERSION": self.declaration.image_version,
            "IMAGE_SHA256": image_sha256,
            "BOARD": self.declaration.board,
            "PROFILE_ID": self.profile.profile_id,
            "SERVICE_UUID": self.profile.service.uuid,
            "LOCAL_NAME": self.profile.local_name,
        }
        settings = dict(self.declaration.settings)
        if settings["CONFIG_BT_TESTING_ATT_FAULT"] == "y":
            settings[REGRESSION_SETTING] = "n"
        lines = [f"{name}={value}" for name, value in settings.items()]
        _ = validate_attestation_envelope(
            {**self.declaration.document(), "local_name": self.profile.local_name}
        )
        lines.extend(
            f"CONFIG_BTTESTER_FIXTURE_{name}={json.dumps(_text(value, name), ensure_ascii=False)}"
            for name, value in fields.items()
        )
        capabilities = self.declaration.capabilities
        lines.append(f"CONFIG_BTTESTER_FIXTURE_CAPABILITY_COUNT={len(capabilities)}")
        for index in range(ATTESTATION_CAPABILITY_SLOTS):
            value = capabilities[index] if index < len(capabilities) else ""
            lines.append(f"CONFIG_BTTESTER_FIXTURE_CAPABILITY_{index}={json.dumps(value)}")
        return "\n".join(lines) + "\n"

    def provenance(self) -> dict[str, object]:
        return {
            **self.declaration.document(),
            "local_name": self.profile.local_name,
            "service_uuid": self.profile.service.uuid,
            "declaration": self.declaration_source.provenance("image-declaration.json"),
            "rf_profile": self.profile_source.provenance("rf-profile.json"),
        }
