"""Shared schema-v1 profile values and validation for both fixture hosts."""

from __future__ import annotations

import json
import re
from binascii import unhexlify
from collections.abc import Mapping
from dataclasses import dataclass
from hashlib import sha256
from importlib.resources.abc import Traversable
from pathlib import Path
from typing import cast


class ProfileError(ValueError):
    """Raised when a Peripheral profile violates the fixture contract."""


_ROLE_PROPERTIES: dict[str, frozenset[str]] = {
    "read-write": frozenset({"read", "write", "write_without_response"}),
    "updates": frozenset({"read", "notify", "indicate"}),
    "indications": frozenset({"read", "indicate"}),
    "read-only": frozenset({"read"}),
    "write-only": frozenset({"write", "write_without_response"}),
}
_ALLOWED_PROPERTIES = frozenset[str]().union(*_ROLE_PROPERTIES.values())
BASIC_GATT_ROLES = frozenset({"read-write", "updates", "read-only", "write-only"})
EXTENDED_GATT_ROLES = frozenset(_ROLE_PROPERTIES)
_UUID = re.compile(r"[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}")
_BT_BASE_SUFFIX = "-0000-1000-8000-00805f9b34fb"
_RESERVED_DESCRIPTOR_UUIDS = {
    f"0000{short}{_BT_BASE_SUFFIX}" for short in ("2800", "2801", "2802", "2803", "2902")
}
_DEFAULT_NOTIFICATION = b"\xef"


def _reject_retired_authorization(value: object) -> None:
    if isinstance(value, Mapping):
        if "read_authorization" in value:
            raise ProfileError("live profiles must not request authorization (retired AUTH_READ)")
        for child in cast(Mapping[object, object], value).values():
            _reject_retired_authorization(child)
    elif isinstance(value, list):
        for child in cast(list[object], value):
            _reject_retired_authorization(child)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    document: dict[str, object] = {}
    for key, value in pairs:
        if key in document:
            raise ProfileError(f"duplicate JSON field: {key}")
        document[key] = value
    return document


def _require_object(value: object, field: str, allowed: set[str]) -> Mapping[str, object]:
    if not isinstance(value, Mapping):
        raise ProfileError(f"{field} must be an object")
    untyped = cast(Mapping[object, object], value)
    if any(not isinstance(key, str) for key in untyped):
        raise ProfileError(f"{field} must use string keys")
    document = cast(Mapping[str, object], untyped)
    unknown = set(document) - allowed
    if unknown:
        raise ProfileError(f"{field} has unknown fields: {', '.join(sorted(unknown))}")
    return document


def _require_list(value: object, field: str) -> list[object]:
    if not isinstance(value, list):
        raise ProfileError(f"{field} must be a list")
    return cast(list[object], value)


def _require_string(document: Mapping[str, object], key: str) -> str:
    value = document.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ProfileError(f"{key} must be a non-empty string")
    return value


def _parse_uuid(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise ProfileError(f"{field} must be a UUID string")
    canonical = value.lower()
    if not _UUID.fullmatch(canonical):
        raise ProfileError(f"{field} must be a canonical 128-bit UUID")
    return canonical


def _short_or_full_uuid(value: object, field: str) -> str:
    if isinstance(value, str):
        short = value.lower().removeprefix("0x")
        if re.fullmatch("[0-9a-f]{4}", short):
            return short
    return _parse_uuid(value, field)


def btp_uuid(value: str) -> str:
    """Match the short form returned by BTP for Bluetooth Base UUIDs."""
    lower = value.casefold()
    if len(lower) == 36 and lower.startswith("0000") and lower.endswith(_BT_BASE_SUFFIX):
        return lower[4:8]
    return lower


def _parse_hex(value: object, field: str) -> bytes:
    if not isinstance(value, str):
        raise ProfileError(f"{field} must be a hexadecimal string")
    try:
        return unhexlify(value)
    except ValueError as error:
        raise ProfileError(f"{field} must contain an even number of hex digits") from error


def _ad_payload(section: Mapping[str, object], field: str, limit: int) -> bytes:
    payload = _parse_hex(section.get("payload_hex", ""), f"{field}.payload_hex")
    if len(payload) > limit:
        raise ProfileError(f"{field}.payload_hex exceeds {limit} bytes")
    return payload


def _manufacturer_data(advertising: Mapping[str, object]) -> tuple[int, bytes] | None:
    if "manufacturer_data" not in advertising:
        return None
    field = "advertising.manufacturer_data"
    section = _require_object(
        advertising["manufacturer_data"], field, {"company_id", "payload_hex"}
    )
    company_id = section.get("company_id")
    if type(company_id) is not int or not 0 <= company_id <= 0xFFFF:
        raise ProfileError(f"{field}.company_id must be an integer in 0..65535")
    return company_id, _ad_payload(section, field, 252)


def _service_data(advertising: Mapping[str, object]) -> tuple[str, bytes] | None:
    if "service_data" not in advertising:
        return None
    field = "advertising.service_data"
    section = _require_object(advertising["service_data"], field, {"uuid", "payload_hex"})
    service_uuid = _short_or_full_uuid(section.get("uuid"), f"{field}.uuid")
    return service_uuid, _ad_payload(section, field, 238)


@dataclass(frozen=True)
class DescriptorSpec:
    uuid: str
    properties: frozenset[str]
    initial_value: bytes

    @classmethod
    def from_document(cls, value: object, field: str) -> DescriptorSpec:
        document = _require_object(value, field, {"uuid", "properties", "initial_value_hex"})
        descriptor_uuid = _short_or_full_uuid(document.get("uuid"), f"{field}.uuid")
        if len(descriptor_uuid) == 4:
            descriptor_uuid = f"0000{descriptor_uuid}{_BT_BASE_SUFFIX}"
        if descriptor_uuid in _RESERVED_DESCRIPTOR_UUIDS:
            raise ProfileError(f"{field} cannot use a GATT declaration or managed CCC UUID")
        raw = _require_list(document.get("properties"), f"{field}.properties")
        if not raw or any(prop not in ("read", "write") for prop in raw):
            raise ProfileError(f"{field}.properties must contain only read or write")
        properties = frozenset(cast(list[str], raw))
        if len(properties) != len(raw):
            raise ProfileError(f"{field}.properties must not contain duplicates")
        initial = _parse_hex(document.get("initial_value_hex", ""), f"{field}.initial_value_hex")
        return cls(descriptor_uuid, properties, initial)

    @property
    def btp_uuid(self) -> str:
        return btp_uuid(self.uuid)


@dataclass(frozen=True)
class CharacteristicSpec:
    role: str
    uuid: str
    properties: frozenset[str]
    initial_value: bytes
    descriptors: tuple[DescriptorSpec, ...] = ()

    @classmethod
    def from_document(cls, document: object, index: int) -> CharacteristicSpec:
        document = _require_object(
            document,
            f"characteristics[{index}]",
            {"role", "uuid", "properties", "initial_value_hex", "descriptors"},
        )
        role = _require_string(document, "role")
        if role not in EXTENDED_GATT_ROLES:
            raise ProfileError(f"characteristics[{index}].role is not supported: {role}")

        char_uuid = _parse_uuid(document.get("uuid"), f"characteristics[{index}].uuid")
        raw_properties = _require_list(
            document.get("properties"), f"characteristics[{index}].properties"
        )
        if not raw_properties:
            raise ProfileError(f"characteristics[{index}].properties must be a non-empty list")
        if any(not isinstance(item, str) for item in raw_properties):
            raise ProfileError(f"characteristics[{index}].properties must contain strings")
        string_properties = cast(list[str], raw_properties)
        properties = frozenset(string_properties)
        unsupported = properties - _ALLOWED_PROPERTIES
        if unsupported:
            names = ", ".join(sorted(unsupported))
            raise ProfileError(f"characteristics[{index}] has unsupported properties: {names}")
        if len(properties) != len(string_properties):
            raise ProfileError(f"characteristics[{index}].properties must not contain duplicates")
        expected_properties = _ROLE_PROPERTIES[role]
        if properties != expected_properties:
            expected = ", ".join(sorted(expected_properties))
            raise ProfileError(
                f"characteristics[{index}].properties for role {role} must be: {expected}"
            )

        initial_value = _parse_hex(
            document.get("initial_value_hex", ""),
            f"characteristics[{index}].initial_value_hex",
        )
        field = f"characteristics[{index}].descriptors"
        raw_descriptors = _require_list(document.get("descriptors", []), field)
        descriptors = tuple(
            DescriptorSpec.from_document(value, f"{field}[{i}]")
            for i, value in enumerate(raw_descriptors)
        )
        if len({item.uuid for item in descriptors}) != len(descriptors):
            raise ProfileError(f"{field} must have unique UUIDs")
        return cls(role, char_uuid, properties, initial_value, descriptors)

    @property
    def readable(self) -> bool:
        return "read" in self.properties

    @property
    def writable(self) -> bool:
        return "write" in self.properties

    @property
    def writable_without_response(self) -> bool:
        return "write_without_response" in self.properties

    @property
    def notifiable(self) -> bool:
        return "notify" in self.properties

    @property
    def indicatable(self) -> bool:
        return "indicate" in self.properties


@dataclass(frozen=True)
class ServiceSpec:
    uuid: str
    primary: bool
    advertise: bool
    characteristics: tuple[CharacteristicSpec, ...]

    @classmethod
    def from_document(cls, document: object) -> ServiceSpec:
        document = _require_object(
            document, "services[0]", {"uuid", "primary", "advertise", "characteristics"}
        )
        service_uuid = _parse_uuid(document.get("uuid"), "services[0].uuid")
        primary = document.get("primary")
        advertise = document.get("advertise")
        if not isinstance(primary, bool):
            raise ProfileError("services[0].primary must be a boolean")
        if not isinstance(advertise, bool):
            raise ProfileError("services[0].advertise must be a boolean")
        raw_characteristics = _require_list(
            document.get("characteristics"), "services[0].characteristics"
        )
        if not raw_characteristics:
            raise ProfileError("services[0].characteristics must be a non-empty list")
        characteristics = tuple(
            CharacteristicSpec.from_document(item, index)
            for index, item in enumerate(raw_characteristics)
        )
        roles = [item.role for item in characteristics]
        if len(set(roles)) != len(roles):
            raise ProfileError("characteristic roles must be unique")
        characteristic_uuids = [item.uuid for item in characteristics]
        if len(set(characteristic_uuids)) != len(characteristic_uuids):
            raise ProfileError("characteristic UUIDs must be unique")
        if service_uuid in characteristic_uuids:
            raise ProfileError("service and characteristic UUIDs must be unique")
        if any(
            descriptor.uuid in characteristic_uuids
            for item in characteristics
            for descriptor in item.descriptors
        ):
            raise ProfileError("descriptor UUIDs must be distinct from characteristic UUIDs")
        return cls(service_uuid, primary, advertise, characteristics)


@dataclass(frozen=True)
class PeripheralProfile:
    schema_version: int
    profile_id: str
    local_name: str
    require_local_name: bool
    advertised_service_uuids: tuple[str, ...]
    service: ServiceSpec
    notification_value: bytes = _DEFAULT_NOTIFICATION
    manufacturer_data: tuple[int, bytes] | None = None
    service_data: tuple[str, bytes] | None = None

    @classmethod
    def from_document(cls, raw: object) -> PeripheralProfile:
        # Report retired AUTH_READ even when it is hidden in an unknown extension.
        _reject_retired_authorization(raw)
        document = _require_object(
            raw,
            "profile root",
            {"schema_version", "profile_id", "advertising", "services", "notification_value_hex"},
        )
        schema_version = document.get("schema_version")
        if type(schema_version) is not int or schema_version != 1:
            raise ProfileError("schema_version must be 1")

        profile_id = _require_string(document, "profile_id")
        advertising = _require_object(
            document.get("advertising"),
            "advertising",
            {
                "local_name",
                "require_local_name",
                "service_uuids",
                "manufacturer_data",
                "service_data",
            },
        )
        local_name = _require_string(advertising, "local_name")
        require_local_name = advertising.get("require_local_name")
        if not isinstance(require_local_name, bool):
            raise ProfileError("advertising.require_local_name must be a boolean")
        raw_advertised = _require_list(
            advertising.get("service_uuids"), "advertising.service_uuids"
        )
        if not raw_advertised:
            raise ProfileError("advertising.service_uuids must be a non-empty list")
        advertised = tuple(
            _parse_uuid(value, f"advertising.service_uuids[{index}]")
            for index, value in enumerate(raw_advertised)
        )

        raw_services = _require_list(document.get("services"), "services")
        if len(raw_services) != 1:
            raise ProfileError("exactly one root service is required")
        service = ServiceSpec.from_document(raw_services[0])
        if advertised != (service.uuid,):
            raise ProfileError("advertised service must be the single root service")
        if not service.primary or not service.advertise:
            raise ProfileError("the root service must be primary and advertised")
        return cls(
            schema_version,
            profile_id,
            local_name,
            require_local_name,
            advertised,
            service,
            _parse_hex(
                document.get("notification_value_hex", _DEFAULT_NOTIFICATION.hex()),
                "notification_value_hex",
            ),
            _manufacturer_data(advertising),
            _service_data(advertising),
        )

    @classmethod
    def load(cls, path: str | Traversable) -> PeripheralProfile:
        source = Path(path) if isinstance(path, str) else path
        try:
            raw = cast(
                object,
                json.loads(source.read_text(encoding="utf-8"), object_pairs_hook=_unique_object),
            )
        except (OSError, UnicodeError) as error:
            raise ProfileError(f"unable to read profile {source}: {error}") from error
        except json.JSONDecodeError as error:
            raise ProfileError(f"invalid JSON in profile {source}: {error}") from error
        return cls.from_document(raw)

    def characteristic_for_role(self, role: str) -> CharacteristicSpec:
        for characteristic in self.service.characteristics:
            if characteristic.role == role:
                return characteristic
        raise ProfileError(f"profile does not define characteristic role: {role}")

    def semantic_signature(self) -> dict[str, object]:
        """Return provider-independent semantics for profile drift checks."""
        characteristics: list[dict[str, object]] = []
        for item in self.service.characteristics:
            entry: dict[str, object] = {
                "role": item.role,
                "uuid": item.uuid,
                "properties": sorted(item.properties),
                "initial_value_hex": item.initial_value.hex(),
            }
            if item.descriptors:
                entry["descriptors"] = [
                    {
                        "uuid": descriptor.uuid,
                        "properties": sorted(descriptor.properties),
                        "initial_value_hex": descriptor.initial_value.hex(),
                    }
                    for descriptor in item.descriptors
                ]
            characteristics.append(entry)
        signature: dict[str, object] = {
            "schema_version": self.schema_version,
            "require_local_name": self.require_local_name,
            "primary": self.service.primary,
            "advertise": self.service.advertise,
            "characteristics": characteristics,
        }
        # Keep the original signature for profiles with only the implicit defaults.
        if self.notification_value != _DEFAULT_NOTIFICATION:
            signature["notification_value_hex"] = self.notification_value.hex()
        if self.manufacturer_data is not None:
            company_id, payload = self.manufacturer_data
            signature["manufacturer_data"] = {
                "company_id": company_id,
                "payload_hex": payload.hex(),
            }
        if self.service_data is not None:
            service_uuid, payload = self.service_data
            signature["service_data"] = {"uuid": service_uuid, "payload_hex": payload.hex()}
        return signature


def require_basic_gatt_roles(profile: PeripheralProfile) -> None:
    defined = {characteristic.role for characteristic in profile.service.characteristics}
    missing = BASIC_GATT_ROLES - defined
    if missing:
        names = ", ".join(sorted(missing))
        raise ProfileError(f"basic GATT profile is missing required roles: {names}")


def profile_source_sha256(path: str | Path) -> str:
    profile_path = Path(path)
    try:
        content = profile_path.read_bytes()
    except OSError as error:
        raise ProfileError(f"unable to read profile {profile_path}: {error}") from error
    return sha256(content).hexdigest()
