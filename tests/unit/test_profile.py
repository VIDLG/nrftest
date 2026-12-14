from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import cast

import pytest

from host.nrftest.cli import DEFAULT_PROFILE
from host.nrftest_fixture.profile_schema import (
    BASIC_GATT_ROLES,
    PeripheralProfile,
    ProfileError,
    profile_source_sha256,
    require_basic_gatt_roles,
)

REBUILD_PROFILE = DEFAULT_PROFILE.parent / "rebuild-gatt-v1.json"

DEFAULT_PROFILE_SHA256 = "0fd9a2cd456fc6f07e8c6d0b16cffedde342533a7c5b3b7e52f8522f95b9845d"

PROFILE: dict[str, object] = {
    "schema_version": 1,
    "profile_id": "nrf52840-basic-gatt-v1",
    "advertising": {
        "local_name": "RF-Basic",
        "require_local_name": False,
        "service_uuids": ["fd000000-0000-4000-8000-000000000000"],
    },
    "services": [
        {
            "uuid": "fd000000-0000-4000-8000-000000000000",
            "primary": True,
            "advertise": True,
            "characteristics": [
                {
                    "role": "read-write",
                    "uuid": "fff10000-0000-4000-8000-000000000000",
                    "properties": ["read", "write", "write_without_response"],
                    "initial_value_hex": "00",
                },
                {
                    "role": "updates",
                    "uuid": "fff20000-0000-4000-8000-000000000000",
                    "properties": ["read", "notify", "indicate"],
                    "initial_value_hex": "00",
                },
            ],
        }
    ],
}


def test_active_profile_preserves_the_reviewed_basic_gatt_contract() -> None:
    profile = PeripheralProfile.load(DEFAULT_PROFILE)

    assert profile.profile_id == "nrf52840-basic-gatt-v1"
    assert profile.local_name == "RF-Basic"
    assert profile.require_local_name is False
    assert profile.advertised_service_uuids == ("fd000000-0000-4000-8000-000000000000",)
    assert profile.service.uuid == "fd000000-0000-4000-8000-000000000000"
    assert profile.service.primary is True
    assert profile.service.advertise is True
    assert {item.role for item in profile.service.characteristics} == BASIC_GATT_ROLES

    expected = {
        "read-write": (
            "fff10000-0000-4000-8000-000000000000",
            frozenset({"read", "write", "write_without_response"}),
            b"\x00",
        ),
        "updates": (
            "fff20000-0000-4000-8000-000000000000",
            frozenset({"read", "notify", "indicate"}),
            b"\x00",
        ),
        "read-only": (
            "fff30000-0000-4000-8000-000000000000",
            frozenset({"read"}),
            b"READ_1",
        ),
        "write-only": (
            "fff40000-0000-4000-8000-000000000000",
            frozenset({"write", "write_without_response"}),
            b"\x00",
        ),
    }
    for role, contract in expected.items():
        characteristic = profile.characteristic_for_role(role)
        assert (
            characteristic.uuid,
            characteristic.properties,
            characteristic.initial_value,
        ) == contract

    require_basic_gatt_roles(profile)
    assert profile_source_sha256(DEFAULT_PROFILE) == DEFAULT_PROFILE_SHA256


def test_rebuild_profile_has_distinct_identity_and_the_same_four_roles() -> None:
    basic = PeripheralProfile.load(DEFAULT_PROFILE)
    rebuild = PeripheralProfile.load(REBUILD_PROFILE)

    assert rebuild.schema_version == basic.schema_version == 1
    assert rebuild.profile_id == "nrf52840-rebuild-gatt-v1"
    assert rebuild.local_name == "RF-Rebuild"
    assert rebuild.advertised_service_uuids == ("fd000001-0000-4000-8000-000000000000",)
    assert {item.role for item in rebuild.service.characteristics} == BASIC_GATT_ROLES
    assert rebuild.characteristic_for_role("read-only").initial_value == b"Rebuild"
    basic_uuids = {basic.service.uuid, *(item.uuid for item in basic.service.characteristics)}
    assert rebuild.service.uuid not in basic_uuids
    assert basic_uuids.isdisjoint(item.uuid for item in rebuild.service.characteristics)


def _object(value: object) -> dict[str, object]:
    assert isinstance(value, dict)
    return cast(dict[str, object], value)


def _array(value: object) -> list[object]:
    assert isinstance(value, list)
    return cast(list[object], value)


def _characteristic(document: dict[str, object], index: int) -> dict[str, object]:
    service = _object(_array(document["services"])[0])
    return _object(_array(service["characteristics"])[index])


def test_semantic_signature_is_provider_independent_and_property_order_stable() -> None:
    reordered = copy.deepcopy(PROFILE)
    reordered["profile_id"] = "different-provider"
    _object(reordered["advertising"])["local_name"] = "DifferentName"
    _array(_characteristic(reordered, 0)["properties"]).reverse()

    original_signature = PeripheralProfile.from_document(PROFILE).semantic_signature()
    reordered_signature = PeripheralProfile.from_document(reordered).semantic_signature()

    assert reordered_signature == original_signature
    assert "profile_id" not in original_signature
    assert "local_name" not in original_signature


def test_schema_allows_a_valid_role_subset_for_noncanonical_profiles(tmp_path: Path) -> None:
    path = tmp_path / "profile.json"
    _ = path.write_text(json.dumps(PROFILE), encoding="utf-8")

    profile = PeripheralProfile.load(path)

    assert tuple(item.role for item in profile.service.characteristics) == (
        "read-write",
        "updates",
    )
    with pytest.raises(ProfileError, match="missing required roles: read-only, write-only"):
        require_basic_gatt_roles(profile)


def test_multifunction_fields_survive_parsing_and_signature_checks() -> None:
    document = copy.deepcopy(PROFILE)
    document["notification_value_hex"] = "cafe"
    advertising = _object(document["advertising"])
    advertising["manufacturer_data"] = {"company_id": 89, "payload_hex": "b2eb"}
    advertising["service_data"] = {"uuid": "0xFE00", "payload_hex": "b1eb"}
    descriptor = {
        "uuid": "00002901-0000-1000-8000-00805f9b34fb",
        "properties": ["write", "read"],
        "initial_value_hex": "4576656e7473",
    }
    _characteristic(document, 1)["descriptors"] = [descriptor]

    profile = PeripheralProfile.from_document(document)
    assert profile.notification_value == b"\xca\xfe"
    assert profile.manufacturer_data == (89, b"\xb2\xeb")
    assert profile.service_data == ("fe00", b"\xb1\xeb")
    (description,) = profile.characteristic_for_role("updates").descriptors
    assert description.initial_value == b"Events"
    assert description.properties == {"read", "write"}
    signature = profile.semantic_signature()
    assert json.loads(json.dumps(signature)) == signature
    assert signature["notification_value_hex"] == "cafe"
    descriptor["initial_value_hex"] = "01"
    assert PeripheralProfile.from_document(document).semantic_signature() != signature


def test_empty_ad_payloads_are_distinct_from_absent_sections() -> None:
    original = PeripheralProfile.from_document(PROFILE)
    assert original.notification_value == b"\xef"
    assert original.manufacturer_data is original.service_data is None
    assert "manufacturer_data" not in original.semantic_signature()
    assert "notification_value_hex" not in original.semantic_signature()
    document = copy.deepcopy(PROFILE)
    advertising = _object(document["advertising"])
    advertising["manufacturer_data"] = {"company_id": 0}
    service_uuid = "fedc1234-0000-4000-8000-000000000000"
    advertising["service_data"] = {"uuid": service_uuid.upper(), "payload_hex": ""}
    profile = PeripheralProfile.from_document(document)
    assert profile.manufacturer_data == (0, b"")
    assert profile.service_data == (service_uuid, b"")
    assert original.semantic_signature() != profile.semantic_signature()


@pytest.mark.parametrize(
    ("key", "section"),
    [
        ("manufacturer_data", {"company_id": True}),
        ("manufacturer_data", {"company_id": 65536}),
        ("manufacturer_data", {"company_id": 1, "payload_hex": "ff" * 253}),
        ("manufacturer_data", {"company_id": 1, "payload": "00"}),
        ("service_data", {"uuid": "0x+123"}),
        ("service_data", {"uuid": "ffff", "payload_hex": None}),
        ("service_data", {"uuid": "fe00", "payload_hex": "00" * 239}),
        ("service_data", {"uuid": "fe00", "unknown": 0}),
    ],
)
def test_rejects_invalid_ad_sections(key: str, section: object) -> None:
    document = copy.deepcopy(PROFILE)
    _object(document["advertising"])[key] = section
    with pytest.raises(ProfileError, match=key):
        PeripheralProfile.from_document(document)


@pytest.mark.parametrize(
    "descriptors",
    [
        None,
        [{"uuid": "2800", "properties": ["read"]}],
        [{"uuid": "2803", "properties": ["read"]}],
        [{"uuid": "fff10000-0000-4000-8000-000000000000", "properties": ["read"]}],
        [{"uuid": "2901", "properties": ["notify"]}],
        [{"uuid": "2901", "properties": ["read", "read"]}],
        [{"uuid": "2901", "properties": ["read"], "initial_value_hex": "f"}],
        [{"uuid": "00002902-0000-1000-8000-00805f9b34fb", "properties": ["read"]}],
        [
            {"uuid": "2901", "properties": ["read"]},
            {"uuid": "00002901-0000-1000-8000-00805f9b34fb", "properties": ["read"]},
        ],
    ],
)
def test_rejects_invalid_or_ambiguous_descriptors(descriptors: object) -> None:
    document = copy.deepcopy(PROFILE)
    _characteristic(document, 1)["descriptors"] = descriptors
    with pytest.raises(ProfileError, match="descriptor"):
        PeripheralProfile.from_document(document)


def test_rejects_malformed_notification_and_retired_authorization() -> None:
    document = copy.deepcopy(PROFILE)
    document["notification_value_hex"] = "zz"
    with pytest.raises(ProfileError, match="notification_value_hex"):
        PeripheralProfile.from_document(document)
    del document["notification_value_hex"]
    _characteristic(document, 1)["read_authorization"] = False
    with pytest.raises(ProfileError, match="AUTH_READ"):
        PeripheralProfile.from_document(document)


def test_rejects_advertising_root_service_mismatch() -> None:
    document = copy.deepcopy(PROFILE)
    _object(document["advertising"])["service_uuids"] = ["fd000001-0000-4000-8000-000000000000"]

    with pytest.raises(ProfileError, match="advertised service"):
        _ = PeripheralProfile.from_document(document)


def test_rejects_duplicate_characteristic_roles_and_uuids() -> None:
    duplicate_role = copy.deepcopy(PROFILE)
    service = _object(_array(duplicate_role["services"])[0])
    _array(service["characteristics"]).append(
        {
            "role": "read-write",
            "uuid": "fff50000-0000-4000-8000-000000000000",
            "properties": ["read", "write", "write_without_response"],
        }
    )
    with pytest.raises(ProfileError, match="roles must be unique"):
        _ = PeripheralProfile.from_document(duplicate_role)

    duplicate_uuid = copy.deepcopy(PROFILE)
    _characteristic(duplicate_uuid, 1)["uuid"] = "fff10000-0000-4000-8000-000000000000"
    with pytest.raises(ProfileError, match="UUIDs must be unique"):
        _ = PeripheralProfile.from_document(duplicate_uuid)


def test_rejects_properties_that_do_not_match_the_role_contract() -> None:
    document = copy.deepcopy(PROFILE)
    _characteristic(document, 0)["properties"] = ["read", "write"]

    with pytest.raises(ProfileError, match="properties for role read-write"):
        _ = PeripheralProfile.from_document(document)


def test_rejects_invalid_initial_value_hex() -> None:
    document = copy.deepcopy(PROFILE)
    _characteristic(document, 0)["initial_value_hex"] = "0"

    with pytest.raises(ProfileError, match="even number of hex digits"):
        _ = PeripheralProfile.from_document(document)
