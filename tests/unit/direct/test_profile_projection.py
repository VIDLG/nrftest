from __future__ import annotations

import json
from pathlib import Path
from typing import cast

import pytest

from host.nrftest.cli import DEFAULT_PROFILE
from host.nrftest_fixture import profile as direct
from host.nrftest_fixture import profile_schema
from host.nrftest_fixture.fixture_contract import load_contract
from host.nrftest_fixture.fixture_session import load_session_profile

FIRMWARE = Path(direct.__file__).parent / "firmware"
PROFILE = FIRMWARE / "profiles" / "multifunction-rf-v2-a.json"


def _document(path: Path) -> dict[str, object]:
    return cast(dict[str, object], json.loads(path.read_bytes()))


def _entry(items: object, index: int) -> dict[str, object]:
    return cast(list[dict[str, object]], items)[index]


def test_hosts_share_profile_types_and_errors() -> None:
    assert direct.ProfileError is profile_schema.ProfileError


@pytest.mark.parametrize(("slot", "payload"), [("a", b"\xb1\xeb"), ("b", b"\xb2\xeb")])
def test_multifunction_projection_preserves_order_and_btp_masks(slot: str, payload: bytes) -> None:
    path = FIRMWARE / "profiles" / f"multifunction-rf-v2-{slot}.json"
    profile = profile_schema.PeripheralProfile.load(path)
    plan = direct.multifunction_profile(slot)
    assert plan == direct.parse_profile(_document(path))
    assert plan.service_uuid == profile.service.uuid
    assert plan.manufacturer_data == profile.manufacturer_data == (89, payload)
    assert plan.service_data == profile.service_data == ("fe00", b"\xb1\xeb")
    assert [
        (c.role, c.properties, c.permissions, c.requires_ccc) for c in plan.characteristics
    ] == [
        ("read-write", 0x0E, 3, False),
        ("updates", 0x32, 1, True),
        ("indications", 0x22, 1, True),
        ("read-only", 0x02, 1, False),
        ("write-only", 0x0C, 2, False),
    ]
    assert plan.characteristic_for_role("updates").descriptors == (
        direct.DescriptorPlan("00002901-0000-1000-8000-00805f9b34fb", 3, b"Events"),
    )
    assert plan.recovery_target().expected_value == profile.notification_value == b"\xef"


def test_legacy_defaults_and_empty_sections_remain_distinct() -> None:
    document = _document(DEFAULT_PROFILE)
    service = _entry(document["services"], 0)
    items = cast(list[dict[str, object]], service["characteristics"])
    del items[2:]
    del items[0]["initial_value_hex"]
    profile = profile_schema.PeripheralProfile.from_document(document)
    plan = direct.parse_profile(document)
    assert plan == direct.ProfilePlan(
        profile.profile_id, profile.local_name, profile.service.uuid, b"\xef", plan.characteristics
    )
    assert plan.characteristics[0].initial_value == b""
    assert plan.characteristics[1].descriptors == ()

    document["notification_value_hex"] = "CaFe"
    advertising = cast(dict[str, object], document["advertising"])
    advertising.update(
        require_local_name=True,
        manufacturer_data={"company_id": 0},
        service_data={"uuid": "0xFE00", "payload_hex": ""},
    )
    plan = direct.parse_profile(document)
    assert plan.manufacturer_data == (0, b"")
    assert plan.service_data == ("fe00", b"")
    assert plan.recovery_target().expected_value == b"\xca\xfe"
    assert plan.recovery_target().scan_name_prefix == plan.local_name


def test_normalization_preserves_raw_session_descriptor_guard(tmp_path: Path) -> None:
    document = _document(PROFILE)
    service = _entry(document["services"], 0)
    updates = _entry(service["characteristics"], 1)
    descriptor = _entry(updates["descriptors"], 0)
    descriptor["uuid"] = "0x2901"
    assert direct.parse_profile(document) == direct.load_profile(PROFILE)
    assert descriptor["uuid"] == "0x2901"
    path = tmp_path / "profile.json"
    _ = path.write_text(json.dumps(document), encoding="utf-8")
    contract = load_contract(FIRMWARE / "contracts" / PROFILE.name)
    with pytest.raises(direct.ProfileError, match="canonical CUD"):
        _ = load_session_profile(contract, path)


@pytest.mark.parametrize(
    ("section", "change", "error"),
    [
        ("root", {"schema_version": True}, "schema_version"),
        (
            "root",
            {"extension": [{"read_authorization": False}]},
            "must not request authorization.*AUTH_READ",
        ),
        ("root", {"notification_value_hex": "00 ff"}, "notification_value_hex"),
        ("advertising", {"require_local_name": 1}, "require_local_name"),
        (
            "advertising",
            {"service_uuids": ["fd000000-0000-4000-8000-000000000000"]},
            "advertised service",
        ),
        ("advertising", {"manufacturer_data": None}, "manufacturer_data"),
        ("advertising", {"service_data": None}, "service_data"),
        ("manufacturer", {"company_id": False}, "company_id"),
        ("manufacturer", {"payload_hex": "00\n"}, "payload_hex"),
        ("service_data", {"uuid": "0x+123"}, "service_data.uuid"),
        ("service_data", {"uuid": "00112233445566778899aabbccddeeff"}, "service_data.uuid"),
        ("service", {"advertise": False}, "primary and advertised"),
        ("service", {"primary": 1}, "primary"),
        ("updates", {"permissions": 0x43}, "permissions"),
        ("updates", {"uuid": "fff2-00000000-4000-8000-000000000000"}, "uuid"),
        ("updates", {"properties": ["read", "notify"]}, "properties for role updates"),
        ("updates", {"initial_value_hex": " 00"}, "initial_value_hex"),
        ("descriptor", {"uuid": "2902"}, "managed CCC"),
        ("descriptor", {"properties": ["read", "read"]}, "duplicates"),
        ("descriptor", {"initial_value_hex": "0x00"}, "initial_value_hex"),
        ("descriptor", {"initial_value": "00"}, "unknown fields"),
    ],
)
def test_hosts_reject_the_same_invalid_documents(
    section: str, change: dict[str, object], error: str
) -> None:
    document = _document(PROFILE)
    advertising = cast(dict[str, object], document["advertising"])
    service = _entry(document["services"], 0)
    updates = _entry(service["characteristics"], 1)
    sections = {
        "root": document,
        "advertising": advertising,
        "manufacturer": cast(dict[str, object], advertising["manufacturer_data"]),
        "service_data": cast(dict[str, object], advertising["service_data"]),
        "service": service,
        "updates": updates,
        "descriptor": _entry(updates["descriptors"], 0),
    }
    sections[section].update(change)
    for parse in (profile_schema.PeripheralProfile.from_document, direct.parse_profile):
        with pytest.raises(profile_schema.ProfileError, match=error):
            _ = parse(document)


def test_loaders_reject_duplicate_json_fields_before_projection(tmp_path: Path) -> None:
    path = tmp_path / "duplicate.json"
    source = PROFILE.read_text(encoding="utf-8")
    _ = path.write_text(
        source.replace('"company_id":', '"company_id": 0, "company_id":', 1), encoding="utf-8"
    )
    for load in (profile_schema.PeripheralProfile.load, direct.load_profile):
        with pytest.raises(profile_schema.ProfileError, match="duplicate JSON field: company_id"):
            _ = load(path)
