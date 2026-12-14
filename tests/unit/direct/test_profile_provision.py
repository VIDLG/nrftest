from __future__ import annotations

import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock

from host.nrftest_fixture import profile as profile_mod
from host.nrftest_fixture.btp_commands import BtpCommandError
from host.nrftest_fixture.btp_session import BtpSession
from host.nrftest_fixture.btp_transport import FramedTransport
from host.nrftest_fixture.gatt_commands import (
    GATT_GET_ATTRIBUTES,
    GATT_SET_VALUE,
    GattAttribute,
    GattAttributeValue,
    GattCommands,
    uuid_to_le_bytes,
)
from host.nrftest_fixture.profile import (
    GattProvisioning,
    ProfileError,
    ProfilePlan,
    load_profile,
    multifunction_profile,
    provision,
    remove_profile_services,
)
from tests.unit.direct.fake_gatt import FakeGatt
from tests.unit.direct.test_gatt_commands import GattWire

PROFILES_ROOT = Path(profile_mod.__file__).parent / "firmware" / "profiles"
LIVE_PROFILES = (
    PROFILES_ROOT / "multifunction-rf-v2-a.json",
    PROFILES_ROOT / "multifunction-rf-v2-b.json",
)


class ProfileRemovalTests(unittest.TestCase):
    def setUp(self) -> None:
        self.gatt = Mock(spec=GattCommands)
        self.table = (
            GattAttribute(35, 1, "2800"),
            GattAttribute(36, 1, "2802"),
            GattAttribute(41, 1, "2800"),
            GattAttribute(42, 1, "00002802-0000-1000-8000-00805f9b34fb"),
            GattAttribute(47, 1, "2801"),
            GattAttribute(48, 1, "2803"),
            GattAttribute(49, 0x41, "2a19"),
            GattAttribute(0xFFFD, 1, "2801"),
            GattAttribute(0xFFFE, 1, "2803"),
            GattAttribute(0xFFFF, 0x41, "2a37"),
        )
        self.values = {
            35: GattAttributeValue(0, uuid_to_le_bytes("180d")),
            41: GattAttributeValue(0, uuid_to_le_bytes("1810")),
            47: GattAttributeValue(0, uuid_to_le_bytes("180f")),
            0xFFFD: GattAttributeValue(0, uuid_to_le_bytes("180d")),
        }
        self.gatt.get_attributes.return_value = self.table
        self.gatt.get_attribute_value.side_effect = self.values.__getitem__

    def test_retained_include_of_later_duplicate_blocks_the_first_removal(self) -> None:
        for target, suffix in (
            ("180d", b"\x0d\x18"),
            (multifunction_profile("a").service_uuid, b""),
        ):
            with self.subTest(target=target):
                self.values[35] = self.values[0xFFFD] = GattAttributeValue(
                    0, uuid_to_le_bytes(target)
                )
                self.values[42] = GattAttributeValue(0, b"\xfd\xff\xff\xff" + suffix)
                with self.assertRaisesRegex(ProfileError, "Include.*42.*65533"):
                    list(remove_profile_services(self.gatt, target))
                self.gatt.remove_service_containing_handle.assert_not_called()

    def test_unreadable_or_ambiguous_retained_include_blocks_removal(self) -> None:
        for result in (
            GattAttributeValue(2, b""),
            GattAttributeValue(0, b"\x2f\x00\x31"),
            GattAttributeValue(0, b"\x2f\x00\x31\x00\x0f"),
            GattAttributeValue(0, b"\x2f\x00\x2e\x00"),
            GattAttributeValue(0, b"\x30\x00\x31\x00"),
            GattAttributeValue(0, b"\x2f\x00\x31\x00\x0d\x18"),
        ):
            with self.subTest(result=result):
                self.values[42] = result
                with self.assertRaises(ProfileError):
                    list(remove_profile_services(self.gatt, "180d"))
                self.gatt.remove_service_containing_handle.assert_not_called()

    def test_unrelated_include_and_includes_owned_by_removed_services_are_allowed(self) -> None:
        self.values[42] = GattAttributeValue(0, b"\x2f\x00\x31\x00\x0f\x18")
        self.gatt.get_attributes.side_effect = [self.table, self.table[2:], self.table[2:7]]
        self.assertEqual(list(remove_profile_services(self.gatt, "180d")), [35, 0xFFFD])
        self.assertEqual(self.gatt.remove_service_containing_handle.call_count, 2)


class ProfileProvisionTests(unittest.TestCase):
    def test_loads_canonical_profile_and_maps_roles(self) -> None:
        profile = load_profile(LIVE_PROFILES[0])
        self.assertEqual(profile.profile_id, "nrf52840-multifunction-v2-a")
        self.assertEqual(len(profile.characteristics), 5)
        self.assertTrue(profile.characteristics[1].requires_ccc)

        gatt = FakeGatt(profile)
        mapping = provision(gatt, profile)
        self.assertEqual(mapping["read-write"], 0x0025)
        self.assertEqual(sum(call[0] == "descriptor" for call in gatt.calls), 3)
        self.assertEqual(gatt.calls[0][0], "service")
        self.assertEqual(gatt.calls[-1][0], "start")

    def test_live_v2_profiles_project_distinct_recovery_targets(self) -> None:
        targets = [load_profile(path).recovery_target() for path in LIVE_PROFILES]

        self.assertEqual(
            [target.service_uuid for target in targets],
            [
                "fd600000-0000-4000-8000-000000000000",
                "fd700000-0000-4000-8000-000000000000",
            ],
        )
        self.assertEqual(
            {target.characteristic_uuid for target in targets},
            {"fff20000-0000-4000-8000-000000000000"},
        )
        self.assertEqual([target.expected_value for target in targets], [b"\xef", b"\xef"])

    def test_recovery_target_rejects_missing_updates_role(self) -> None:
        profile = load_profile(LIVE_PROFILES[0])
        without_updates = ProfilePlan(
            profile.profile_id,
            profile.local_name,
            profile.service_uuid,
            profile.notification_value,
            tuple(ch for ch in profile.characteristics if ch.role != "updates"),
            profile.require_local_name,
        )

        with self.assertRaisesRegex(ProfileError, "no 'updates' role"):
            without_updates.recovery_target()

    def test_indication_profile_is_indication_only(self) -> None:
        profile = load_profile(LIVE_PROFILES[0])
        indication = profile.characteristic_for_role("indications")
        self.assertTrue(indication.requires_ccc)
        self.assertNotEqual(indication.properties & (1 << 5), 0)
        self.assertEqual(indication.properties & (1 << 4), 0)
        self.assertEqual(indication.uuid, "fff50000-0000-4000-8000-000000000000")

    def test_live_profiles_bind_the_same_handles_on_build_and_attach(self) -> None:
        for slot in ("a", "b"):
            with self.subTest(slot=slot):
                profile = multifunction_profile(slot)
                gatt = FakeGatt(profile)
                handles = provision(gatt, profile)
                self.assertEqual(len(handles), 5)
                self.assertIn(("descriptor", (0, 3, "2901")), gatt.calls)
                gatt.calls.clear()
                self.assertEqual(provision(gatt, profile), handles)
                self.assertEqual(
                    gatt.calls,
                    [
                        ("value", (0x25, b"\x00")),
                        ("value", (0x27, b"\x00")),
                        ("value", (0x29, b"Events")),
                        ("value", (0x2B, b"\x00")),
                        ("value", (0x2E, b"READ_1")),
                        ("value", (0x30, b"\x00")),
                    ],
                )

    def test_forty_long_characteristics_validate_the_last_page_before_any_write(self) -> None:
        base = multifunction_profile("a")
        profile = replace(
            base,
            characteristics=tuple(
                replace(
                    base.characteristics[0], role=f"ch{i}", uuid=f"12345678-1234-5678-9876-{i:012x}"
                )
                for i in range(40)
            ),
        )
        resident = FakeGatt(profile)
        # Static rows precede the Tester's dynamic attribute pool.
        rows = [GattAttribute(1, 1, "2800")]
        rows.extend(GattAttribute(i, 1, "2a00") for i in range(2, 0x23))
        rows.extend(resident.rows)
        for legacy in (True, False):
            for tail in ("unreadable", "duplicate", "foreign", "valid"):
                with self.subTest(legacy=legacy, tail=tail):
                    wire = GattWire(rows.copy(), legacy=legacy)
                    wire.values = {1: GattAttributeValue(0, b"\x00\x18"), **resident.values}
                    if tail == "unreadable":
                        wire.values[rows[-2].handle] = GattAttributeValue(1, b"")
                    if tail in ("duplicate", "foreign"):
                        root = rows[-1].handle + 1
                        wire.rows.append(GattAttribute(root, 1, "2801"))
                        wire.values[root] = (
                            resident.values[0x23]
                            if tail == "duplicate"
                            else GattAttributeValue(0, b"\x0f\x18")
                        )
                    commands = GattCommands(BtpSession(FramedTransport(wire)))
                    state = GattProvisioning()
                    if tail in ("unreadable", "duplicate"):
                        error = "ATT" if tail == "unreadable" else "appears 2 times"
                        with self.assertRaisesRegex(ProfileError, error):
                            provision(commands, profile, state)
                        self.assertFalse(any(r.opcode == GATT_SET_VALUE for r in wire.requests))
                    else:
                        handles = provision(commands, profile, state)
                        self.assertEqual(handles, {f"ch{i}": 0x25 + 2 * i for i in range(40)})
                        self.assertEqual(state.exclusive, tail != "foreign")
                        writes = [r for r in wire.requests if r.opcode == GATT_SET_VALUE]
                        self.assertEqual(len(writes), 40)
                        self.assertEqual(wire.requests[-40:], writes)
                    probes = sum(r.opcode == GATT_GET_ATTRIBUTES for r in wire.requests)
                    self.assertTrue(2 <= probes <= 5)

    def test_other_slot_cannot_supply_resident_or_new_profile_handles(self) -> None:
        for requested, resident in (("a", "b"), ("b", "a")):
            for attached in (True, False):
                with self.subTest(requested=requested, attached=attached):
                    gatt = FakeGatt(multifunction_profile(resident))
                    gatt.attached = attached
                    with self.assertRaises(ProfileError):
                        provision(gatt, multifunction_profile(requested))
                    if attached:
                        self.assertEqual(gatt.calls, [])
                    else:
                        self.assertEqual(gatt.calls[-1], ("start", None))

    def test_invalid_resident_topology_never_mutates(self) -> None:
        profile = multifunction_profile("a")
        rows = FakeGatt(profile).rows
        root, rw, ccc, cud = rows[0], rows[2], rows[5], rows[6]
        cases = {
            "secondary root": [replace(root, uuid="2801"), *rows[1:]],
            "orphan values": rows[1:],
            "wrong descriptor owner": [*rows[:6], *rows[7:], replace(cud, handle=0x31)],
            "missing CCC": [*rows[:9], *rows[10:]],
            "extra CCC": [*rows, replace(ccc, handle=0x31)],
            "duplicate CCC": [*rows[:6], replace(ccc, handle=cud.handle), *rows[7:]],
            "invalid CCC permissions": [*rows[:5], replace(ccc, permissions=1), *rows[6:]],
            "invalid CUD permissions": [*rows[:6], replace(cud, permissions=0x41), *rows[7:]],
            "duplicate value": [*rows, replace(rw, handle=0x31)],
            "duplicate handle": [*rows[:-1], replace(rows[-1], handle=rows[-2].handle)],
            "duplicate declaration": [
                *rows,
                GattAttribute(0x31, 1, "2803"),
                replace(rw, handle=0x32),
            ],
            "wrong permissions": [*rows[:-1], replace(rows[-1], permissions=0x43)],
        }
        for issue, table in cases.items():
            with self.subTest(issue=issue):
                gatt = FakeGatt(profile)
                gatt.attached = True
                gatt.rows = table
                with self.assertRaises(ProfileError):
                    provision(gatt, profile)
                self.assertEqual(gatt.calls, [])

    def test_descriptor_cannot_be_borrowed_from_another_service(self) -> None:
        profile = multifunction_profile("b")
        for boundary in ("2800", "2801"):
            for missing in (True, False):
                with self.subTest(boundary=boundary, missing=missing):
                    gatt = FakeGatt(profile)
                    gatt.attached = True
                    gatt.rows.extend(
                        [
                            GattAttribute(0x31, 1, boundary),
                            GattAttribute(0x32, 1, "2803"),
                            GattAttribute(0x33, 0x41, "2a19"),
                            GattAttribute(0x34, 0x43, "2901"),
                        ]
                    )
                    gatt.values[0x31] = GattAttributeValue(0, b"\x0f\x18")
                    if missing:
                        gatt.rows.pop(6)
                        with self.assertRaisesRegex(ProfileError, "descriptor"):
                            provision(gatt, profile)
                        self.assertEqual(gatt.calls, [])
                    else:
                        provision(gatt, profile)
                        self.assertIn(("value", (0x29, b"Events")), gatt.calls)
                        self.assertNotIn(("value", (0x34, b"Events")), gatt.calls)

    def test_failed_inventory_or_inconsistent_declaration_never_mutates(self) -> None:
        profile = multifunction_profile("a")
        gatt = FakeGatt(profile)
        gatt.get_attributes = Mock(side_effect=BtpCommandError("read failed"))
        with self.assertRaises(ProfileError):
            provision(gatt, profile)
        self.assertEqual(gatt.calls, [])

        last = gatt.values[0x2F].value
        for issue, handle, result in (
            ("service ATT failure", 0x23, GattAttributeValue(1, gatt.values[0x23].value)),
            ("characteristic ATT failure", 0x2F, GattAttributeValue(1, last)),
            ("truncated declaration", 0x2F, GattAttributeValue(0, last[:3])),
            ("wrong properties", 0x2F, GattAttributeValue(0, b"\x02" + last[1:])),
            (
                "wrong value handle",
                0x2F,
                GattAttributeValue(0, last[:1] + b"\x25\x00" + last[3:]),
            ),
            (
                "wrong declared UUID",
                0x2F,
                GattAttributeValue(
                    0,
                    last[:3] + uuid_to_le_bytes(profile.characteristic_for_role("updates").uuid),
                ),
            ),
        ):
            with self.subTest(issue=issue):
                gatt = FakeGatt(profile)
                gatt.attached = True
                gatt.values[handle] = result
                with self.assertRaises(ProfileError):
                    provision(gatt, profile)
                self.assertEqual(gatt.calls, [])

    def test_advertising_name_policy_is_strict_bool_and_legacy_plan_compatible(self) -> None:
        source = LIVE_PROFILES[0]
        profile = load_profile(source)
        self.assertFalse(profile.require_local_name)
        legacy = ProfilePlan(
            profile.profile_id,
            profile.local_name,
            profile.service_uuid,
            profile.notification_value,
            profile.characteristics,
        )
        self.assertFalse(legacy.require_local_name)
        document = json.loads(source.read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "profile.json"
            for value in (False, True):
                with self.subTest(valid=value):
                    document["advertising"]["require_local_name"] = value
                    path.write_text(json.dumps(document), encoding="utf-8")
                    self.assertIs(load_profile(path).require_local_name, value)
            for value in (None, 0, 1, "false", "true", [], {}):
                with self.subTest(invalid=value):
                    document["advertising"]["require_local_name"] = value
                    path.write_text(json.dumps(document), encoding="utf-8")
                    with self.assertRaisesRegex(ProfileError, "require_local_name"):
                        load_profile(path)
            del document["advertising"]["require_local_name"]
            path.write_text(json.dumps(document), encoding="utf-8")
            with self.assertRaisesRegex(ProfileError, "require_local_name"):
                load_profile(path)

    def test_missing_profile_is_rejected(self) -> None:
        with self.assertRaises(ProfileError):
            load_profile(Path("/does/not/exist.json"))

    def test_duplicate_root_service_fails_closed_before_append(self) -> None:
        profile = multifunction_profile("a")
        gatt = FakeGatt(profile)
        gatt.attached = True
        root = gatt.rows[0]
        duplicate = replace(root, handle=gatt.rows[-1].handle + 1)
        gatt.rows.append(duplicate)
        gatt.values[duplicate.handle] = gatt.values[root.handle]
        with self.assertRaisesRegex(ProfileError, "appears 2 times"):
            provision(gatt, profile)
        self.assertEqual(gatt.calls, [])

    def test_incomplete_existing_root_service_fails_closed_before_append(self) -> None:
        profile = multifunction_profile("a")
        gatt = FakeGatt(profile)
        gatt.attached = True
        gatt.rows = gatt.rows[:3]
        with self.assertRaisesRegex(ProfileError, "incomplete characteristic topology"):
            provision(gatt, profile)
        self.assertEqual(gatt.calls, [])


if __name__ == "__main__":
    unittest.main()
