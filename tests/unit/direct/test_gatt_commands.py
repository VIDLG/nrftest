from __future__ import annotations

import struct
import unittest
from collections import deque

from host.nrftest_fixture.btp_commands import GATT, BtpCommandError, BtpStatusError
from host.nrftest_fixture.btp_protocol import TESTER_MAX_PAYLOAD, BtpFrame
from host.nrftest_fixture.btp_session import BtpSession
from host.nrftest_fixture.btp_transport import FramedTransport
from host.nrftest_fixture.gatt_commands import (
    GATT_GET_ATTRIBUTE_VALUE,
    GATT_GET_ATTRIBUTES,
    GATT_SET_VALUE,
    GattAttribute,
    GattAttributeValue,
    GattCommands,
    uuid_to_le_bytes,
)
from host.nrftest_fixture.gatt_commands import (
    tester_characteristic_native_permissions as native_permissions,
)


class FakeSession:
    def __init__(self, responses: list[BtpFrame]) -> None:
        self.responses = deque(responses)
        self.requests: list[dict[str, object]] = []

    def request(self, **kwargs: object) -> BtpFrame:
        self.requests.append(kwargs)
        return self.responses.popleft()


class GattWire:
    """Respond to each encoded request with fragmented Tester UART bytes."""

    def __init__(self, rows: list[GattAttribute], *, legacy: bool = False) -> None:
        self.rows = rows
        self.legacy = legacy
        self.values: dict[int, GattAttributeValue] = {}
        self.requests: list[BtpFrame] = []
        self.pending = b""
        self.closed = False

    def write(self, data: bytes) -> None:
        assert not self.pending and not self.closed
        request = BtpFrame.decode(data)
        self.requests.append(request)
        self.pending = self.reply(request).encode()
        assert len(self.pending) <= 1024

    def read(self, timeout: float) -> bytes:
        chunk, self.pending = self.pending[:17], self.pending[17:]
        return chunk

    def close(self) -> None:
        self.closed = True

    def reply(self, request: BtpFrame) -> BtpFrame:
        assert (request.service, request.index) == (GATT, 0)
        if request.opcode == GATT_GET_ATTRIBUTE_VALUE:
            result = self.values[struct.unpack_from("<H", request.payload, 7)[0]]
            payload = struct.pack("<BH", result.att_response, len(result.value)) + result.value
            return BtpFrame(GATT, request.opcode, 0, payload)
        if request.opcode == GATT_SET_VALUE:
            return BtpFrame(GATT, request.opcode, 0)
        assert request.opcode == GATT_GET_ATTRIBUTES
        first, last, size = struct.unpack_from("<HHB", request.payload)
        wanted = request.payload[5:]
        assert 1 <= first <= last and size == len(wanted)
        payload = bytearray(b"\x00")
        for row in self.rows:
            raw = uuid_to_le_bytes(row.uuid)
            if not first <= row.handle <= last or (wanted and raw != wanted):
                continue
            entry = struct.pack("<HBB", row.handle, row.permissions, len(raw)) + raw
            if len(payload) + len(entry) > TESTER_MAX_PAYLOAD:
                if self.legacy:
                    break
                return BtpFrame(GATT, 0, 0, b"\x01")
            payload.extend(entry)
            payload[0] += 1
        return BtpFrame(GATT, request.opcode, 0, bytes(payload))


LONG_UUID = "00112233-4455-6677-8899-aabbccddeeff"


class GattCommandsTests(unittest.TestCase):
    def test_tester_native_permissions_are_not_btp_authorization_bits(self) -> None:
        for supplied, native in (
            (0x03, 0x43),
            (0x43, 0x43),
            (0x40, 0x41),
            (0x80, 0x42),
            (0x44, 0x44),
            (0x88, 0x48),
            (0x50, 0x50),
            (0xA0, 0x60),
        ):
            with self.subTest(supplied=supplied):
                self.assertEqual(native_permissions(supplied), native)
        for invalid in (-1, 256):
            with self.subTest(invalid=invalid), self.assertRaises(BtpCommandError):
                native_permissions(invalid)

    def test_uuid_conversion_is_little_endian(self) -> None:
        self.assertEqual(uuid_to_le_bytes("180D"), b"\x0d\x18")
        self.assertEqual(
            uuid_to_le_bytes("00112233-4455-6677-8899-aabbccddeeff"),
            bytes.fromhex("ffeeddccbbaa99887766554433221100"),
        )

    def test_add_service_encodes_type_and_uuid(self) -> None:
        session = FakeSession([BtpFrame(2, 2, 0)])
        GattCommands(session).add_service(0, "180D")
        self.assertEqual(session.requests[0]["payload"], b"\x00\x02\x0d\x18")

    def test_add_characteristic_and_set_value_encode_little_endian_fields(self) -> None:
        session = FakeSession([BtpFrame(2, 3, 0), BtpFrame(2, 6, 0)])
        commands = GattCommands(session)
        commands.add_characteristic(0x1234, 0x0A, 0x03, "180F")
        commands.set_value(0x1234, b"\xde\xad")
        self.assertEqual(session.requests[0]["payload"], b"\x34\x12\x0a\x03\x02\x0f\x18")
        self.assertEqual(session.requests[1]["payload"], b"\x34\x12\x02\x00\xde\xad")

    def test_small_sparse_inventory_is_one_request_including_last_handle(self) -> None:
        for rows in ([], [GattAttribute(1, 1, "2800"), GattAttribute(0xFFFF, 1, LONG_UUID)]):
            wire = GattWire(rows)
            commands = GattCommands(BtpSession(FramedTransport(wire)))
            self.assertEqual(commands.get_attributes(), tuple(rows))
            self.assertEqual(wire.requests, [BtpFrame(GATT, 0x1C, 0, b"\x01\x00\xff\xff\x00")])

    def test_exact_mtu_and_one_long_entry_of_headroom(self) -> None:
        # 5 header + 1 count + 3 * 6 short + 50 * 20 long = 1024 bytes.
        rows = [GattAttribute(i, 1, "2800") for i in range(1, 4)]
        rows.extend(GattAttribute(i, 1, LONG_UUID) for i in range(4, 54))
        for count, requests in ((52, 1), (53, 2)):
            with self.subTest(count=count):
                wire = GattWire(rows[:count], legacy=True)
                commands = GattCommands(BtpSession(FramedTransport(wire)))
                self.assertEqual(commands.get_attributes(), tuple(rows[:count]))
                self.assertEqual(len(wire.requests), requests)

    def test_range_and_type_filter_survive_both_overflow_behaviors(self) -> None:
        rows = [GattAttribute(i, 0x41, "2803" if i == 52 else LONG_UUID) for i in range(1, 104)]
        for legacy in (True, False):
            for count in (50, 51, 100):
                with self.subTest(legacy=legacy, count=count):
                    wire = GattWire(rows, legacy=legacy)
                    commands = GattCommands(BtpSession(FramedTransport(wire)))
                    stop = count + 1 + (count > 50)
                    result = commands.get_attributes(2, stop, LONG_UUID)
                    expected = tuple(row for row in rows[1:stop] if row.uuid == LONG_UUID)
                    self.assertEqual(result, expected)
                    self.assertLessEqual(len(wire.requests), 3)
                    for request in wire.requests:
                        start, end = struct.unpack_from("<HH", request.payload)
                        self.assertTrue(2 <= start <= end <= stop)
                        self.assertEqual(request.payload[4:], b"\x10" + uuid_to_le_bytes(LONG_UUID))

    def test_dense_high_handles_do_not_scan_the_empty_prefix_linearly(self) -> None:
        rows = [GattAttribute(i, 1, LONG_UUID) for i in range(0x10000 - 100, 0x10000)]
        wire = GattWire(rows)
        commands = GattCommands(BtpSession(FramedTransport(wire)))
        self.assertEqual(commands.get_attributes(), tuple(rows))
        self.assertLess(len(wire.requests), 32)

    def test_get_attributes_rejects_invalid_range_before_sending(self) -> None:
        session = FakeSession([])
        for start, end in ((0, 1), (2, 1), (1, 0x10000)):
            with self.subTest(start=start, end=end), self.assertRaises(BtpCommandError):
                GattCommands(session).get_attributes(start, end)
        self.assertEqual(session.requests, [])

    def test_rejects_incomplete_unordered_or_out_of_range_pages(self) -> None:
        entry = struct.pack("<HBBH", 3, 1, 2, 0x2800)
        for payload in (
            b"",
            b"\x01" + entry[:3],
            b"\x01" + entry[:-1],
            b"\x02" + entry,
            b"\x01" + entry + b"\x00",
            b"\x02" + entry * 2,
            b"\x02" + entry + b"\x02" + entry[1:],
            b"\x01\x01" + entry[1:],
            b"\x01\x05" + entry[1:],
        ):
            with self.subTest(payload=payload), self.assertRaises(BtpCommandError):
                GattCommands(FakeSession([BtpFrame(GATT, 0x1C, 0, payload)])).get_attributes(2, 4)

    def test_type_filter_accepts_bluetooth_base_alias_but_rejects_unrelated_rows(self) -> None:
        entry = struct.pack("<BHBBH", 1, 3, 1, 2, 0x2800)
        session = FakeSession([BtpFrame(GATT, 0x1C, 0, entry)] * 2)
        commands = GattCommands(session)
        self.assertEqual(
            commands.get_attributes(attribute_uuid="00002800-0000-1000-8000-00805f9b34fb"),
            (GattAttribute(3, 1, "2800"),),
        )
        with self.assertRaisesRegex(BtpCommandError, "filter"):
            commands.get_attributes(attribute_uuid="2801")

    def test_failed_status_needs_evidence_of_overflow(self) -> None:
        failed = BtpFrame(GATT, 0, 0, b"\x01")
        empty = BtpFrame(GATT, 0x1C, 0, b"\x00")
        for end, frames in (
            (50, [failed]),
            (0xFFFF, [BtpFrame(GATT, 0, 0, b"\x02")]),
            (0xFFFF, [failed, failed]),
            (0xFFFF, [failed, empty, empty]),
        ):
            session = FakeSession(frames)
            with self.subTest(end=end, frames=frames), self.assertRaises(BtpStatusError):
                GattCommands(session).get_attributes(1, end)
            self.assertFalse(session.responses)

    def test_legacy_page_requires_progress_and_a_valid_tail(self) -> None:
        raw = uuid_to_le_bytes(LONG_UUID)
        entries = b"".join(struct.pack("<HBB", i, 1, 16) + raw for i in range(1, 51))
        prefix = BtpFrame(GATT, 0x1C, 0, b"\x32" + entries)
        for tail in (prefix, BtpFrame(GATT, 0, 0, b"\x01"), BtpFrame(GATT, 0x1C, 0, b"\x01")):
            with self.subTest(tail=tail.opcode), self.assertRaises(BtpCommandError):
                GattCommands(FakeSession([prefix, tail])).get_attributes(1, 60)

    def test_attribute_value_encodes_peer_and_handle(self) -> None:
        session = FakeSession([BtpFrame(2, 0x1D, 0, b"\x00\x02\x00\xde\xad")])
        value = GattCommands(session).get_attribute_value(0x1234)
        self.assertEqual(value.att_response, 0)
        self.assertEqual(value.value, b"\xde\xad")
        self.assertEqual(
            session.requests[0]["payload"],
            b"\x00\x00\x00\x00\x00\x00\x00\x34\x12",
        )

    def test_handle_response_must_be_uint16(self) -> None:
        session = FakeSession([BtpFrame(2, 0x22, 0, b"\x34\x12")])
        self.assertEqual(GattCommands(session).get_handle_from_uuid("180D"), 0x1234)
        bad = FakeSession([BtpFrame(2, 0x22, 0, b"\x01")])
        with self.assertRaises(BtpCommandError):
            GattCommands(bad).get_handle_from_uuid("180D")

    def test_invalid_uuid_is_rejected(self) -> None:
        with self.assertRaises(BtpCommandError):
            uuid_to_le_bytes("not-a-uuid")


if __name__ == "__main__":
    unittest.main()
