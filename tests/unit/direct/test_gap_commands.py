from __future__ import annotations

import unittest
from collections import deque

from host.nrftest_fixture.btp_commands import BtpCommandError
from host.nrftest_fixture.btp_protocol import BtpFrame
from host.nrftest_fixture.gap_commands import CONTROLLER_INFO, GapCommands


class FakeSession:
    def __init__(self, responses: list[BtpFrame]) -> None:
        self.responses = deque(responses)
        self.requests: list[dict[str, object]] = []

    def request(self, **kwargs: object) -> BtpFrame:
        self.requests.append(kwargs)
        return self.responses.popleft()


class GapCommandsTests(unittest.TestCase):
    def test_set_powered_uses_controller_index_and_boolean_payload(self) -> None:
        session = FakeSession([BtpFrame(1, 5, 0)])
        GapCommands(session).set_powered(True)
        self.assertEqual(session.requests[0]["index"], 0)
        self.assertEqual(session.requests[0]["payload"], b"\x01")

    def test_start_advertising_encodes_ad_and_scan_response(self) -> None:
        session = FakeSession([BtpFrame(1, 10, 0)])
        GapCommands(session).start_advertising({0x01: b"\x06", 0x09: b"nrf"}, {0x16: b"\xaa\xbb"})
        payload = session.requests[0]["payload"]
        self.assertEqual(
            payload,
            b"\x08\x04\x01\x01\x06\x09\x03nrf\x16\x02\xaa\xbb" + b"\x00\x00\x00\x00\x00",
        )

    def test_disconnect_encodes_peer_address_and_type(self) -> None:
        session = FakeSession([BtpFrame(1, 15, 0)])
        GapCommands(session).disconnect("AA:BB:CC:DD:EE:FF", 1)
        self.assertEqual(session.requests[0]["payload"], bytes.fromhex("01FFEEDDCCBBAA"))

    def test_controller_info_requires_complete_payload(self) -> None:
        session = FakeSession([BtpFrame(1, 3, 0, b"short")])
        with self.assertRaises(BtpCommandError):
            GapCommands(session).read_controller_info()

    def test_controller_info_never_decodes_status_as_settings(self) -> None:
        payload = CONTROLLER_INFO.pack(bytes(6), 1 << 10, 0, b"", b"", b"")
        session = FakeSession([BtpFrame(1, 0, 0, payload)])
        with self.assertRaises(BtpCommandError):
            GapCommands(session).read_controller_info()

    def test_stop_advertising_rejects_status_success(self) -> None:
        session = FakeSession([BtpFrame(1, 0, 0, b"\x00")])
        with self.assertRaises(BtpCommandError):
            GapCommands(session).stop_advertising()

    def test_stop_advertising_rejects_btp_error_response(self) -> None:
        session = FakeSession([BtpFrame(1, 0, 0, b"\x01")])
        with self.assertRaises(BtpCommandError):
            GapCommands(session).stop_advertising()

    def test_security_and_pairing_commands_encode_standard_btp_payloads(self) -> None:
        session = FakeSession(
            [
                BtpFrame(1, 0x11, 0),
                BtpFrame(1, 0x12, 0),
                BtpFrame(1, 0x13, 0),
                BtpFrame(1, 0x14, 0),
                BtpFrame(1, 0x17, 0),
                BtpFrame(1, 0x1E, 0),
            ]
        )
        gap = GapCommands(session)
        gap.pair("AA:BB:CC:DD:EE:FF", 1)
        gap.unpair("AA:BB:CC:DD:EE:FF", 1)
        gap.passkey_entry("AA:BB:CC:DD:EE:FF", 1, 123456)
        gap.passkey_confirm("AA:BB:CC:DD:EE:FF", 1, match=True)
        gap.set_mitm(True)
        gap.pair_v2("AA:BB:CC:DD:EE:FF", 1, mode=1, level=3, flags=0)
        self.assertEqual(session.requests[0]["payload"], bytes.fromhex("01FFEEDDCCBBAA"))
        self.assertEqual(session.requests[1]["payload"], bytes.fromhex("01FFEEDDCCBBAA"))
        self.assertEqual(session.requests[2]["payload"], bytes.fromhex("01FFEEDDCCBBAA40E20100"))
        self.assertEqual(session.requests[3]["payload"], bytes.fromhex("01FFEEDDCCBBAA01"))
        self.assertEqual(session.requests[4]["payload"], b"\x01")
        self.assertEqual(session.requests[5]["payload"], bytes.fromhex("01FFEEDDCCBBAA010300"))
        with self.assertRaises(BtpCommandError):
            gap.passkey_entry("AA:BB:CC:DD:EE:FF", 1, 1_000_000)
        with self.assertRaises(BtpCommandError):
            gap.pair_v2("AA:BB:CC:DD:EE:FF", 1, mode=256)


if __name__ == "__main__":
    unittest.main()
