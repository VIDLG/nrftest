"""C-to-Python wire crossing tests for notification TX observation (vendor 0x21..0x23)."""

from __future__ import annotations

import json
import struct
import unittest
from pathlib import Path

from host.nrftest_fixture.btp_commands import INDEX_NONE, VENDOR
from host.nrftest_fixture.btp_protocol import BtpFrame
from host.nrftest_fixture.notification_observation import (
    COUNTER_COUNT,
    COUNTER_NAMES,
    NOTIFICATION_OBSERVATION_VERSION,
    OPCODE_QUERY,
    QUERY_RESPONSE_LENGTH,
    ObservationCommandError,
    ObservationResult,
    ObservationWireError,
    decode_query_response,
    query_notification_observation,
)

C_WIRE_FIXTURE = Path(__file__).with_name("notification_observation_c_wire.json")


def _wire(name: str) -> bytearray:
    samples = json.loads(C_WIRE_FIXTURE.read_bytes())["samples"]
    return bytearray.fromhex(next(s["response_hex"] for s in samples if s["name"] == name))


def _set_counter(raw: bytearray, name: str, value: int) -> None:
    struct.pack_into("<I", raw, 64 + 4 * COUNTER_NAMES.index(name), value)


class _FakeSession:
    def __init__(self, response: BtpFrame) -> None:
        self.response = response
        self.requests: list[dict[str, object]] = []

    def request(self, **kwargs: object) -> BtpFrame:
        self.requests.append(kwargs)
        return self.response


class NotificationObservationWireCrossingTests(unittest.TestCase):
    def test_c_produced_wire_samples_decode_without_drift(self) -> None:
        fixture = json.loads(C_WIRE_FIXTURE.read_text(encoding="utf-8"))
        self.assertEqual(fixture["schema"], "zephyr-notification-observation-crossing-v1")
        samples = {sample["name"]: sample for sample in fixture["samples"]}

        default_off = decode_query_response(bytes.fromhex(samples["default-off"]["response_hex"]))
        self.assertFalse(default_off.enabled)
        self.assertEqual(default_off.version, NOTIFICATION_OBSERVATION_VERSION)
        self.assertEqual(default_off.boot, "42" * 16)
        self.assertEqual(default_off.owner, "00" * 16)
        self.assertEqual(default_off.owner_generation, 0)
        self.assertEqual(default_off.capacity, 8)
        self.assertEqual(default_off.profile, 2)
        self.assertEqual(default_off.flush_ms, 1)
        self.assertEqual(len(default_off.counters), COUNTER_COUNT)
        self.assertTrue(all(value == 0 for value in default_off.counters.values()))

        enabled = decode_query_response(bytes.fromhex(samples["enabled"]["response_hex"]))
        self.assertTrue(enabled.enabled)
        self.assertEqual(enabled.owner_generation, 1)
        self.assertEqual(enabled.owner, "51" + "00" * 15)

        disabled = decode_query_response(bytes.fromhex(samples["disabled"]["response_hex"]))
        self.assertFalse(disabled.enabled)
        self.assertEqual(
            (disabled.oldest_sequence, disabled.newest_sequence, disabled.count), (1, 5, 5)
        )
        self.assertEqual(disabled.counters["records"], 5)
        self.assertEqual(disabled.counters["updates"], 5)
        self.assertEqual(disabled.counters["update_only"], 1)
        self.assertEqual(disabled.counters["calls"], 4)
        self.assertEqual(disabled.counters["api_ok"], 3)
        self.assertEqual(disabled.counters["api_errors"], 1)
        self.assertEqual(disabled.counters["pdus"], 3)
        self.assertEqual(disabled.counters["tx_ok"], 1)
        self.assertEqual(disabled.counters["tx_errors"], 2)
        self.assertEqual(disabled.counters["owner_rotations"], 0)

        rotated = decode_query_response(bytes.fromhex(samples["rotated-off"]["response_hex"]))
        self.assertEqual(rotated.owner_generation, 2)
        self.assertEqual(rotated.owner, "61" + "00" * 15)
        self.assertEqual(rotated.counters["owner_rotations"], 1)

        final_query = decode_query_response(bytes.fromhex(samples["final-query"]["response_hex"]))
        self.assertEqual(final_query, rotated)

    def test_query_command_sends_vendor_0x23_and_decodes_c_sample(self) -> None:
        fixture = json.loads(C_WIRE_FIXTURE.read_text(encoding="utf-8"))
        sample = next(item for item in fixture["samples"] if item["name"] == "final-query")
        raw = bytes.fromhex(sample["response_hex"])
        self.assertEqual(len(raw), QUERY_RESPONSE_LENGTH)
        session = _FakeSession(BtpFrame(VENDOR, OPCODE_QUERY, INDEX_NONE, raw))

        snapshot = query_notification_observation(session)  # type: ignore[arg-type]

        self.assertEqual(
            session.requests,
            [
                {
                    "service": VENDOR,
                    "opcode": OPCODE_QUERY,
                    "index": INDEX_NONE,
                    "payload": bytes((NOTIFICATION_OBSERVATION_VERSION,)),
                    "timeout": 5.0,
                }
            ],
        )
        self.assertEqual(snapshot.owner_generation, 2)
        self.assertEqual(snapshot.counters["records"], 5)

    def test_error_and_malformed_query_responses_fail_closed(self) -> None:
        for result in ObservationResult:
            if result != ObservationResult.OK:
                with (
                    self.subTest(result=result),
                    self.assertRaises(ObservationCommandError) as caught,
                ):
                    decode_query_response(bytes((1, result)))
                self.assertEqual(caught.exception.result, result)
        raw = bytes(_wire("default-off"))
        for bad in (b"", b"\x01", b"\x02\x03", b"\x01\xff", b"\x01\x03\x00", raw[:-1], raw + b"\0"):
            with self.subTest(bad=bad), self.assertRaises(ObservationWireError):
                decode_query_response(bad)

    def test_rejects_noncanonical_query_fields(self) -> None:
        for offset, value in (
            (0, 2),  # version
            (18, 1),  # owner without a generation
            (34, 1),  # generation without an owner
            (38, 1),  # capture enabled before initialization
            (38, 2),
            (39, 0),  # ring capacity
            (39, 9),
            (40, 21),  # value_max
            (41, 255),  # profile
            (42, 0x17),  # reserved batch bit
            (42, 0x0B),  # peer batching without a live peer
            (42, 0x06),  # automatic without compiled MULTIPLE
            (43, 0),  # automatic without flush
            (45, 16),  # trace capacity
            (46, 4),  # TX group capacity
            (47, 8),  # reserved loss bit
            (48, 0x40),  # reserved state bit
            (49, 1),
            (50, 1),  # last
            (54, 1),  # oldest
            (58, 1),  # newest
            (62, 9),  # count
            (63, 22),  # counter_count
        ):
            raw = _wire("default-off")
            raw[offset] = value
            with self.subTest(offset=offset, value=value), self.assertRaises(ObservationWireError):
                decode_query_response(bytes(raw))
        raw = _wire("default-off")
        raw[2:18] = bytes(16)
        with self.assertRaisesRegex(ObservationWireError, "boot"):
            decode_query_response(bytes(raw))

    def test_batching_profiles_and_live_peer_bits(self) -> None:
        raw = _wire("default-off")
        for flags in (0, 1, 4, 5):
            struct.pack_into("<BBH", raw, 41, 1, flags, 0)
            self.assertEqual(decode_query_response(bytes(raw)).batch_flags, flags)
        for flags in (3, 7, 15):
            struct.pack_into("<BBH", raw, 41, 2, flags, 4000)
            self.assertEqual(decode_query_response(bytes(raw)).as_document()["batch_flags"], flags)
        for fields in ((1, 3, 1), (1, 1, 1), (1, 13, 0), (2, 1, 0), (2, 3, 4001)):
            struct.pack_into("<BBH", raw, 41, *fields)
            with self.subTest(fields=fields), self.assertRaises(ObservationWireError):
                decode_query_response(bytes(raw))

    def test_ring_eviction_and_sequence_exhaustion_do_not_wrap(self) -> None:
        raw = _wire("final-query")
        for last in (8, 9, 0xFFFFFFFF):
            raw[48] = 0x05 if last > 8 else 0
            struct.pack_into("<IIIB", raw, 50, last, last - 7, last, 8)
            _set_counter(raw, "records", last)
            _set_counter(raw, "evictions", last - 8)
            self.assertEqual(decode_query_response(bytes(raw)).newest_sequence, last)
        raw[48] |= 0x02
        with self.assertRaises(ObservationWireError):
            decode_query_response(bytes(raw))
        _set_counter(raw, "omitted", 1)
        self.assertEqual(decode_query_response(bytes(raw)).counters["omitted"], 1)
        raw[54] -= 1
        with self.assertRaises(ObservationWireError):
            decode_query_response(bytes(raw))

    def test_rejects_inconsistent_history_and_counters(self) -> None:
        for name, count in (
            ("owner_rotations", 2),
            ("records", 6),
            ("evictions", 1),
            ("omitted", 1),
            ("updates", 6),
            ("update_only", 2),
            ("calls", 5),
            ("api_errors", 2),
            ("bindings", 5),
            ("pdus", 2),
            ("att_errors", 1),
            ("submit_errors", 1),
            ("tx_ok", 2),
            ("releases", 4),
            ("trace_losses", 1),
            ("unmatched", 1),
        ):
            raw = _wire("final-query")
            _set_counter(raw, name, count)
            with self.subTest(name=name), self.assertRaises(ObservationWireError):
                decode_query_response(bytes(raw))
        raw = _wire("final-query")
        raw[18:38] = bytes(20)
        _set_counter(raw, "owner_rotations", 0)
        with self.assertRaisesRegex(ObservationWireError, "owner"):
            decode_query_response(bytes(raw))

    def test_failed_submissions_cannot_also_produce_tx_callbacks(self) -> None:
        raw = _wire("final-query")
        _set_counter(raw, "submit_ok", 1)
        _set_counter(raw, "submit_errors", 2)
        with self.assertRaisesRegex(ObservationWireError, "submit_attempts"):
            decode_query_response(bytes(raw))

        _set_counter(raw, "tx_errors", 0)
        self.assertEqual(decode_query_response(bytes(raw)).counters["tx_ok"], 1)
        _set_counter(raw, "submit_attempts", 0xFFFFFFFF)
        _set_counter(raw, "tx_ok", 0xFFFFFFFF)
        raw[48] = 0x0C
        self.assertEqual(decode_query_response(bytes(raw)).counters["submit_errors"], 2)

    def test_unsent_batch_can_release_but_a_pdu_requires_a_binding(self) -> None:
        raw = _wire("enabled")
        struct.pack_into("<IIIB", raw, 50, 1, 1, 1, 1)
        for name in ("records", "updates", "calls", "api_ok", "bindings", "releases"):
            _set_counter(raw, name, 1)
        self.assertEqual(decode_query_response(bytes(raw)).counters["pdus"], 0)

        raw[48] = 0x04
        _set_counter(raw, "releases", 0)
        _set_counter(raw, "bindings", 0)
        _set_counter(raw, "pdus", 1)
        with self.assertRaisesRegex(ObservationWireError, "binding"):
            decode_query_response(bytes(raw))

    def test_loss_flags_and_asynchronous_completion_facts(self) -> None:
        raw = _wire("final-query")
        raw[47] = 4  # token loss also latches PDU_EXHAUSTED
        _set_counter(raw, "trace_losses", 1)
        for flags in (0x14, 0x30, 0x24, 0x3C):
            raw[48] = flags
            with self.subTest(flags=flags), self.assertRaises(ObservationWireError):
                decode_query_response(bytes(raw))
        raw[48] = 0x34
        _set_counter(raw, "unmatched", 1)
        _set_counter(raw, "submit_ok", 2)  # TX may precede the submit result
        _set_counter(raw, "queue_retries", 10)
        self.assertEqual(decode_query_response(bytes(raw)).trace_loss, 4)

        raw = _wire("default-off")
        _set_counter(raw, "disconnects", 0xFFFFFFFF)
        raw[48] = 0x0C  # saturation can occur independently of capture
        self.assertEqual(decode_query_response(bytes(raw)).count, 0)


if __name__ == "__main__":
    unittest.main()
