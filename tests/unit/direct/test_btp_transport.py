from __future__ import annotations

import unittest
from collections import deque
from unittest.mock import patch

from host.nrftest_fixture import btp_protocol
from host.nrftest_fixture.btp_protocol import (
    HEADER,
    MAX_PAYLOAD_LENGTH,
    BtpFrame,
    BtpFrameError,
    BtpSessionError,
)
from host.nrftest_fixture.btp_session import BtpSession
from host.nrftest_fixture.btp_transport import FramedTransport
from host.nrftest_fixture.serial_transport import LeasedTransport


class FakeBytes:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = deque(chunks)
        self.writes: list[bytes] = []
        self.closed = False

    def write(self, data: bytes) -> None:
        self.writes.append(data)

    def read(self, timeout: float) -> bytes:
        del timeout
        if not self.chunks:
            raise TimeoutError("fake timeout")
        return self.chunks.popleft()

    def close(self) -> None:
        self.closed = True


class PacedBytes(FakeBytes):
    def __init__(self, chunks: list[bytes], delay: float) -> None:
        super().__init__(chunks)
        self.now = 0.0
        self.delay = delay
        self.budgets: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def read(self, timeout: float) -> bytes:
        self.budgets.append(timeout)
        if self.delay > timeout:
            self.now += timeout
            raise TimeoutError("byte read timed out")
        self.now += self.delay
        return super().read(timeout)


class FramedTransportTests(unittest.TestCase):
    def test_fragments_share_one_deadline_even_during_idle_poll(self) -> None:
        for idle in (False, True):
            frame = BtpFrame(1, 0x82 if idle else 3, 0).encode()
            raw = PacedBytes([bytes([byte]) for byte in frame], 0.6)
            session = BtpSession(FramedTransport(raw))
            with self.subTest(idle=idle), patch("time.monotonic", raw.monotonic):
                if idle:
                    self.assertIsNone(session.poll_event(1.0))
                    self.assertFalse(session.closed)
                else:
                    with self.assertRaises(TimeoutError):
                        session.request(service=1, opcode=3, timeout=1.0)
                    self.assertTrue(session.closed)
                self.assertEqual(raw.budgets, [1.0, 0.4])
                self.assertEqual(raw.now, 1.0)

    def test_late_idle_frame_is_deferred_without_losing_it(self) -> None:
        event = BtpFrame(1, 0x82, 0, b"peer")
        raw = PacedBytes([event.encode()], 0.25)
        session = BtpSession(FramedTransport(raw))
        with patch("time.monotonic", raw.monotonic):
            self.assertIsNone(session.poll_event(0.25))
            self.assertEqual(session.poll_event(0.25), event)
            self.assertEqual(raw.budgets, [0.25])

    def test_cached_frame_requires_current_transport(self) -> None:
        first, second = BtpFrame(1, 0x82, 0), BtpFrame(1, 0x83, 0)
        raw = FakeBytes([first.encode() + second.encode()])
        active = True

        def require() -> None:
            if not active:
                raise PermissionError("revoked")

        transport = FramedTransport(LeasedTransport(raw, require))
        self.assertEqual(transport.receive(1), first)
        active = False
        with self.assertRaisesRegex(PermissionError, "revoked"):
            transport.receive(1)

    def test_fragmented_bytes_are_reassembled(self) -> None:
        frame = BtpFrame(1, 2, 0, b"payload")
        encoded = frame.encode()
        byte_stream = FakeBytes([encoded[:1], encoded[1:5], encoded[5:]])
        transport = FramedTransport(byte_stream)

        transport.send(frame)
        self.assertEqual(transport.receive(1.0), frame)
        self.assertEqual(byte_stream.writes, [encoded])

    def test_multiple_frames_in_one_read_are_queued(self) -> None:
        first = BtpFrame(1, 2, 0, b"one")
        second = BtpFrame(1, 3, 0, b"two")
        byte_stream = FakeBytes([first.encode() + second.encode()])
        transport = FramedTransport(byte_stream)

        self.assertEqual(transport.receive(1.0), first)
        self.assertEqual(transport.receive(1.0), second)

    def test_empty_read_is_eof(self) -> None:
        transport = FramedTransport(FakeBytes([b""]))
        with self.assertRaises(EOFError):
            transport.receive(1.0)


class BtpEventConsumptionTests(unittest.TestCase):
    def test_polled_events_are_consumed_once_including_command_buffered_events(
        self,
    ) -> None:
        connected = BtpFrame(1, 0x82, 0, b"peer")
        disconnected = BtpFrame(1, 0x83, 0, b"peer")
        response = BtpFrame(1, 3, 0, b"info")
        raw = FakeBytes([connected.encode() + response.encode() + disconnected.encode()])
        session = BtpSession(FramedTransport(raw))
        self.assertEqual(session.request(service=1, opcode=3), response)
        # Passive close consumes pop_event() only, including events after the reply.
        self.assertEqual(session.poll_event(), connected)
        self.assertEqual(session.pop_event(), disconnected)
        self.assertIsNone(session.pop_event())
        self.assertIsNone(session.poll_event())
        self.assertIsNone(session.pop_event())

    def test_queue_guard_can_exhaust_poll_budget_without_consuming_an_event(self) -> None:
        reply = BtpFrame(1, 3, 0)
        event = BtpFrame(1, 0x82, 0, b"peer")
        raw = PacedBytes([reply.encode() + event.encode()], 0.0)
        cost = 0.0

        def require() -> None:
            raw.now += cost

        session = BtpSession(FramedTransport(LeasedTransport(raw, require)))
        with patch("time.monotonic", raw.monotonic):
            self.assertEqual(session.request(service=1, opcode=3), reply)
            cost = 0.25
            self.assertIsNone(session.poll_event(0.25))
            self.assertEqual(session.pop_event(), event)
            self.assertEqual(raw.budgets, [1.0])

    def test_backlog_spans_commands_and_overflow_keeps_the_fifo_prefix(self) -> None:
        limit = btp_protocol.MAX_QUEUED_EVENTS
        events = [BtpFrame(1, 0x81, 0, i.to_bytes(4, "little")) for i in range(limit + 1)]
        response = BtpFrame(2, 6, 0)
        raw = FakeBytes(
            [
                b"".join(event.encode() for event in events[:limit]) + response.encode(),
                response.encode() + events[-1].encode(),
            ]
        )
        session = BtpSession(FramedTransport(raw))
        self.assertEqual(session.request(service=2, opcode=6), response)
        with self.assertRaisesRegex(BtpSessionError, "backlog"):
            session.request(service=2, opcode=6)
        self.assertTrue(raw.closed)
        self.assertEqual(list(iter(session.pop_event, None)), events[:limit])

    def test_response_cannot_hide_a_duplicate_or_an_unsolicited_response(self) -> None:
        response = BtpFrame(2, 6, 0).encode()
        event = BtpFrame(1, 0x82, 0, b"peer")
        for tail in (response, BtpFrame(2, 0, 0, b"\x01").encode(), BtpFrame(1, 3, 0).encode()):
            for split in (1, len(tail)):
                with self.subTest(tail=tail, split=split):
                    raw = FakeBytes([response + event.encode() + tail[:split], tail[split:]])
                    session = BtpSession(FramedTransport(raw))
                    with self.assertRaises(BtpSessionError):
                        session.request(service=2, opcode=6)
                    self.assertTrue(raw.closed)
                    self.assertEqual(session.pop_event(), event)
                    with self.assertRaises(BtpSessionError):
                        session.request(service=2, opcode=6)
                    self.assertEqual(raw.writes, [response])

    def test_matched_response_keeps_the_original_batch_failure(self) -> None:
        for reply in (BtpFrame(2, 6, 0), BtpFrame(2, 0, 0, b"\x02")):
            for failure in (EOFError("partial peer event"), TimeoutError("batch deadline")):
                with self.subTest(reply=reply, failure=failure):
                    raw = FakeBytes([])
                    session = BtpSession(FramedTransport(raw))
                    with (
                        patch.object(raw, "read", side_effect=[reply.encode() + b"\x01", failure]),
                        self.assertRaises(type(failure)) as caught,
                    ):
                        session.request(service=2, opcode=6)
                    self.assertIs(caught.exception, failure)
                    self.assertTrue(session.response_matched)
                    self.assertTrue(raw.closed)

    def test_partial_peer_event_after_reply_must_finish_in_the_same_budget(self) -> None:
        reply = BtpFrame(255, 16, 255, b"limits")
        event = BtpFrame(1, 0x82, 0, b"peer")
        for delay in (0.25, 0.75):
            raw = PacedBytes([reply.encode() + event.encode()[:3], event.encode()[3:]], delay)
            session = BtpSession(FramedTransport(raw))
            with self.subTest(delay=delay), patch("time.monotonic", raw.monotonic):
                if delay == 0.25:
                    self.assertEqual(session.request(service=255, opcode=16, index=255), reply)
                    self.assertEqual(session.pop_event(), event)
                    self.assertIsNone(session.pop_event())
                else:
                    with self.assertRaises(TimeoutError):
                        session.request(service=255, opcode=16, index=255)
                    self.assertTrue(session.closed)
                self.assertEqual(raw.budgets, [1.0, 1.0 - delay])

    def test_idle_partial_response_cannot_complete_a_new_command(self) -> None:
        response = BtpFrame(2, 6, 0).encode()
        raw = FakeBytes([response[:1], b"", response[1:]])
        session = BtpSession(FramedTransport(raw))
        self.assertIsNone(session.poll_event())
        with self.assertRaises(BtpSessionError):
            session.request(service=2, opcode=6)
        self.assertEqual(raw.writes, [])
        self.assertTrue(session.closed)

    def test_idle_partial_event_is_completed_before_the_next_write(self) -> None:
        event = BtpFrame(1, 0x82, 0, b"peer")
        reply = BtpFrame(1, 3, 0, b"ok")
        raw = PacedBytes([event.encode()[:1], b"", event.encode()[1:], reply.encode()], 0.125)
        session = BtpSession(FramedTransport(raw))
        with patch("time.monotonic", raw.monotonic):
            self.assertIsNone(session.poll_event(0.5))
            self.assertIsNone(session.pop_event())
            self.assertEqual(session.request(service=1, opcode=3), reply)
            self.assertEqual(session.pop_event(), event)
            self.assertEqual(raw.budgets, [0.5, 0.375, 1.0, 0.875])
            self.assertEqual(len(raw.writes), 1)

    def test_idle_read_ahead_rejects_unsolicited_response_before_next_write(self) -> None:
        event = BtpFrame(1, 0x82, 0, b"peer")
        raw = FakeBytes([event.encode() + BtpFrame(2, 6, 0).encode()])
        session = BtpSession(FramedTransport(raw))
        with self.assertRaises(BtpSessionError):
            session.poll_event()
        self.assertTrue(session.closed)
        self.assertEqual(session.pop_event(), event)
        self.assertEqual(raw.writes, [])

    def test_valid_event_survives_a_malformed_header_in_the_same_read(self) -> None:
        event = BtpFrame(1, 0x82, 0, b"peer")
        raw = FakeBytes([event.encode() + HEADER.pack(1, 3, 0, MAX_PAYLOAD_LENGTH + 1)])
        session = BtpSession(FramedTransport(raw))
        with self.assertRaises(BtpFrameError):
            session.request(service=1, opcode=3)
        self.assertTrue(raw.closed)
        self.assertEqual(session.pop_event(), event)
        self.assertIsNone(session.pop_event())


if __name__ == "__main__":
    unittest.main()
