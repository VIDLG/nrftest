from __future__ import annotations

import unittest
from collections import deque
from unittest.mock import Mock, patch

from host.nrftest_fixture.btp_protocol import (
    HEADER,
    MAX_PAYLOAD_LENGTH,
    BtpFrame,
    BtpFrameError,
    BtpSessionError,
)
from host.nrftest_fixture.btp_session import BtpSession, FrameTransport
from host.nrftest_fixture.btp_transport import BtpTransportError, FramedTransport
from host.nrftest_fixture.serial_transport import LeasedTransport, SerialByteTransport


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


class TimedTransport:
    """Advance a fake clock on I/O, optionally modeling late native delivery."""

    def __init__(
        self,
        clock: FakeClock,
        frames: list[tuple[float, BtpFrame]],
        *,
        honor_timeout: bool = True,
        send_delay: float = 0.0,
    ) -> None:
        self.clock = clock
        self.frames = deque(frames)
        self.honor_timeout = honor_timeout
        self.send_delay = send_delay
        self.sent: list[BtpFrame] = []
        self.timeouts: list[float] = []
        self.close_calls = 0

    def send(self, frame: BtpFrame) -> None:
        self.sent.append(frame)
        self.clock.now += self.send_delay

    def receive(self, timeout: float) -> BtpFrame:
        self.timeouts.append(timeout)
        delay, frame = self.frames[0]
        if self.honor_timeout and delay > timeout:
            self.clock.now += timeout
            raise TimeoutError("fake receive timed out")
        self.clock.now += delay
        self.frames.popleft()
        return frame

    def close(self) -> None:
        self.close_calls += 1


class BtpSessionDeadlineTests(unittest.TestCase):
    def assert_fail_closed_once(self, session: BtpSession, transport: TimedTransport) -> None:
        self.assertTrue(session.closed)
        self.assertEqual(transport.close_calls, 1)
        session.close()
        session.close()
        with self.assertRaisesRegex(BtpSessionError, "closed"):
            session.request(service=1, opcode=3)
        self.assertEqual(transport.close_calls, 1)
        self.assertEqual(len(transport.sent), 1)

    def test_cancelled_submission_does_not_consume_a_slot_or_block_owner_cleanup(self) -> None:
        frame = BtpFrame(1, 3, 0, b"ok")
        transport = TimedTransport(FakeClock(), [(0, frame)])
        session = BtpSession(transport)
        outer = Mock()
        cancelled = Mock(side_effect=InterruptedError("owner stopped"))
        with session.before_request(outer):
            with self.assertRaises(InterruptedError), session.before_request(cancelled):
                session.request(service=1, opcode=3)
            self.assertEqual(transport.sent, [])
            self.assertFalse(session.closed)
            self.assertEqual(session.request(service=1, opcode=3), frame)
        self.assertEqual(outer.call_count, 2)
        cancelled.assert_called_once_with()

    def test_nested_operation_cannot_extend_budget_or_send_a_late_command(self) -> None:
        clock = FakeClock()
        response = BtpFrame(1, 3, 0, b"ok")
        transport = TimedTransport(clock, [(0.01, response), (0.1, response)])
        session = BtpSession(transport)
        with patch("time.monotonic", clock):
            with self.assertRaises(TimeoutError), session.budget(0.05), session.budget(30):
                session.request(service=1, opcode=3)
                clock.now = 0.051
                session.request(service=1, opcode=3)
            self.assertEqual(transport.sent, [BtpFrame(1, 3, 0, b"")])
            self.assertFalse(session.closed)
            self.assertEqual(session.request(service=1, opcode=3), response)
        first, second = transport.timeouts
        self.assertAlmostEqual(first, 0.05)
        self.assertAlmostEqual(second, 1.0)

    def test_serial_operation_caps_actual_write_and_restores_previous_timeout(self) -> None:
        clock = FakeClock()
        port = Mock(write_timeout=2.0, in_waiting=0)
        response = BtpFrame(1, 3, 0, b"ok")
        port.read.return_value = response.encode()
        timeouts = []

        def write(data: bytes) -> int:
            timeouts.append(port.write_timeout)
            return len(data)

        port.write.side_effect = write
        serial = LeasedTransport(SerialByteTransport(port), lambda: None)
        session = BtpSession(FramedTransport(serial))
        with patch("time.monotonic", clock), session.budget(0.2):
            self.assertEqual(session.request(service=1, opcode=3), response)
            clock.now = 0.15
            self.assertEqual(session.request(service=1, opcode=3), response)
        self.assertEqual(port.write_timeout, 2.0)
        self.assertAlmostEqual(timeouts[0], 0.2)
        self.assertAlmostEqual(timeouts[1], 0.05)
        self.assertAlmostEqual(port.timeout, 0.05)

    def test_live_tester_mtu_applies_to_requests_responses_and_events(self) -> None:
        maximum = bytes(1019)
        too_long = bytes(1020)
        transport = TimedTransport(FakeClock(), [(0, BtpFrame(1, 3, 0, maximum))])
        session = BtpSession(transport)
        with self.assertRaisesRegex(BtpSessionError, "Tester BTP MTU"):
            session.request(service=1, opcode=3, payload=too_long)
        self.assertEqual(transport.sent, [])
        self.assertEqual(session.request(service=1, opcode=3, payload=maximum).payload, maximum)
        for opcode in (3, 0x82):
            with self.subTest(opcode=opcode):
                transport = TimedTransport(FakeClock(), [(0, BtpFrame(1, opcode, 0, too_long))])
                session = BtpSession(transport)
                with self.assertRaisesRegex(BtpSessionError, "Tester BTP MTU"):
                    session.request(service=1, opcode=3)
                self.assert_fail_closed_once(session, transport)

    def test_ten_events_cannot_renew_one_second_request_deadline(self) -> None:
        clock = FakeClock()
        events = [BtpFrame(1, 0x82, 0, bytes([i])) for i in range(10)]
        response = BtpFrame(1, 3, 0, b"status")
        transport = TimedTransport(clock, [(0.9, event) for event in events] + [(0.0, response)])
        session = BtpSession(transport)

        with (
            patch("host.nrftest_fixture.btp_session.time.monotonic", clock),
            self.assertRaises(TimeoutError),
        ):
            session.request(service=1, opcode=3, timeout=1.0)

        self.assertAlmostEqual(clock.now, 1.0)
        self.assertEqual(len(transport.timeouts), 2)
        self.assertAlmostEqual(transport.timeouts[0], 1.0)
        self.assertAlmostEqual(transport.timeouts[1], 0.1)
        self.assertEqual(len(transport.frames), 10)
        self.assertEqual(session.pop_event(), events[0])
        self.assertIsNone(session.pop_event())
        self.assert_fail_closed_once(session, transport)

    def test_late_event_cannot_trigger_another_receive_after_deadline(self) -> None:
        clock = FakeClock()
        event = BtpFrame(1, 0x82, 0, b"peer")
        transport = TimedTransport(clock, [(0.9, event)] * 10, honor_timeout=False)
        session = BtpSession(transport)

        with (
            patch("host.nrftest_fixture.btp_session.time.monotonic", clock),
            self.assertRaisesRegex(TimeoutError, "BTP request timed out"),
        ):
            session.request(service=1, opcode=3, timeout=1.0)

        self.assertEqual(len(transport.timeouts), 2)
        self.assertAlmostEqual(transport.timeouts[1], 0.1)
        self.assertAlmostEqual(clock.now, 1.8)
        self.assertEqual(session.pop_event(), event)
        self.assertEqual(session.pop_event(), event)
        self.assertIsNone(session.pop_event())
        self.assert_fail_closed_once(session, transport)

    def test_response_at_or_after_deadline_cannot_succeed(self) -> None:
        for response_delay in (0.1, 0.2):
            with self.subTest(response_delay=response_delay):
                clock = FakeClock()
                event = BtpFrame(1, 0x82, 0, b"peer")
                response = BtpFrame(1, 3, 0, b"status")
                transport = TimedTransport(
                    clock,
                    [(0.9, event), (response_delay, response)],
                    honor_timeout=False,
                )
                session = BtpSession(transport)
                with (
                    patch("host.nrftest_fixture.btp_session.time.monotonic", clock),
                    self.assertRaisesRegex(TimeoutError, "BTP request timed out"),
                ):
                    session.request(service=1, opcode=3, timeout=1.0)
                self.assertTrue(session.response_matched)
                self.assertEqual(len(transport.timeouts), 2)
                self.assertAlmostEqual(transport.timeouts[1], 0.1)
                self.assertEqual(session.pop_event(), event)
                self.assertIsNone(session.pop_event())
                self.assert_fail_closed_once(session, transport)

    def test_previous_response_does_not_mark_a_cold_read_as_matched(self) -> None:
        transport = Mock(spec=FrameTransport)
        timeout = TimeoutError("waiting for reply")
        transport.receive.side_effect = [BtpFrame(1, 3, 0), BtpFrame(1, 0x82, 0), timeout]
        session = BtpSession(transport)
        session.request(service=1, opcode=3)
        self.assertTrue(session.response_matched)
        with self.assertRaises(TimeoutError) as caught:
            session.request(service=1, opcode=3)
        self.assertIs(caught.exception, timeout)
        self.assertFalse(session.response_matched)

    def test_timely_events_are_buffered_and_response_is_returned(self) -> None:
        clock = FakeClock()
        connected = BtpFrame(1, 0x82, 0, b"peer")
        disconnected = BtpFrame(1, 0x83, 0, b"peer")
        response = BtpFrame(1, 3, 0xFF, b"status")
        transport = TimedTransport(clock, [(0.2, connected), (0.3, disconnected), (0.1, response)])
        session = BtpSession(transport)

        with patch("host.nrftest_fixture.btp_session.time.monotonic", clock):
            self.assertEqual(
                session.request(service=1, opcode=3, index=0xFF, payload=b"request", timeout=1.0),
                response,
            )

        self.assertEqual(transport.sent, [BtpFrame(1, 3, 0xFF, b"request")])
        self.assertEqual(transport.timeouts, [1.0, 0.8, 0.5])
        self.assertAlmostEqual(clock.now, 0.6)
        self.assertEqual(session.pop_event(), connected)
        self.assertEqual(session.pop_event(), disconnected)
        self.assertIsNone(session.pop_event())
        self.assertEqual(transport.close_calls, 0)

    def test_invalid_timeout_is_rejected_before_dispatch_without_poisoning_session(
        self,
    ) -> None:
        clock = FakeClock()
        response = BtpFrame(1, 3, 0, b"status")
        transport = TimedTransport(clock, [(0.1, response)])
        session = BtpSession(transport)

        with patch("host.nrftest_fixture.btp_session.time.monotonic", clock):
            for timeout in (0.0, -1.0, float("nan"), float("inf"), float("-inf")):
                with (
                    self.subTest(timeout=timeout),
                    self.assertRaisesRegex(BtpSessionError, "positive and finite"),
                ):
                    session.request(service=1, opcode=3, timeout=timeout)
            self.assertFalse(session.closed)
            self.assertEqual(transport.sent, [])
            self.assertEqual(transport.timeouts, [])
            self.assertEqual(transport.close_calls, 0)
            self.assertEqual(session.request(service=1, opcode=3), response)

    def test_send_time_is_part_of_request_budget(self) -> None:
        for send_delay in (0.4, 1.0):
            with self.subTest(send_delay=send_delay):
                clock = FakeClock()
                response = BtpFrame(1, 3, 0, b"status")
                transport = TimedTransport(clock, [(0.1, response)], send_delay=send_delay)
                session = BtpSession(transport)
                with patch("host.nrftest_fixture.btp_session.time.monotonic", clock):
                    if send_delay < 1.0:
                        self.assertEqual(
                            session.request(service=1, opcode=3, timeout=1.0), response
                        )
                        self.assertEqual(transport.timeouts, [0.6])
                        self.assertEqual(transport.close_calls, 0)
                    else:
                        with self.assertRaisesRegex(TimeoutError, "BTP request timed out"):
                            session.request(service=1, opcode=3, timeout=1.0)
                        self.assertEqual(transport.timeouts, [])
                        self.assert_fail_closed_once(session, transport)


class BtpSessionLifecycleTests(unittest.TestCase):
    def assert_closed_once(self, session: BtpSession, close: Mock) -> None:
        self.assertTrue(session.closed)
        close.assert_called_once_with()
        with self.assertRaisesRegex(BtpSessionError, "closed"):
            session.request(service=1, opcode=3)
        with self.assertRaisesRegex(BtpSessionError, "closed"):
            session.poll_event()
        session.close()
        close.assert_called_once_with()

    def test_closed_is_read_only_even_when_explicit_close_fails(self) -> None:
        transport = Mock(spec=FrameTransport)
        failure = OSError("close failed")
        transport.close.side_effect = failure
        session = BtpSession(transport)
        self.assertFalse(session.closed)
        with self.assertRaises(OSError) as caught:
            session.close()
        self.assertIs(caught.exception, failure)
        with self.assertRaises(AttributeError):
            session.closed = False
        self.assert_closed_once(session, transport.close)

    def test_serial_errors_close_the_session_and_preserve_the_io_cause(self) -> None:
        for operation in ("write", "read", "poll"):
            with self.subTest(operation=operation):
                port = Mock()
                failure = OSError("serial disconnected")
                port.write.side_effect = failure if operation == "write" else len
                port.read.side_effect = failure
                session = BtpSession(FramedTransport(SerialByteTransport(port)))
                with self.assertRaises(BtpTransportError) as caught:
                    if operation == "poll":
                        session.poll_event()
                    else:
                        session.request(service=1, opcode=3)
                self.assertIs(caught.exception.__cause__, failure)
                self.assert_closed_once(session, port.close)

    def test_malformed_serial_frame_closes_the_session(self) -> None:
        port = Mock()
        port.write.side_effect = len
        header = HEADER.pack(1, 3, 0, MAX_PAYLOAD_LENGTH + 1)
        port.in_waiting = len(header) - 1
        port.read.side_effect = [header[:1], header[1:]]
        session = BtpSession(FramedTransport(SerialByteTransport(port)))
        with self.assertRaises(BtpFrameError):
            session.request(service=1, opcode=3)
        self.assert_closed_once(session, port.close)

    def test_mismatched_response_closes_but_keeps_prior_events(self) -> None:
        transport = Mock(spec=FrameTransport)
        event = BtpFrame(1, 0x82, 0)
        transport.receive.side_effect = [event, BtpFrame(1, 4, 0)]
        session = BtpSession(transport)
        with self.assertRaisesRegex(BtpSessionError, "does not match"):
            session.request(service=1, opcode=3)
        self.assert_closed_once(session, transport.close)
        self.assertEqual(session.pop_event(), event)
        self.assertIsNone(session.pop_event())

    def test_idle_poll_recovers_from_timeout_and_eof_but_rejects_a_response(self) -> None:
        transport = Mock(spec=FrameTransport)
        event = BtpFrame(1, 0x82, 0)
        transport.receive.side_effect = [TimeoutError(), EOFError(), event, BtpFrame(1, 3, 0)]
        session = BtpSession(transport)
        self.assertIsNone(session.poll_event())
        self.assertIsNone(session.poll_event())
        self.assertFalse(session.closed)
        transport.close.assert_not_called()
        self.assertEqual(session.poll_event(), event)
        with self.assertRaisesRegex(BtpSessionError, "without a pending request"):
            session.poll_event()
        self.assert_closed_once(session, transport.close)

    def test_invalid_status_envelope_closes_and_keeps_prior_events(self) -> None:
        event = BtpFrame(1, 0x82, 0, b"peer")
        for bad in (
            BtpFrame(1, 0, 0xFF, b"\x02"),
            BtpFrame(0, 0, 0, b"\x01"),
            BtpFrame(1, 0, 0),
            BtpFrame(1, 0, 0, b"\x00"),
            BtpFrame(1, 0, 0, b"\x02\x00"),
            BtpFrame(1, 0, 0, bytes(277)),
        ):
            with self.subTest(bad=bad):
                transport = Mock(spec=FrameTransport)
                transport.receive.side_effect = [event, bad]
                session = BtpSession(transport)
                with self.assertRaises(BtpSessionError):
                    session.request(service=1, opcode=3, index=0)
                self.assert_closed_once(session, transport.close)
                self.assertEqual(session.pop_event(), event)

    def test_nonzero_status_is_a_correlated_command_failure_not_a_broken_stream(self) -> None:
        for service, index in ((0, 255), (1, 0), (2, 255), (255, 255)):
            with self.subTest(service=service, index=index):
                transport = Mock(spec=FrameTransport)
                status = BtpFrame(service, 0, index, b"\x81")
                success = BtpFrame(service, 1, index, b"\x00")
                transport.receive.side_effect = [status, success]
                session = BtpSession(transport)
                for expected in (status, success):
                    self.assertEqual(
                        session.request(service=service, opcode=1, index=index), expected
                    )
                self.assertFalse(session.closed)

    def test_queue_reads_recheck_the_lease_even_after_failure(self) -> None:
        for method in ("pop_event", "poll_event"):
            with self.subTest(method=method):
                require = Mock(return_value=None)
                port = Mock()
                batch = BtpFrame(1, 0x82, 0).encode() + BtpFrame(1, 3, 0).encode()
                port.read.side_effect = [batch[:1], batch[1:]]
                port.in_waiting = len(batch) - 1
                port.write.side_effect = len
                leased = LeasedTransport(SerialByteTransport(port), require)
                session = BtpSession(FramedTransport(leased))
                session.request(service=1, opcode=3)
                require.side_effect = PermissionError("revoked")
                with self.assertRaisesRegex(PermissionError, "revoked"):
                    getattr(session, method)()
                self.assertTrue(session.closed)
                with self.assertRaisesRegex(PermissionError, "revoked"):
                    session.pop_event()
                port.close.assert_called_once_with()

    def test_interruption_is_reraised_unchanged_after_close(self) -> None:
        for operation in ("send", "receive", "poll"):
            with self.subTest(operation=operation):
                transport = Mock(spec=FrameTransport)
                interrupted = KeyboardInterrupt()
                method = transport.send if operation == "send" else transport.receive
                method.side_effect = interrupted
                session = BtpSession(transport)
                with self.assertRaises(KeyboardInterrupt) as caught:
                    if operation == "poll":
                        session.poll_event()
                    else:
                        session.request(service=1, opcode=3)
                self.assertIs(caught.exception, interrupted)
                self.assert_closed_once(session, transport.close)

    def test_io_and_close_failures_are_grouped_primary_first(self) -> None:
        for operation, primary, cleanup in (
            ("send", KeyboardInterrupt(), OSError("close")),
            ("receive", EOFError("request"), OSError("close")),
            ("poll", BtpTransportError("read"), KeyboardInterrupt()),
        ):
            with self.subTest(operation=operation):
                transport = Mock(spec=FrameTransport)
                method = transport.send if operation == "send" else transport.receive
                method.side_effect = primary
                transport.close.side_effect = cleanup
                session = BtpSession(transport)
                with self.assertRaises(BaseExceptionGroup) as caught:
                    if operation == "poll":
                        session.poll_event()
                    else:
                        session.request(service=1, opcode=3)
                self.assertEqual(caught.exception.exceptions, (primary, cleanup))
                self.assert_closed_once(session, transport.close)


if __name__ == "__main__":
    unittest.main()
