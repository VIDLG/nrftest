"""Synchronous BTP requests and idle event polling over a single transport."""

from __future__ import annotations

import math
import time
from collections import deque
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Protocol, runtime_checkable

from .btp_protocol import TESTER_MAX_PAYLOAD, BtpDispatcher, BtpFrame, BtpSessionError


class FrameTransport(Protocol):
    def send(self, frame: BtpFrame) -> None: ...

    def receive(self, timeout: float) -> BtpFrame: ...

    def close(self) -> None: ...


@runtime_checkable
class BufferedFrameTransport(FrameTransport, Protocol):
    """Byte streams may read ahead across a command boundary."""

    @property
    def has_buffered_data(self) -> bool: ...

    def pop_buffered_frame(self) -> BtpFrame | None: ...

    def send_until(self, frame: BtpFrame, deadline: float) -> None: ...

    def receive_until(self, deadline: float) -> BtpFrame: ...

    def require(self) -> None: ...


class BtpSession:
    """A synchronous, single-request BTP session for deterministic testing."""

    def __init__(self, transport: FrameTransport) -> None:
        self._transport = transport
        self._stream = transport if isinstance(transport, BufferedFrameTransport) else None
        self._dispatcher = BtpDispatcher()
        self._retained_events: deque[BtpFrame] = deque()
        self._closed = False
        self._response_matched = False
        self._deadline: float | None = None
        self._guards: list[Callable[[], None]] = []

    @contextmanager
    def before_request(self, guard: Callable[[], None]) -> Iterator[None]:
        """Recheck an owner's operation scope before every nested command submission."""
        self._guards.append(guard)
        try:
            yield
        finally:
            self._guards.pop()

    @contextmanager
    def budget(self, deadline: float | None) -> Iterator[None]:
        """Share one monotonic deadline across nested fixture operations and commands."""
        if deadline is None:
            yield
            return
        if type(deadline) not in (int, float) or not math.isfinite(deadline):
            raise ValueError("BTP operation deadline must be finite")
        previous = self._deadline
        end = deadline if previous is None else min(previous, deadline)
        if time.monotonic() >= end:
            raise TimeoutError("BTP operation deadline exceeded")
        self._deadline = end
        try:
            yield
            if time.monotonic() >= end:
                raise TimeoutError("BTP operation deadline exceeded")
        finally:
            self._deadline = previous

    def _end(self, timeout: float) -> float:
        now = time.monotonic()
        if self._deadline is None:
            return now + timeout
        if now >= self._deadline:
            raise TimeoutError("BTP operation deadline exceeded")
        return min(self._deadline, now + timeout)

    @property
    def closed(self) -> bool:
        """Whether the session has permanently stopped accepting I/O."""
        return self._closed

    @property
    def response_matched(self) -> bool:
        """A reply (including STATUS) was matched, even if draining its batch failed."""
        return self._response_matched

    def _receive(self, deadline: float) -> BtpFrame:
        if self._stream is not None:
            return self._stream.receive_until(deadline)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("BTP request timed out")
        return self._transport.receive(remaining)

    def _finish_batch(self, deadline: float) -> None:
        # With no pending command, any response here is unsolicited. A partial
        # frame must be resolved before sending or acknowledging a command.
        while self._stream is not None and self._stream.has_buffered_data:
            self._dispatcher.receive(self._stream.receive_until(deadline))

    def request(
        self,
        *,
        service: int,
        opcode: int,
        index: int = 0,
        payload: bytes = b"",
        timeout: float = 1.0,
    ) -> BtpFrame:
        if self._closed:
            raise BtpSessionError("BTP session is closed")
        if len(payload) > TESTER_MAX_PAYLOAD:
            raise BtpSessionError("request exceeds Tester BTP MTU")
        if not math.isfinite(timeout) or timeout <= 0:
            raise BtpSessionError("BTP request timeout must be positive and finite")
        self._response_matched = False
        deadline = self._end(timeout)
        try:
            if self._stream is not None and self._stream.has_buffered_data:
                self._finish_batch(deadline)
                if time.monotonic() >= deadline:
                    raise TimeoutError("BTP request timed out")
        except BaseException as primary:
            self._close(primary)
            raise
        # A cancelled submission has not acquired a request slot. The same owner
        # can still inspect the last ticket and close its session safely.
        for guard in self._guards:
            guard()
        if self._guards and time.monotonic() >= deadline:
            raise TimeoutError("BTP request expired before submission")
        try:
            request = self._dispatcher.begin(service=service, opcode=opcode, index=index)
            request = BtpFrame(request.service, request.opcode, request.index, payload)
            if self._stream is not None and self._deadline is not None:
                self._stream.send_until(request, deadline)
            else:
                self._transport.send(request)
            while True:
                response = self._dispatcher.receive(self._receive(deadline))
                if response is not None:
                    self._response_matched = True
                    self._finish_batch(deadline)
                    if time.monotonic() >= deadline:
                        raise TimeoutError("BTP request timed out")
                    return response
        except BaseException as primary:
            self._close(primary)
            raise

    def _take_event(self, deadline: float | None = None) -> BtpFrame | None:
        if self._closed and not self._retained_events:
            return None
        if self._stream is not None:
            while not self._closed and self._stream.has_buffered_data:
                if deadline is not None and time.monotonic() >= deadline:
                    return None
                frame = self._stream.pop_buffered_frame()
                if frame is None:
                    break
                self._dispatcher.receive(frame)
            self._stream.require()
        if deadline is not None and time.monotonic() >= deadline:
            return None
        if self._closed:
            return self._retained_events.popleft()
        return self._dispatcher.pop_event()

    def pop_event(self) -> BtpFrame | None:
        """Consume one event in wire order, including read-ahead, without byte I/O."""
        try:
            return self._take_event()
        except BaseException as primary:
            self._close(primary)
            raise

    def poll_event(self, timeout: float = 0.1) -> BtpFrame | None:
        """Consume one queued or newly read event while no command is pending.

        A direct Peripheral fixture is the sole owner of its BTP transport. It
        therefore needs an idle path to observe GAP connection events without
        issuing a competing command or opening a second serial session.
        Serial timeout is represented as EOF by the byte transport, so an idle
        read with no frame is normalized to ``None`` here.
        """
        if self._closed:
            raise BtpSessionError("BTP session is closed")
        if not math.isfinite(timeout) or timeout <= 0:
            raise BtpSessionError("BTP poll timeout must be positive and finite")
        deadline = self._end(timeout)
        try:
            queued = self._take_event(deadline)
            if queued is not None or time.monotonic() >= deadline:
                return queued
            try:
                frame = self._receive(deadline)
            except (TimeoutError, EOFError):
                return None
            response = self._dispatcher.receive(frame)
            if response is not None:
                raise BtpSessionError("received a response while polling BTP events")
            return self._take_event(deadline)
        except BaseException as primary:
            self._close(primary)
            raise

    def close(self) -> None:
        self._close()

    def _close(self, primary: BaseException | None = None) -> None:
        if self._closed:
            return
        self._closed = True
        failures: list[BaseException] = []
        try:
            if primary is not None:
                # Dispatcher close clears both the pending request and queued events.
                # Keep observations made before failure available to pop_event().
                while (event := self._dispatcher.pop_event()) is not None:
                    self._retained_events.append(event)
            self._dispatcher.close()
        except BaseException as error:
            failures.append(error)
        try:
            self._transport.close()
        except BaseException as error:
            failures.append(error)
        if not failures:
            return
        if primary is not None:
            failures.insert(0, primary)
        if len(failures) == 1:
            raise failures[0]
        raise BaseExceptionGroup("BTP session cleanup failed", failures) from None
