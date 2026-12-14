"""Serial/USB CDC byte transport for the nRF BTP provider."""

from __future__ import annotations

import time
from collections.abc import Callable
from typing import Protocol

from .btp_transport import BtpTransportError, ByteTransport

DEFAULT_BAUDRATE = 115200
DEFAULT_READ_TIMEOUT = 1.0


class SerialPort(Protocol):
    timeout: float | None
    write_timeout: float | None

    @property
    def in_waiting(self) -> int: ...

    def write(self, data: bytes) -> int: ...

    def read(self, size: int) -> bytes: ...

    def close(self) -> None: ...


class SerialByteTransport:
    """Adapt a pyserial-compatible port to the provider byte transport."""

    def __init__(self, port: SerialPort) -> None:
        self._port = port
        self._closed = False

    def write(self, data: bytes) -> None:
        if self._closed:
            raise BtpTransportError("serial transport is closed")
        try:
            written = self._port.write(data)
        except OSError as error:
            raise BtpTransportError(f"serial write failed: {error}") from error
        if written != len(data):
            raise BtpTransportError(
                f"serial write was short: expected {len(data)} bytes, wrote {written}"
            )

    def read(self, timeout: float) -> bytes:
        if self._closed:
            raise BtpTransportError("serial transport is closed")
        if timeout <= 0:
            raise BtpTransportError("serial read timeout must be positive")
        try:
            # Only the first byte may block; a size-based read would wait for
            # 4096 bytes or exhaust the deadline even for a complete small frame.
            self._port.timeout = timeout
            data = self._port.read(1)
            if data:
                available = min(self._port.in_waiting, 4095)
                if available:
                    # The availability snapshot must not grant a second wait
                    # budget if fewer bytes remain by the time we read them.
                    self._port.timeout = 0
                    data += self._port.read(available)
        except (OSError, ValueError) as error:
            raise BtpTransportError(f"serial read failed: {error}") from error
        return data

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._port.close()


def open_serial(
    port: str,
    *,
    baudrate: int = DEFAULT_BAUDRATE,
    timeout: float = DEFAULT_READ_TIMEOUT,
) -> SerialByteTransport:
    """Open a raw serial port without importing pyserial at module import time."""
    if not port:
        raise BtpTransportError("serial port must not be empty")
    if baudrate <= 0:
        raise BtpTransportError("serial baudrate must be positive")
    if timeout <= 0:
        raise BtpTransportError("serial timeout must be positive")
    try:
        import serial

        connection = serial.Serial(
            port=port,
            baudrate=baudrate,
            timeout=timeout,
            write_timeout=timeout,
        )
    except (ImportError, OSError, ValueError) as error:
        raise BtpTransportError(f"cannot open serial port {port}: {error}") from error
    return SerialByteTransport(connection)


def deadline_remaining(deadline: float, operation: str = "passive advertising close") -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError(f"{operation} deadline exceeded")
    return remaining


class LeasedTransport:
    """Check the exact transport reservation before each serial operation."""

    def __init__(self, transport: ByteTransport, require: Callable[[], None]) -> None:
        self._transport = transport
        self.require = require
        self.io_deadline: float | None = None
        self.deadline_operation = "passive advertising close"
        self.close_errors: list[BaseException] | None = None

    def write_until(self, data: bytes, deadline: float) -> None:
        """A short operation must not shorten the write budget of the next one."""
        prior = self.io_deadline
        operation = self.deadline_operation
        port = self._transport._port if isinstance(self._transport, SerialByteTransport) else None
        timeout = port.write_timeout if port is not None else None
        primary = None
        try:
            self.io_deadline = min(prior, deadline) if prior is not None else deadline
            self.deadline_operation = "BTP operation"
            self.write(data)
        except BaseException as error:
            primary = error
            raise
        finally:
            self.io_deadline = prior
            self.deadline_operation = operation
            try:
                if port is not None and port.write_timeout != timeout:
                    port.write_timeout = timeout
            except BaseException as cleanup:
                if primary is not None:
                    raise BaseExceptionGroup(
                        "serial write and timeout restoration failed", [primary, cleanup]
                    ) from None
                raise

    def write(self, data: bytes) -> None:
        self.require()
        if self.io_deadline is not None:
            remaining = deadline_remaining(self.io_deadline, self.deadline_operation)
            if isinstance(self._transport, SerialByteTransport):
                # Cap the actual pyserial write, not just the subsequent BTP read.
                port = self._transport._port
                previous = port.write_timeout
                if previous is None or previous > remaining:
                    port.write_timeout = remaining
                    self.require()
                    deadline_remaining(self.io_deadline, self.deadline_operation)
        self._transport.write(data)
        self.require()
        if self.io_deadline is not None:
            deadline_remaining(self.io_deadline, self.deadline_operation)

    def read(self, timeout: float) -> bytes:
        self.require()
        if self.io_deadline is not None:
            timeout = min(
                timeout,
                deadline_remaining(self.io_deadline, self.deadline_operation),
            )
        data = self._transport.read(timeout)
        self.require()
        if self.io_deadline is not None:
            deadline_remaining(self.io_deadline, self.deadline_operation)
        return data

    def close(self) -> None:
        try:
            self._transport.close()
        except BaseException as error:
            if self.close_errors is None:
                raise
            # BtpSession closes on timeout/EOF. A close failure must not replace
            # that primary failure before the owner can independently unwind.
            error.add_note("cleanup: direct fixture: transport close")
            self.close_errors.append(error)
