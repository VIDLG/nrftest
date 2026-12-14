"""Provider-owned byte and framed transports for the nRF BTP session."""

from __future__ import annotations

import math
import select
import socket
import time
from collections.abc import Callable
from typing import Protocol

from .btp_protocol import BtpFrame, BtpStreamParser


class BtpTransportError(RuntimeError):
    """Raised when the BTP byte stream cannot make progress safely."""


class ByteTransport(Protocol):
    def write(self, data: bytes) -> None: ...

    def read(self, timeout: float) -> bytes: ...

    def close(self) -> None: ...


class FramedTransport:
    """Turn a byte transport into the frame transport consumed by BtpSession."""

    def __init__(self, transport: ByteTransport) -> None:
        self._transport = transport
        self._parser = BtpStreamParser()

    def require(self) -> None:
        """Revalidate a leased stream even when no new byte I/O is needed."""
        guard = getattr(self._transport, "require", None)
        if guard is not None:
            guard()

    @property
    def has_buffered_data(self) -> bool:
        return self._parser.has_buffered_data

    def pop_buffered_frame(self) -> BtpFrame | None:
        """Take a complete frame without reading or discarding a partial one."""
        self.require()
        return self._parser.pop_frame()

    def send(self, frame: BtpFrame) -> None:
        self._transport.write(frame.encode())

    def send_until(self, frame: BtpFrame, deadline: float) -> None:
        write = getattr(self._transport, "write_until", None)
        if time.monotonic() >= deadline:
            raise TimeoutError("BTP frame deadline exceeded before write")
        if write is None:
            self.send(frame)
        else:
            write(frame.encode(), deadline)

    def receive(self, timeout: float) -> BtpFrame:
        if not math.isfinite(timeout) or timeout <= 0:
            raise BtpTransportError("BTP receive timeout must be positive and finite")
        return self.receive_until(time.monotonic() + timeout)

    def receive_until(self, deadline: float) -> BtpFrame:
        """Read fragments against one absolute deadline, retaining late bytes for idle polls."""
        if not math.isfinite(deadline):
            raise BtpTransportError("BTP frame deadline must be finite")
        while True:
            if self.has_buffered_data:
                self.require()
                if time.monotonic() >= deadline:
                    raise TimeoutError("BTP frame timed out")
                frame = self._parser.pop_frame()
                if frame is not None:
                    return frame
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("BTP frame timed out")
            chunk = self._transport.read(remaining)
            if not chunk:
                raise EOFError("BTP transport returned EOF")
            self._parser.append(chunk)

    def close(self) -> None:
        self._transport.close()


class SocketByteTransport:
    """Bounded byte transport for an already-connected BTP socket."""

    def __init__(self, connection: socket.socket) -> None:
        self._connection = connection
        self._closed = False

    def write(self, data: bytes) -> None:
        if self._closed:
            raise BtpTransportError("BTP socket is closed")
        try:
            self._connection.sendall(data)
        except OSError as error:
            raise BtpTransportError(f"BTP socket write failed: {error}") from error

    def read(self, timeout: float) -> bytes:
        if self._closed:
            raise BtpTransportError("BTP socket is closed")
        try:
            readable, _, _ = select.select([self._connection], [], [], timeout)
            if not readable:
                raise TimeoutError("BTP socket read timed out")
            data = self._connection.recv(4096)
        except TimeoutError:
            raise
        except OSError as error:
            raise BtpTransportError(f"BTP socket read failed: {error}") from error
        if not data:
            raise EOFError("BTP socket closed by peer")
        return data

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._connection.close()


ConnectSocket = Callable[[str, int], socket.socket]


def connect_socket(path: str, *, timeout: float = 5.0) -> SocketByteTransport:
    """Connect to a Unix domain socket BTP endpoint with an explicit timeout."""
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    connection.settimeout(timeout)
    try:
        connection.connect(path)
    except OSError as error:
        connection.close()
        raise BtpTransportError(f"cannot connect to BTP socket {path}: {error}") from error
    finally:
        connection.settimeout(None)
    return SocketByteTransport(connection)
