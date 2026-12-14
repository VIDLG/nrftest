"""Physical fixture ownership shared across RF, capture and explicit provisioning."""

from __future__ import annotations

import contextlib
import hashlib
import os
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from pathlib import Path
from threading import RLock
from typing import Self

from .interprocess_lock import InterprocessFileLock, InterprocessLockError

RESOURCE_LOCK_ROOT = Path.home() / ".cache" / "nrftest" / "resource-locks"


class ResourceLeaseError(RuntimeError):
    """Raised when a physical fixture cannot be owned exclusively."""


def canonical_identity(kind: str, serial: str) -> str:
    """Normalize a J-Link decimal serial or an nRF USB serial without port aliases."""
    if kind not in {"jlink", "nrf-usb"}:
        raise ResourceLeaseError(f"unsupported resource kind: {kind!r}")
    if not isinstance(serial, str) or not serial or serial != serial.strip():
        raise ResourceLeaseError("physical resource requires an explicit nonblank serial")
    if kind == "jlink":
        if not serial.isascii() or not serial.isdecimal() or int(serial) <= 0:
            raise ResourceLeaseError("J-Link serial must be a positive ASCII decimal integer")
        serial = str(int(serial))
    else:
        if not serial.isascii() or any(ord(value) < 33 or ord(value) == 127 for value in serial):
            raise ResourceLeaseError("nRF USB serial must be printable ASCII without whitespace")
        serial = serial.upper()
    return f"{kind}:{serial}"


def resource_from_usb(vid: int | None, pid: int | None, serial: str | None) -> tuple[str, str]:
    """Require a supported USB fixture identity; a port name is never a resource key."""
    kind = "jlink" if (vid, pid) == (0x1366, 0x1061) else "nrf-usb"
    if (vid, pid) not in {(0x1366, 0x1061), (0x2FE3, 0x0004)} or serial is None:
        raise ResourceLeaseError(
            "physical fixture USB identity is unsupported or missing its serial"
        )
    canonical_identity(kind, serial)
    return kind, serial


class DeviceLease:
    """Non-reentrant, fail-fast ownership of one physical fixture until explicit release.

    All callers use the same per-user namespace, independent of repository or
    build directory. Borrowers validate this in-process handle; there is no CLI
    bypass token. Kernel locks release on process exit and files are never unlinked.
    """

    def __init__(self, kind: str, serial: str, *, purpose: str) -> None:
        self.identity = canonical_identity(kind, serial)
        self.purpose = purpose
        key = hashlib.sha256(self.identity.encode("ascii")).hexdigest()
        self._lock = InterprocessFileLock(RESOURCE_LOCK_ROOT / f"{key}.lock")
        self._pid: int | None = None
        self._mutex = RLock()
        self._transport: object | None = None

    @property
    def path(self) -> Path:
        return self._lock.path

    @property
    def active(self) -> bool:
        return self._pid == os.getpid() and self._lock.active

    def acquire(self) -> None:
        with self._mutex:
            if self._pid is not None:
                raise ResourceLeaseError("resource lease is already held or inherited")
            try:
                self._lock.acquire()
                self._pid = os.getpid()
                if not self.active:
                    raise ResourceLeaseError("physical lock changed during acquisition")
            except BaseException as primary:
                # An interrupt after the kernel lock succeeds can precede PID publication.
                self._release_lock(primary)
                if isinstance(primary, InterprocessLockError):
                    raise ResourceLeaseError(
                        f"physical fixture {self.identity} is busy; "
                        f"refusing {self.purpose}: {primary}"
                    ) from primary
                raise

    def require(self, kind: str, serial: str) -> None:
        if not self.active or self.identity != canonical_identity(kind, serial):
            raise ResourceLeaseError(
                "borrowed lease is not active for the selected physical fixture"
            )

    def pin_port(self, port: str) -> Callable[[], None]:
        """Revalidate the USB endpoint around serial open and the proof boundary."""
        expected = _port_identity(port)
        self.require(expected.kind, expected.serial)

        def verify() -> None:
            if _port_identity(port) != expected:
                raise ResourceLeaseError("USB identity changed during the serial session")
            self.require(expected.kind, expected.serial)

        return verify

    @contextlib.contextmanager
    def transport(self) -> Iterator[Callable[[], None]]:
        """Reserve the only transport and bind its I/O guard to this exact scope."""
        token = object()
        kind, serial = self.identity.split(":", 1)

        def require_current() -> None:
            with self._mutex:
                if self._transport is not token:
                    raise ResourceLeaseError("fixture transport is no longer active")
                self.require(kind, serial)

        try:
            with self._mutex:
                self.require(kind, serial)
                if self._transport is not None:
                    raise ResourceLeaseError("physical fixture already has an active transport")
                self._transport = token
            yield require_current
        finally:
            with self._mutex:
                if self._transport is token:
                    self._transport = None

    def _release_lock(self, primary: BaseException | None) -> None:
        try:
            self._lock.release()
        except BaseException as cleanup:
            if primary is not None:
                raise BaseExceptionGroup(
                    "physical lease operation and release failed", [primary, cleanup]
                ) from None
            raise
        finally:
            if not self._lock.active:
                self._pid = None

    def release(self) -> None:
        self._release(None)

    def _release(self, primary: BaseException | None) -> None:
        with self._mutex:
            if self._pid is None:
                return
            if self._pid != os.getpid():
                raise ResourceLeaseError("an inherited lease cannot be released by another process")
            if self._transport is not None:
                raise ResourceLeaseError("close the active transport before releasing its lease")
            self._release_lock(primary)

    def __enter__(self) -> Self:
        self.acquire()
        return self

    def __exit__(self, _type: object, error: BaseException | None, _tb: object) -> None:
        self._release(error)


@contextlib.contextmanager
def owned_lease(
    kind: str, serial: str, *, purpose: str, lease: DeviceLease | None = None
) -> Iterator[DeviceLease]:
    """Validate a borrowed in-process owner or hold a new lock for the whole scope."""
    if lease is not None:
        if not isinstance(lease, DeviceLease):
            raise ResourceLeaseError("borrowed physical lease must be a DeviceLease object")
        lease.require(kind, serial)
        yield lease
    else:
        with DeviceLease(kind, serial, purpose=purpose) as owner:
            yield owner


@dataclass(frozen=True)
class PortIdentity:
    kind: str
    serial: str
    vid: int
    pid: int
    location: str | None


def usb_identity(vid: int | None, pid: int | None, serial: str | None) -> str:
    return canonical_identity(*resource_from_usb(vid, pid, serial))


def _port_identity(port: str) -> PortIdentity:
    from serial.tools import list_ports

    matches = [entry for entry in list_ports.comports() if entry.device == port]
    if len(matches) != 1:
        raise ResourceLeaseError(f"expected one enumerated USB identity for serial port {port}")
    entry = matches[0]
    kind, serial = usb_identity(entry.vid, entry.pid, entry.serial_number).split(":", 1)
    return PortIdentity(kind, serial, entry.vid, entry.pid, entry.location)


def identity_for_port(port: str) -> str:
    """Pin the enumerated physical serial without opening or claiming a USB port."""
    selected = _port_identity(port)
    return canonical_identity(selected.kind, selected.serial)


@contextlib.contextmanager
def port_lease(
    port: str, *, purpose: str, lease: DeviceLease | None = None
) -> Iterator[DeviceLease]:
    """Select stable USB serial, then lock and revalidate before any serial open."""
    selected = _port_identity(port)
    with owned_lease(selected.kind, selected.serial, purpose=purpose, lease=lease) as owner:
        if _port_identity(port) != selected:
            raise ResourceLeaseError("USB identity changed while acquiring the physical lease")
        yield owner
