"""Physical fixture ownership shared across RF, capture and explicit provisioning."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Self

from host.nrftest.interprocess_lock import InterprocessFileLock, InterprocessLockError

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

    @property
    def path(self) -> Path:
        return self._lock.path

    @property
    def active(self) -> bool:
        return self._pid == os.getpid()

    def acquire(self) -> None:
        if self._pid is not None:
            raise ResourceLeaseError("resource lease is already held or inherited")
        try:
            self._lock.acquire()
        except InterprocessLockError as error:
            raise ResourceLeaseError(
                f"physical fixture {self.identity} is busy; refusing {self.purpose}: {error}"
            ) from error
        self._pid = os.getpid()

    def require(self, kind: str, serial: str) -> None:
        if not self.active or self.identity != canonical_identity(kind, serial):
            raise ResourceLeaseError(
                "borrowed lease is not active for the selected physical fixture"
            )

    def release(self) -> None:
        if self._pid is None:
            return
        if self._pid != os.getpid():
            raise ResourceLeaseError("an inherited lease cannot be released by another process")
        self._pid = None
        self._lock.release()

    def __enter__(self) -> Self:
        self.acquire()
        return self

    def __exit__(self, *_args: object) -> None:
        self.release()


def main() -> int:
    """Hold a lease for a foreign host process until its ownership pipe reaches EOF."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("jlink", "nrf-usb"), required=True)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--purpose", required=True)
    arguments = parser.parse_args()
    try:
        with DeviceLease(arguments.kind, arguments.serial, purpose=arguments.purpose) as lease:
            print(json.dumps({"resource_lease": "held", "identity": lease.identity}), flush=True)
            # The pipe is owned by the parent. EOF also releases the lease after
            # parent death; no PID polling or stale-lock deletion is needed.
            while sys.stdin.buffer.read(1):
                raise ResourceLeaseError("lease ownership pipe only accepts EOF")
    except (ResourceLeaseError, OSError) as error:
        print(f"resource lease failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
