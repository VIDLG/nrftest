from __future__ import annotations

import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from serial.tools import list_ports

from host.nrftest.serial_port import (
    APPLICATION_USB_PID,
    APPLICATION_USB_VID,
    SerialIdentity,
    SerialPort,
    SerialPortError,
    select_application_port,
)
from host.nrftest_fixture.resource_lease import owned_lease

JLINK_TARGET_DEVICE = "NRF52840_XXAA"
UICR_APPROTECT_ADDRESS = 0x10001208
UICR_APPROTECT_DISABLED = 0xFFFFFF5A


class TargetResetError(RuntimeError):
    """Raised when an external reset cannot restore a uniquely identified target."""


class TargetResetDriver(Protocol):
    def open(self) -> None: ...

    def reset_and_halt(self) -> None: ...

    def run(self) -> None: ...

    def close(self) -> None: ...


@dataclass(frozen=True)
class TargetResetResult:
    before: SerialIdentity
    after: SerialIdentity
    disappearance_seconds: float
    reappearance_seconds: float


class PyLinkTargetResetDriver:
    """Reset one nRF52840 through an explicitly selected SEGGER J-Link."""

    def __init__(self, library_path: Path, debugger_serial: int) -> None:
        if not library_path.is_file():
            raise TargetResetError(f"J-Link native library does not exist: {library_path}")
        if debugger_serial <= 0:
            raise TargetResetError("J-Link debugger serial must be a positive integer")
        self._library_path = library_path
        self._debugger_serial = debugger_serial
        self._link: object | None = None
        self._native_log_path: Path | None = None
        self._allow_unsecure = False
        self._serial_verified = False
        self._unsecure_denied = False
        self.unsecure_prompts: list[dict[str, object]] = []
        self.evidence: dict[str, object] = {
            "authorization_serial": None,
            "debugger_serial_readback": None,
            "unsecure_prompts": self.unsecure_prompts,
            "uicr_readback": None,
            "uicr_readback_scope": "same-download-session-possibly-cached",
            "phase": "not_started",
            "eraseall_proven": False,
        }

    def _phase(self, phase: str) -> None:
        self.evidence["phase"] = phase

    def _unsecure_hook(self, title: bytes | None, message: bytes | None, flags: int) -> int:
        from pylink.enums import JLinkFlags

        affirmative = (
            self._allow_unsecure
            and self._serial_verified
            and self.evidence["phase"] == "connect"
            and bool(flags & JLinkFlags.DLG_BUTTON_YES)
        )
        if affirmative:
            # Consume before returning into native code; never authorize a second request.
            self._allow_unsecure = False
        else:
            self._unsecure_denied = True
        response = JLinkFlags.DLG_BUTTON_YES if affirmative else JLinkFlags.DLG_BUTTON_NO
        self.unsecure_prompts.append(
            {
                "title": (title or b"").decode("utf-8", errors="replace"),
                "message": (message or b"").decode("utf-8", errors="replace"),
                "flags": flags,
                "response": "YES" if affirmative else "NO",
                "phase": self.evidence["phase"],
            }
        )
        return response

    def open(self) -> None:
        try:
            import pylink
            from pylink import library

            self._phase("library")
            native_library = library.Library(dllpath=str(self._library_path))
            if not hasattr(native_library.dll(), "JLINK_SetHookUnsecureDialog"):
                raise TargetResetError("J-Link native library cannot enforce the unsecure policy")
            link = pylink.JLink(lib=native_library, unsecure_hook=self._unsecure_hook)
            self._link = link
            self._phase("debugger_open")
            link.open(serial_no=self._debugger_serial)
            self._phase("debugger_identity")
            actual_serial = link.serial_number
            self.evidence["debugger_serial_readback"] = actual_serial
            if actual_serial != self._debugger_serial:
                raise TargetResetError(
                    f"J-Link debugger serial mismatch: expected {self._debugger_serial}, "
                    + f"got {actual_serial}"
                )
            self._serial_verified = True
            if self._native_log_path is not None:
                self._phase("native_log")
                link.set_log_file(str(self._native_log_path))
            self._phase("interface")
            if not link.set_tif(pylink.enums.JLinkInterfaces.SWD):
                raise TargetResetError("J-Link rejected the SWD target interface")
            self._phase("connect")
            link.connect(JLINK_TARGET_DEVICE)
            if self._unsecure_denied:
                raise TargetResetError("J-Link unsecure request denied; refusing to continue")
            self._phase("connected")
        except TargetResetError:
            raise
        except Exception as error:
            raise TargetResetError(
                f"unable to connect J-Link {self._debugger_serial} to {JLINK_TARGET_DEVICE}: "
                + f"{type(error).__name__}: {error}"
            ) from error

    def reset_and_halt(self) -> None:
        link = self._required_link()
        try:
            _ = link.reset(halt=True)
            if not link.halted():
                raise TargetResetError("J-Link reset returned without halting the target")
        except TargetResetError:
            raise
        except Exception as error:
            raise TargetResetError(
                f"J-Link reset-and-halt failed: {type(error).__name__}: {error}"
            ) from error

    def run(self) -> None:
        link = self._required_link()
        try:
            if not link.restart():
                raise TargetResetError("J-Link could not release the halted target")
        except TargetResetError:
            raise
        except Exception as error:
            raise TargetResetError(
                f"J-Link target release failed: {type(error).__name__}: {error}"
            ) from error

    def close(self) -> None:
        link = self._link
        if link is None:
            return
        try:
            link.close()
        except Exception as error:
            raise TargetResetError(
                f"J-Link close failed: {type(error).__name__}: {error}"
            ) from error
        self._link = None

    def _required_link(self):
        if self._link is None:
            raise TargetResetError("J-Link target is not open")
        return self._link


class PyLinkFirmwareProgrammer(PyLinkTargetResetDriver):
    """Program a validated HEX image through the explicitly selected J-Link."""

    def __init__(
        self,
        library_path: Path,
        debugger_serial: int,
        *,
        recover_debugger: str | None = None,
        recovery_evidence: dict[str, object] | None = None,
        native_log_path: Path | None = None,
    ) -> None:
        super().__init__(library_path, debugger_serial)
        if recover_debugger is not None and recover_debugger != str(debugger_serial):
            raise TargetResetError("recovery authorization must exactly match debugger serial")
        self._recovery = recover_debugger is not None
        self._open_attempted = False
        if recovery_evidence is not None:
            recovery_evidence.update(self.evidence)
            self.evidence = recovery_evidence
        self.evidence["authorization_serial"] = recover_debugger
        self._native_log_path = native_log_path
        self.evidence["native_log_path"] = str(native_log_path) if native_log_path else None
        self._allow_unsecure = self._recovery

    def open(self) -> None:
        if self._recovery and self._open_attempted:
            raise TargetResetError("recovery permits only one debugger connection attempt")
        self._open_attempted = True
        super().open()

    def flash_hex(self, path: Path, address: int = 0) -> int:
        if not path.is_file():
            raise TargetResetError(f"firmware HEX does not exist: {path}")
        if address < 0:
            raise TargetResetError("firmware flash address must not be negative")
        link = self._required_link()
        try:
            self._phase("application_flash")
            flashed = link.flash_file(str(path), address)
            if self._unsecure_denied:
                raise TargetResetError("J-Link unsecure request denied during programming")
            if self._recovery:
                # The application may erase UICR. Program this separate word LAST using
                # J-Link's BeginDownload/EndDownload flash API, not a raw memory write.
                self._phase("uicr_program")
                link.flash_write32(UICR_APPROTECT_ADDRESS, [UICR_APPROTECT_DISABLED])
                self._phase("uicr_readback")
                readback = link.memory_read32(UICR_APPROTECT_ADDRESS, 1)
                self.evidence["uicr_readback"] = readback
                if readback != [UICR_APPROTECT_DISABLED] or self._unsecure_denied:
                    raise TargetResetError(f"UICR APPROTECT verification failed: {readback!r}")
            self._phase("reset")
            self.reset_and_halt()
            if self._unsecure_denied:
                raise TargetResetError("J-Link unsecure request denied during reset")
            self._phase("run")
            self.run()
            self._phase("released")
            return int(flashed)
        except Exception as error:
            raise TargetResetError(
                f"J-Link firmware programming failed for {path}: "
                + f"{type(error).__name__}: {error}"
            ) from error


def pca10059_serial(identity: SerialIdentity) -> str:
    if (identity.vid, identity.pid) != (APPLICATION_USB_VID, APPLICATION_USB_PID):
        raise TargetResetError(
            "external J-Link reset requires the native PCA10059 application USB identity "
            f"{APPLICATION_USB_VID:04X}:{APPLICATION_USB_PID:04X}"
        )
    if not identity.serial_number:
        raise TargetResetError("target reset requires a stable application hardware serial")
    return identity.serial_number


def require_reset_identity(
    expected: SerialIdentity, serial: str, *, ports: Iterable[SerialPort] | None = None
) -> None:
    # A unique serial must still resolve to the observed port and USB identity.
    if (
        pca10059_serial(expected) != serial
        or select_application_port(serial_number=serial, ports=ports) != expected
    ):
        raise TargetResetError("PCA10059 application USB identity changed")


@contextmanager
def reset_transports(application_serial: str, debugger_serial: int) -> Iterator[Callable[[], None]]:
    """Reserve both resources even while the native USB endpoint is absent."""
    with (
        owned_lease("nrf-usb", application_serial, purpose="target reset") as application,
        owned_lease("jlink", str(debugger_serial), purpose="target reset") as debugger,
        application.transport() as require_application,
        debugger.transport() as require_debugger,
    ):

        def require_current() -> None:
            require_application()
            require_debugger()

        yield require_current
        require_current()


def _matching_application_ports(
    expected: SerialIdentity,
    ports: Iterable[SerialPort],
) -> list[SerialPort]:
    return [
        port
        for port in ports
        if port.vid == expected.vid
        and port.pid == expected.pid
        and port.serial_number == expected.serial_number
    ]


def _wait_for_disappearance(
    expected: SerialIdentity,
    *,
    ports: Callable[[], Iterable[SerialPort]],
    timeout_seconds: float,
    poll_interval_seconds: float,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
) -> float:
    started = monotonic()
    deadline = started + timeout_seconds
    while monotonic() <= deadline:
        if not _matching_application_ports(expected, ports()):
            return monotonic() - started
        sleep(poll_interval_seconds)
    raise TargetResetError(
        f"application USB identity {expected.vid!r}:{expected.pid!r} "
        + f"serial={expected.serial_number} did not disappear within {timeout_seconds:g} seconds"
    )


def _wait_for_reappearance(
    expected: SerialIdentity,
    *,
    ports: Callable[[], Iterable[SerialPort]],
    timeout_seconds: float,
    poll_interval_seconds: float,
    monotonic: Callable[[], float],
    sleep: Callable[[float], None],
) -> tuple[SerialIdentity, float]:
    started = monotonic()
    deadline = started + timeout_seconds
    while monotonic() <= deadline:
        available = list(ports())
        matches = _matching_application_ports(expected, available)
        if len(matches) > 1:
            names = ", ".join(port.device for port in matches)
            raise TargetResetError(
                "application hardware serial "
                + f"{expected.serial_number!r} reappeared ambiguously: {names}"
            )
        if len(matches) == 1:
            return (
                select_application_port(
                    serial_number=expected.serial_number,
                    ports=available,
                ),
                monotonic() - started,
            )
        sleep(poll_interval_seconds)
    raise TargetResetError(
        f"application USB identity {expected.vid!r}:{expected.pid!r} "
        + f"serial={expected.serial_number} did not reappear within {timeout_seconds:g} seconds"
    )


def reset_target_and_rediscover(
    driver: TargetResetDriver,
    before: SerialIdentity,
    *,
    require_current: Callable[[], None],
    disappearance_timeout_seconds: float = 10.0,
    reappearance_timeout_seconds: float = 30.0,
    poll_interval_seconds: float = 0.05,
    ports: Callable[[], Iterable[SerialPort]] | None = None,
    monotonic: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
) -> TargetResetResult:
    application_serial = pca10059_serial(before)
    enumerate_ports = list_ports.comports if ports is None else ports
    if disappearance_timeout_seconds <= 0 or reappearance_timeout_seconds <= 0:
        raise TargetResetError("target reset timeouts must be positive")
    if poll_interval_seconds <= 0:
        raise TargetResetError("target reset poll interval must be positive")

    def current_ports() -> Iterable[SerialPort]:
        require_current()
        return enumerate_ports()

    main_error: Exception | None = None
    cleanup_errors: list[str] = []
    halted = False
    disappearance_seconds = 0.0
    require_current()
    try:
        driver.open()
        require_reset_identity(before, application_serial, ports=current_ports())
        require_current()
        driver.reset_and_halt()
        halted = True
        disappearance_seconds = _wait_for_disappearance(
            before,
            ports=current_ports,
            timeout_seconds=disappearance_timeout_seconds,
            poll_interval_seconds=poll_interval_seconds,
            monotonic=monotonic,
            sleep=sleep,
        )
    except Exception as error:
        main_error = error
    finally:
        if halted:
            try:
                driver.run()
            except Exception as error:
                cleanup_errors.append(f"release: {type(error).__name__}: {error}")
        try:
            driver.close()
        except Exception as error:
            cleanup_errors.append(f"close: {type(error).__name__}: {error}")

    if main_error is not None or cleanup_errors:
        details: list[str] = []
        if main_error is not None:
            details.append(f"{type(main_error).__name__}: {main_error}")
        details.extend(cleanup_errors)
        raise TargetResetError("; ".join(details)) from main_error

    try:
        after, reappearance_seconds = _wait_for_reappearance(
            before,
            ports=current_ports,
            timeout_seconds=reappearance_timeout_seconds,
            poll_interval_seconds=poll_interval_seconds,
            monotonic=monotonic,
            sleep=sleep,
        )
    except (OSError, SerialPortError) as error:
        raise TargetResetError(
            f"USB re-enumeration failed: {type(error).__name__}: {error}"
        ) from error
    require_current()
    return TargetResetResult(
        before=before,
        after=after,
        disappearance_seconds=disappearance_seconds,
        reappearance_seconds=reappearance_seconds,
    )
