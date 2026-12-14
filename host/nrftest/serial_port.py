"""USB CDC application serial port selection for nRF52840 fixtures."""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from serial.tools import list_ports

from host.nrftest_fixture.resource_lease import (
    DeviceLease,
    ResourceLeaseError,
    canonical_identity,
    resource_from_usb,
    usb_identity,
)

APPLICATION_USB_VID = 0x2FE3
APPLICATION_USB_PID = 0x0004
JLINK_OB_USB_VID = 0x1366
JLINK_OB_USB_PID = 0x1061


class SerialPortError(RuntimeError):
    """Raised when a uniquely identified fixture serial port cannot be selected."""


class SerialPort(Protocol):
    device: str
    description: str
    hwid: str
    vid: int | None
    pid: int | None
    serial_number: str | None


@dataclass(frozen=True)
class SerialIdentity:
    port: str
    description: str
    hwid: str
    vid: int | None
    pid: int | None
    serial_number: str | None
    location: str | None = None


def _transport_name(port: SerialPort | SerialIdentity) -> str | None:
    if port.vid == APPLICATION_USB_VID and port.pid == APPLICATION_USB_PID:
        return "pca10059"
    if port.vid == JLINK_OB_USB_VID and port.pid == JLINK_OB_USB_PID:
        return "nrf52840dk"
    return None


def _transport_identity_text() -> str:
    return (
        f"PCA10059 {APPLICATION_USB_VID:04X}:{APPLICATION_USB_PID:04X} or "
        + f"nRF52840 DK J-Link OB {JLINK_OB_USB_VID:04X}:{JLINK_OB_USB_PID:04X}"
    )


def _serial_identity(port: SerialPort) -> SerialIdentity:
    return SerialIdentity(
        port=port.device,
        description=port.description,
        hwid=port.hwid,
        vid=port.vid,
        pid=port.pid,
        serial_number=port.serial_number,
        location=getattr(port, "location", None),
    )


def identity_document(identity: SerialIdentity) -> dict[str, object]:
    return {
        "port": identity.port,
        "description": identity.description,
        "hwid": identity.hwid,
        "vid": f"0x{identity.vid:04x}" if identity.vid is not None else None,
        "pid": f"0x{identity.pid:04x}" if identity.pid is not None else None,
        "serial_number": identity.serial_number,
        "location": identity.location,
    }


def _matches_serial(port: SerialPort, serial: str) -> bool:
    # Keep a literal match visible even if the USB kind changed. The lease boundary
    # validates the full resource, and reset callers compare the re-enumerated port.
    if port.serial_number == serial:
        return True
    try:
        kind, actual = resource_from_usb(port.vid, port.pid, port.serial_number)
        return canonical_identity(kind, actual) == canonical_identity(kind, serial)
    except ResourceLeaseError:
        return False


def require_same_port(
    selected: SerialIdentity, current: SerialIdentity, lease: DeviceLease
) -> None:
    """Bind a fresh, unique selection to the original USB endpoint and its live owner."""
    expected = usb_identity(selected.vid, selected.pid, selected.serial_number)
    actual = usb_identity(current.vid, current.pid, current.serial_number)
    if (
        current.port != selected.port
        or (current.vid, current.pid) != (selected.vid, selected.pid)
        or actual != expected
        or current.location != selected.location
    ):
        raise SerialPortError(
            f"USB identity changed: {selected.port} {expected} at {selected.location!r} "
            f"became {current.port} {actual} at {current.location!r}"
        )
    lease.require(*resource_from_usb(current.vid, current.pid, current.serial_number))


def select_application_port(
    *,
    port_name: str | None = None,
    serial_number: str | None = None,
    ports: Iterable[SerialPort] | None = None,
) -> SerialIdentity:
    available = list(list_ports.comports() if ports is None else ports)
    application_ports = [port for port in available if _transport_name(port) is not None]

    if port_name is None:
        candidates = [
            port
            for port in application_ports
            if serial_number is None or _matches_serial(port, serial_number)
        ]
        if len(candidates) != 1:
            identities = (
                ", ".join(
                    f"{port.device}({port.serial_number or '<no-serial>'})"
                    for port in application_ports
                )
                or "<none>"
            )
            selector = f" with serial {serial_number!r}" if serial_number is not None else ""
            raise SerialPortError(
                "nrftest application port selection is ambiguous or empty"
                + f"{selector}; matching {_transport_identity_text()} ports: {identities}"
            )
        port_name = candidates[0].device

    # A serial filter can hide a second record for the very same OS device name.
    named = [port for port in available if port.device.casefold() == port_name.casefold()]
    if len(named) != 1:
        names = ", ".join(port.device for port in available) or "<none>"
        raise SerialPortError(
            f"port {port_name!r} is not uniquely present; available ports: {names}"
        )
    selected = named[0]
    if _transport_name(selected) is None:
        raise SerialPortError(
            f"explicit port {port_name!r} is not the nrftest application identity or a "
            + "supported DK transport; expected "
            + _transport_identity_text()
        )
    if serial_number is not None and not _matches_serial(selected, serial_number):
        raise SerialPortError(
            f"explicit port {port_name!r} has serial {selected.serial_number!r}, "
            + f"expected {serial_number!r}"
        )
    return _serial_identity(selected)
