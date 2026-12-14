"""USB identity, unique VCOM and physical-lease regressions without hardware."""

from __future__ import annotations

import os
import tempfile
import unittest
from contextlib import contextmanager
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from host.nrftest_fixture import jlink_probe as device
from host.nrftest_fixture import resource_lease
from host.nrftest_fixture.attestation import capture
from host.nrftest_fixture.resource_lease import DeviceLease, ResourceLeaseError


class JlinkProbeTests(unittest.TestCase):
    def test_probe_serial_validation_is_explicit(self) -> None:
        for value in ("", "auto", "1234x", "1.0", "0", "000", "１２３", " 123"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                device.validate_probe_serial(value)
        device.validate_probe_serial("123456789")

    def test_probe_serial_matching_ignores_only_decimal_leading_zero_formatting(
        self,
    ) -> None:
        ports = [
            SimpleNamespace(
                device="/dev/cu.usbmodem0010000001011",
                vid=0x1366,
                pid=0x1061,
                serial_number="001000000101",
                location="2-1.1",
            ),
            SimpleNamespace(
                device="/dev/cu.usbmodem0010000001013",
                vid=0x1366,
                pid=0x1061,
                serial_number="001000000101",
                location="2-1.1",
            ),
        ]
        with patch.object(device, "_list_ports", return_value=ports):
            probe = device.verify_probe("1000000101")
        self.assertEqual(probe.pid, 0x1061)
        self.assertEqual(probe.location, "2-1.1")
        self.assertEqual(probe.ports, tuple(port.device for port in ports))

    def test_enumerate_probes_groups_all_visible_vcoms_by_stable_serial(self) -> None:
        ports = [
            SimpleNamespace(
                device="/dev/cu.usbmodem0010000001003",
                vid=0x1366,
                pid=0x1061,
                serial_number="001000000100",
                location="2-1.2",
            ),
            SimpleNamespace(
                device="/dev/cu.usbmodem0010000001011",
                vid=0x1366,
                pid=0x1061,
                serial_number="001000000101",
                location="2-1.1",
            ),
            SimpleNamespace(
                device="/dev/cu.usbmodem0010000001001",
                vid=0x1366,
                pid=0x1061,
                serial_number="001000000100",
                location="2-1.2",
            ),
        ]
        with patch.object(device, "_list_ports", return_value=ports):
            probes = device.enumerate_probes()
        self.assertEqual([probe.serial_number for probe in probes], ["1000000100", "1000000101"])
        self.assertEqual(
            probes[0].ports,
            ("/dev/cu.usbmodem0010000001001", "/dev/cu.usbmodem0010000001003"),
        )
        self.assertEqual(probes[1].location, "2-1.1")

    def test_detect_btp_port_probes_all_vcoms_before_rejecting_two_responders(
        self,
    ) -> None:
        probe = device.ProbeIdentity(1, "usb-location", ("/dev/A", "/dev/B"))
        opened: list[str] = []
        required = 1 | (1 << device.GAP) | (1 << device.GATT)

        @contextmanager
        def fake_open(port: str, _owner: DeviceLease):
            opened.append(port)
            yield port

        class FakeCore:
            def __init__(self, session: str) -> None:
                self.session = session

            def read_supported_services(self) -> int:
                return required

        with (
            patch.object(device, "owned_lease"),
            patch.object(device, "verify_probe", return_value=probe),
            patch.object(device, "open_btp_session", side_effect=fake_open),
            patch.object(device, "CoreCommands", FakeCore),
            self.assertRaisesRegex(device.ProbeDetectionError, "exactly one BTP VCOM"),
        ):
            device.detect_btp_port("123456789", requested_port="/dev/A")
        self.assertEqual(opened, ["/dev/A", "/dev/B"])

    def test_detect_btp_port_requires_requested_port_to_be_unique_responder(
        self,
    ) -> None:
        probe = device.ProbeIdentity(1, "usb-location", ("/dev/A", "/dev/B"))
        required = 1 | (1 << device.GAP) | (1 << device.GATT)

        @contextmanager
        def fake_open(port: str, _owner: DeviceLease):
            yield port

        class FakeCore:
            def __init__(self, session: str) -> None:
                self.session = session

            def read_supported_services(self) -> int:
                return required if self.session == "/dev/A" else 0

        with (
            patch.object(device, "verify_probe", return_value=probe),
            patch.object(device, "open_btp_session", side_effect=fake_open),
            patch.object(device, "CoreCommands", FakeCore),
            patch.object(device, "owned_lease"),
            self.assertRaisesRegex(device.ProbeDetectionError, "not the unique BTP responder"),
        ):
            device.detect_btp_port("123456789", requested_port="/dev/B")

    def test_detection_and_capture_cannot_share_a_live_transport(self) -> None:
        probe = device.ProbeIdentity(0x1061, "location", ("test-port",))
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(resource_lease, "RESOURCE_LOCK_ROOT", Path(directory)),
            DeviceLease("jlink", "123", purpose="owner") as owner,
            owner.transport() as require,
            patch.object(device, "verify_probe", return_value=probe),
            patch.object(device, "_open_vcom") as open_port,
        ):
            with self.assertRaisesRegex(ResourceLeaseError, "active transport"):
                device.detect_btp_port("00123", lease=owner)
            output = Path(directory) / "attestation.json"
            with self.assertRaisesRegex(ResourceLeaseError, "active transport"):
                capture(probe_serial="123", output=output, lease=owner)
            require()
            open_port.assert_not_called()
            self.assertFalse(output.exists())

    @unittest.skipIf(os.name == "nt", "Windows cannot rename a held lock file")
    def test_probe_stops_before_read_if_ownership_changes_during_send(self) -> None:
        probe = device.ProbeIdentity(0x1061, "location", ("test-port", "other-port"))
        serial = Mock()
        with (
            tempfile.TemporaryDirectory() as directory,
            patch.object(resource_lease, "RESOURCE_LOCK_ROOT", Path(directory)),
            DeviceLease("jlink", "123", purpose="owner") as owner,
            patch.object(device, "verify_probe", return_value=probe),
            patch.object(
                resource_lease,
                "_port_identity",
                return_value=resource_lease.PortIdentity(
                    "jlink", "123", 0x1366, 0x1061, "location"
                ),
            ),
            patch("serial.Serial", return_value=serial) as opened,
        ):

            def lose_lock(data: bytes) -> int:
                owner.path.rename(owner.path.with_suffix(".old"))
                return len(data)

            serial.write.side_effect = lose_lock
            with self.assertRaisesRegex(ResourceLeaseError, "not active"):
                device.detect_btp_port("123", lease=owner)
            opened.assert_called_once()
            serial.read.assert_not_called()
            serial.close.assert_called_once_with()

    def test_detection_conflict_precedes_probe_and_serial_access(self) -> None:
        with (
            patch.object(device, "owned_lease") as ownership,
            patch.object(device, "verify_probe") as probe,
            patch.object(device, "open_btp_session") as open_port,
            self.assertRaisesRegex(ResourceLeaseError, "busy"),
        ):
            ownership.return_value.__enter__.side_effect = ResourceLeaseError("busy")
            device.detect_btp_port("123")
        probe.assert_not_called()
        open_port.assert_not_called()
