"""Physical lease and direct fixture lifetimes with real locks and synthetic USB ports."""

from __future__ import annotations

import asyncio
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from serial.tools import list_ports

from host.nrftest_fixture import direct_fixture, resource_lease
from host.nrftest_fixture.resource_lease import (
    DeviceLease,
    ResourceLeaseError,
    owned_lease,
    port_lease,
)
from host.nrftest_fixture.serial_transport import SerialByteTransport


class PortLeaseTests(unittest.TestCase):
    def setUp(self) -> None:
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(resource_lease, "RESOURCE_LOCK_ROOT", root))
        self.ports = self.enterContext(
            patch.object(list_ports, "comports", return_value=[self.port()])
        )
        self.serial = Mock()
        self.open_serial = self.enterContext(
            patch.object(
                direct_fixture, "open_serial", return_value=SerialByteTransport(self.serial)
            )
        )
        self.load_profile = self.enterContext(patch.object(direct_fixture, "load_profile"))
        self.profile = root / "unused-profile.json"

    @staticmethod
    def port(**changes: object) -> SimpleNamespace:
        fields = {
            "device": "test-port",
            "vid": 0x1366,
            "pid": 0x1061,
            "serial_number": "000123",
            "location": "synthetic-usb-location",
        }
        return SimpleNamespace(**(fields | changes))

    def assert_reacquirable(self) -> None:
        with DeviceLease("jlink", "123", purpose="recovery") as lease:
            lease.require("jlink", "000123")

    def assert_held(self) -> None:
        with (
            self.assertRaisesRegex(ResourceLeaseError, "busy"),
            DeviceLease("jlink", "123", purpose="contender"),
        ):
            self.fail("the physical resource was released early")

    def test_borrowed_identity_activity_and_process_must_match(self) -> None:
        owner = DeviceLease("jlink", "123", purpose="owner")
        with owner:
            with owned_lease("jlink", "000123", purpose="borrow", lease=owner) as borrowed:
                self.assertIs(borrowed, owner)
            owner.require("jlink", "123")
            for kind, serial in (("jlink", "456"), ("nrf-usb", "123")):
                with (
                    self.subTest(kind=kind, serial=serial),
                    self.assertRaisesRegex(ResourceLeaseError, "not active"),
                    owned_lease(kind, serial, purpose="borrow", lease=owner),
                ):
                    self.fail("mismatched borrower entered its scope")
            with patch.object(os, "getpid", return_value=os.getpid() + 1):
                self.assertFalse(owner.active)
                with self.assertRaisesRegex(ResourceLeaseError, "not active"):
                    owner.require("jlink", "123")
                with self.assertRaisesRegex(ResourceLeaseError, "not active"):
                    direct_fixture.DirectFixture("test-port", self.profile, lease=owner)
                self.open_serial.assert_not_called()
                with self.assertRaisesRegex(ResourceLeaseError, "inherited"):
                    owner.acquire()
                with self.assertRaisesRegex(ResourceLeaseError, "inherited"):
                    owner.release()
            owner.require("jlink", "123")
            self.assert_held()
        with (
            self.assertRaisesRegex(ResourceLeaseError, "not active"),
            owned_lease("jlink", "123", purpose="borrow", lease=owner),
        ):
            self.fail("released borrower entered its scope")
        with (
            self.assertRaisesRegex(ResourceLeaseError, "DeviceLease object"),
            owned_lease("jlink", "123", purpose="borrow", lease="token"),
        ):
            self.fail("a string must not authorize borrowing")
        self.assert_reacquirable()

    def test_port_identity_changes_fail_before_serial_open_and_release_owner(self) -> None:
        for after in (
            [self.port(serial_number="456")],
            [self.port(vid=0x2FE3, pid=0x0004)],
            [self.port(location="different-synthetic-location")],
            [self.port(vid=0, pid=0)],
            [self.port(serial_number=None)],
            [],
            [self.port(), self.port()],
        ):
            with self.subTest(after=after):
                self.ports.side_effect = [[self.port()], after]
                with self.assertRaises(ResourceLeaseError):
                    direct_fixture.DirectFixture("test-port", self.profile)
                self.open_serial.assert_not_called()
                self.assert_reacquirable()

    def test_port_revalidation_canonicalizes_alias_and_does_not_release_borrower(self) -> None:
        self.assertEqual(resource_lease.identity_for_port("test-port"), "jlink:123")
        with DeviceLease("jlink", "123", purpose="owner") as owner:
            self.ports.side_effect = [[self.port()], [self.port(serial_number="123")]]
            with port_lease("test-port", purpose="borrow", lease=owner) as borrowed:
                self.assertIs(borrowed, owner)
            self.ports.side_effect = [[self.port()], [self.port(location="changed")]]
            with self.assertRaisesRegex(ResourceLeaseError, "USB identity changed"):
                direct_fixture.DirectFixture("test-port", self.profile, lease=owner)
            self.open_serial.assert_not_called()
            owner.require("jlink", "123")
            self.assert_held()
        self.assert_reacquirable()

    def test_revalidation_interruption_under_lock_releases_before_reraise(self) -> None:
        interrupted = KeyboardInterrupt("USB enumeration interrupted")

        def enumerate_ports() -> list[SimpleNamespace]:
            if self.ports.call_count == 1:
                return [self.port()]
            self.assert_held()
            raise interrupted

        self.ports.side_effect = enumerate_ports
        with self.assertRaises(KeyboardInterrupt) as caught:
            direct_fixture.DirectFixture("test-port", self.profile)
        self.assertIs(caught.exception, interrupted)
        self.open_serial.assert_not_called()
        self.assert_reacquirable()

    def test_task_cancellation_releases_only_owned_port_leases(self) -> None:
        async def cancel_in_scope(lease: DeviceLease | None) -> None:
            with port_lease("test-port", purpose="cancel", lease=lease) as current:
                current.require("jlink", "123")
                task = asyncio.current_task()
                assert task is not None
                task.cancel()
                await asyncio.sleep(0)

        with self.assertRaises(asyncio.CancelledError):
            asyncio.run(cancel_in_scope(None))
        self.assert_reacquirable()
        with DeviceLease("jlink", "123", purpose="owner") as owner:
            with self.assertRaises(asyncio.CancelledError):
                asyncio.run(cancel_in_scope(owner))
            owner.require("jlink", "123")
            self.assert_held()
        self.assert_reacquirable()

    def test_only_one_transport_can_borrow_an_owner_and_it_cannot_outlive_it(self) -> None:
        with DeviceLease("jlink", "123", purpose="owner") as owner:
            fixture = direct_fixture.DirectFixture("test-port", self.profile, lease=owner)
            with self.assertRaisesRegex(ResourceLeaseError, "active transport"):
                direct_fixture.DirectFixture("test-port", self.profile, lease=owner)
            self.open_serial.assert_called_once_with("test-port")
            with self.assertRaisesRegex(ResourceLeaseError, "active transport"):
                owner.release()
            self.assert_held()
            fixture._transport.require()
            fixture.close_resources()
            with owner.transport() as current:
                current()
                with self.assertRaisesRegex(ResourceLeaseError, "no longer active"):
                    fixture._transport.require()
        with owner, owner.transport() as fresh:
            fresh()
            with self.assertRaisesRegex(ResourceLeaseError, "no longer active"):
                current()
            with self.assertRaisesRegex(ResourceLeaseError, "no longer active"):
                fixture._transport.write(b"stale")
        self.serial.write.assert_not_called()
        self.assert_reacquirable()

    def test_rebound_port_is_closed_before_first_btp_command(self) -> None:
        for change in (
            {"serial_number": "456"},
            {"location": "new"},
            {"vid": 0x2FE3, "pid": 0x0004},
        ):
            with self.subTest(change=change):
                self.ports.return_value = [self.port()]
                serial = Mock()

                def swap(_port, change=change, serial=serial):
                    self.ports.return_value = [self.port(**change)]
                    return SerialByteTransport(serial)

                self.open_serial.side_effect = swap
                with self.assertRaisesRegex(ResourceLeaseError, "USB identity changed"):
                    direct_fixture.DirectFixture.doctor("test-port", self.profile)
                serial.close.assert_called_once_with()
                serial.write.assert_not_called()
                self.assert_reacquirable()

    def test_failed_open_retires_transport_reservation_without_releasing_owner(self) -> None:
        with DeviceLease("jlink", "123", purpose="owner") as owner:
            self.open_serial.side_effect = OSError("port unavailable")
            with self.assertRaisesRegex(OSError, "port unavailable"):
                direct_fixture.DirectFixture("test-port", self.profile, lease=owner)
            with owner.transport() as current:
                current()
            self.assert_held()

    def test_usb_recheck_and_unlock_errors_are_both_construction_failures(self) -> None:
        interrupted = KeyboardInterrupt("USB enumeration interrupted")
        unlock = OSError("unlock failed")
        self.ports.side_effect = [[self.port()], interrupted]
        with (
            patch.object(resource_lease.InterprocessFileLock, "_unlock", side_effect=unlock),
            self.assertRaises(direct_fixture.FixtureConstructionError) as caught,
        ):
            direct_fixture.DirectFixture("test-port", self.profile)
        self.assertEqual(caught.exception.exceptions, (interrupted, unlock))
        self.open_serial.assert_not_called()
        self.assert_reacquirable()

    @unittest.skipIf(os.name == "nt", "Windows cannot rename a held lock file")
    def test_doctor_rechecks_ownership_before_its_first_command(self) -> None:
        def replace_lock(_port: str) -> SerialByteTransport:
            replacement = DeviceLease("jlink", "123", purpose="replacement")
            replacement.path.rename(replacement.path.with_suffix(".old"))
            self.enterContext(replacement)
            return SerialByteTransport(self.serial)

        self.open_serial.side_effect = replace_lock
        with self.assertRaisesRegex(ResourceLeaseError, "not active"):
            direct_fixture.DirectFixture.doctor("test-port", self.profile)
        self.serial.write.assert_not_called()
        self.serial.close.assert_called_once_with()

    def test_start_interruption_releases_resources_without_external_stop(self) -> None:
        fixture = direct_fixture.DirectFixture("test-port", self.profile)
        interrupted = KeyboardInterrupt("first command")
        self.serial.write.side_effect = interrupted
        with self.assertRaises(KeyboardInterrupt) as caught:
            fixture.start()
        self.assertIs(caught.exception, interrupted)
        self.serial.close.assert_called_once_with()
        self.assert_reacquirable()
        fixture.stop()
        self.serial.close.assert_called_once_with()

    def test_ordinary_start_preserves_write_and_close_errors_in_order(self) -> None:
        fixture = direct_fixture.DirectFixture("test-port", self.profile)
        primary = OSError("first write failed")
        cleanup = OSError("close failed")
        self.serial.write.side_effect = primary
        self.serial.close.side_effect = cleanup
        with self.assertRaises(ExceptionGroup) as caught:
            fixture.start()
        self.assertEqual(len(caught.exception.exceptions), 2)
        self.assertIs(caught.exception.exceptions[0].__cause__, primary)
        self.assertIs(caught.exception.exceptions[1], cleanup)
        self.serial.close.assert_called_once_with()
        self.assert_reacquirable()

    def test_doctor_failure_after_service_registration_closes_the_session(self) -> None:
        fixture = direct_fixture.DirectFixture("test-port", self.profile)
        failure = RuntimeError("profile rejected")
        with (
            patch.object(direct_fixture.NrfDoctor, "ensure_services"),
            patch.object(direct_fixture.GapCommands, "stop_advertising"),
            patch.object(direct_fixture.NrfDoctor, "run", side_effect=failure),
            self.assertRaises(RuntimeError) as caught,
        ):
            fixture.start()
        self.assertIs(caught.exception, failure)
        self.serial.close.assert_called_once_with()
        self.assert_reacquirable()

    def test_stop_cannot_claim_cleanup_without_a_disconnect_event(self) -> None:
        fixture = direct_fixture.DirectFixture("test-port", self.profile)
        fixture._started = fixture._mutation_allowed = True
        fixture._role_handles = {"updates": 10}
        fixture._connected_peers.add(("010203040506", 0))
        fixture._gatt.get_attributes = Mock(return_value=())
        fixture._gap.disconnect = Mock()
        fixture._gap.stop_advertising = Mock()
        with (
            patch("time.monotonic", side_effect=[10.0, 15.0]),
            self.assertRaisesRegex(TimeoutError, "disconnect confirmation"),
        ):
            fixture.stop()
        fixture._gap.disconnect.assert_called_once_with("010203040506", 0)
        fixture._gap.stop_advertising.assert_called_once_with()
        self.serial.close.assert_called_once_with()
        self.assert_reacquirable()

    def test_interrupted_serial_open_releases_lease_without_loading_profile(self) -> None:
        interrupted = KeyboardInterrupt("serial open interrupted")
        self.open_serial.side_effect = interrupted
        with self.assertRaises(KeyboardInterrupt) as caught:
            direct_fixture.DirectFixture("test-port", self.profile)
        self.assertIs(caught.exception, interrupted)
        self.load_profile.assert_not_called()
        self.assert_reacquirable()

    def test_construction_preserves_primary_and_independent_cleanup_failures(self) -> None:
        primary = KeyboardInterrupt("profile load interrupted")
        close_error = OSError("serial close failed")
        unlock_error = OSError("unlock failed")
        self.load_profile.side_effect = primary
        self.serial.close.side_effect = close_error
        with (
            patch.object(resource_lease.InterprocessFileLock, "_unlock", side_effect=unlock_error),
            self.assertRaises(direct_fixture.FixtureConstructionError) as caught,
        ):
            direct_fixture.DirectFixture("test-port", self.profile)
        self.assertEqual(caught.exception.exceptions, (primary, close_error, unlock_error))
        self.serial.close.assert_called_once_with()
        self.assert_reacquirable()

    def test_close_interruption_releases_lock_and_does_not_repeat_cleanup(self) -> None:
        fixture = direct_fixture.DirectFixture("test-port", self.profile)
        self.assert_held()
        interrupted = KeyboardInterrupt("unlock interrupted")
        close_error = OSError("serial close failed")
        self.serial.close.side_effect = close_error
        with (
            patch.object(resource_lease.InterprocessFileLock, "_unlock", side_effect=interrupted),
            self.assertRaises(BaseExceptionGroup) as caught,
        ):
            fixture.close_resources()
        self.assertEqual(caught.exception.exceptions, (close_error, interrupted))
        fixture.close_resources()
        self.serial.close.assert_called_once_with()
        self.assert_reacquirable()

    def test_borrowed_fixture_close_interruption_preserves_external_owner(self) -> None:
        with DeviceLease("jlink", "123", purpose="owner") as owner:
            fixture = direct_fixture.DirectFixture("test-port", self.profile, lease=owner)
            interrupted = KeyboardInterrupt("serial close interrupted")
            self.serial.close.side_effect = interrupted
            with self.assertRaises(KeyboardInterrupt) as caught:
                fixture.close_resources()
            self.assertIs(caught.exception, interrupted)
            fixture.close_resources()
            self.serial.close.assert_called_once_with()
            owner.require("jlink", "123")
            self.assert_held()
        self.assert_reacquirable()
