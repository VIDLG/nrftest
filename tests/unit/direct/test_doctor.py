from __future__ import annotations

import unittest
from collections import deque
from unittest.mock import Mock, patch

from host.nrftest_fixture.btp_commands import (
    CORE,
    GAP,
    GATT,
    BtpCommandError,
    BtpStatusError,
)
from host.nrftest_fixture.btp_protocol import BtpFrame, BtpSessionError
from host.nrftest_fixture.btp_session import BtpSession
from host.nrftest_fixture.btp_transport import FramedTransport
from host.nrftest_fixture.doctor import NrfDoctor
from host.nrftest_fixture.gatt_commands import (
    GATT_ADD_CHARACTERISTIC,
    GATT_ADD_SERVICE,
    GATT_GET_ATTRIBUTES,
    GATT_REMOVE_HANDLE_FROM_DB,
    GATT_RESET_SERVER,
    GATT_START_SERVER,
    GattAttribute,
    GattAttributeValue,
    uuid_to_le_bytes,
)
from host.nrftest_fixture.profile import GattProvisioning, ProfileError, multifunction_profile
from tests.unit.direct.fake_gatt import FakeGatt

PROFILE = multifunction_profile("a")


class ServiceWire:
    """One response per host write, as on the tester UART."""

    def __init__(self, replies: list[BtpFrame]) -> None:
        self.replies = deque(replies)
        self.requests: list[BtpFrame] = []

    def write(self, data: bytes) -> None:
        self.requests.append(BtpFrame.decode(data))

    def read(self, timeout: float) -> bytes:
        return self.replies.popleft().encode()

    def close(self) -> None:
        pass


SERVICES = BtpFrame(0, 2, 255, b"\x07\x00\x00\x00")
GAP_MASK = BtpFrame(1, 1, 255, b"\x0e")
GATT_MASK = BtpFrame(2, 1, 255, b"\x06")


class DoctorServiceTests(unittest.TestCase):
    def test_only_unregistered_handlers_trigger_one_core_registration_each(self) -> None:
        for cold in (False, True):
            replies = [SERVICES]
            expected = [BtpFrame(0, 2, 255)]
            for mask in (GAP_MASK, GATT_MASK):
                probe = BtpFrame(mask.service, 1, 255)
                if cold:
                    replies.extend((BtpFrame(mask.service, 0, 255, b"\x02"), BtpFrame(0, 3, 255)))
                    expected.extend((probe, BtpFrame(0, 3, 255, bytes([mask.service]))))
                replies.append(mask)
                expected.append(probe)
            wire = ServiceWire(replies)
            session = BtpSession(FramedTransport(wire))
            with self.subTest(cold=cold):
                self.assertEqual(NrfDoctor(session).ensure_services(), (7, {1: 14, 2: 6}))
                self.assertEqual(wire.requests, expected)
                self.assertFalse(session.closed)

    def test_probe_errors_never_trigger_registration(self) -> None:
        for reply, error in (
            (BtpFrame(1, 1, 255), BtpCommandError),
            (BtpFrame(1, 0, 255, b"\x01"), BtpCommandError),
            (BtpFrame(1, 0, 255, b"\x03"), BtpCommandError),
            (BtpFrame(1, 0, 255, b"\x81"), BtpCommandError),
            (BtpFrame(1, 0, 0, b"\x02"), BtpSessionError),
            (BtpFrame(1, 0, 255, b"\x02\x00"), BtpSessionError),
        ):
            with self.subTest(reply=reply):
                wire = ServiceWire([SERVICES, reply, BtpFrame(0, 3, 255), GAP_MASK, GATT_MASK])
                session = BtpSession(FramedTransport(wire))
                with self.assertRaises(error):
                    NrfDoctor(session).ensure_services()
                self.assertEqual(wire.requests, [BtpFrame(0, 2, 255), BtpFrame(1, 1, 255)])

    def test_second_unknown_command_is_not_retried(self) -> None:
        unknown = BtpFrame(1, 0, 255, b"\x02")
        wire = ServiceWire([SERVICES, unknown, BtpFrame(0, 3, 255), unknown])
        with self.assertRaises(BtpCommandError):
            NrfDoctor(BtpSession(FramedTransport(wire))).ensure_services()
        self.assertEqual([request.opcode for request in wire.requests], [2, 1, 3, 1])


class FakeDoctorSession:
    def __init__(
        self,
        services: int = (1 << GAP) | (1 << GATT),
        *,
        registered: tuple[int, ...] = (),
    ) -> None:
        self.gatt = FakeGatt(PROFILE)
        self.gatt.attached = True
        self.services = services
        self.registered = set(registered)
        self.requests: list[dict[str, object]] = []

    def request(self, **kwargs: object) -> BtpFrame:
        self.requests.append(kwargs)
        service = kwargs["service"]
        opcode = kwargs["opcode"]
        if service == CORE and opcode == 2:
            return BtpFrame(CORE, opcode, 0xFF, self.services.to_bytes(4, "little"))
        if service == CORE and opcode == 3:
            target = kwargs["payload"][0]
            if target in self.registered:
                raise AssertionError("service registered twice")
            self.registered.add(target)
            return BtpFrame(CORE, opcode, 0xFF)
        if service in (GAP, GATT) and opcode == 1:
            if service not in self.registered:
                return BtpFrame(service, 0, 0xFF, b"\x02")
            return BtpFrame(service, opcode, 0xFF, b"\xff\xff\xff\xff")
        if service == GAP and opcode == 3:
            return BtpFrame(GAP, opcode, 0, b"\x00" * 277)
        if service == GATT and opcode == 0x1C:
            attributes = self.gatt.get_attributes()
            payload = bytearray([len(attributes)])
            for attribute in attributes:
                raw = uuid_to_le_bytes(attribute.uuid)
                payload.extend(attribute.handle.to_bytes(2, "little"))
                payload.extend((attribute.permissions, len(raw)))
                payload.extend(raw)
            return BtpFrame(GATT, opcode, 0, bytes(payload))
        if service == GATT and opcode == 0x1D:
            handle = int.from_bytes(kwargs["payload"][7:], "little")
            value = self.gatt.get_attribute_value(handle).value
            return BtpFrame(GATT, opcode, 0, b"\x00" + len(value).to_bytes(2, "little") + value)
        return BtpFrame(service, opcode, kwargs["index"])


class PendingServiceSession(FakeDoctorSession):
    """The tester publishes a draft only on START_SERVER or the next ADD_SERVICE."""

    def __init__(self) -> None:
        super().__init__(registered=(GAP, GATT))
        self.gatt.attached = False
        self.pending = False
        self.mutations: list[int] = []
        self.fail: int | None = None

    def request(self, **kwargs: object) -> BtpFrame:
        opcode = kwargs["opcode"]
        if kwargs["service"] == GATT and opcode in (
            GATT_ADD_SERVICE,
            GATT_ADD_CHARACTERISTIC,
            GATT_START_SERVER,
            GATT_REMOVE_HANDLE_FROM_DB,
            GATT_RESET_SERVER,
        ):
            self.mutations.append(opcode)
            if opcode == self.fail:
                return BtpFrame(GATT, 0, 0, b"\x01")
            if opcode == GATT_ADD_SERVICE:
                if self.pending:
                    self.gatt.attached = True
                self.pending = True
            elif opcode == GATT_START_SERVER:
                assert self.pending
                self.pending = False
                self.gatt.attached = True
            elif opcode == GATT_REMOVE_HANDLE_FROM_DB:
                assert kwargs["payload"] == b"\x23\x00" and self.gatt.attached
                self.gatt.attached = False
        if (
            kwargs["service"] == GATT
            and opcode == self.fail == GATT_GET_ATTRIBUTES
            and self.pending
        ):
            return BtpFrame(GATT, 0, 0, b"\x02")
        return super().request(**kwargs)


class DoctorProfileTests(unittest.TestCase):
    def test_previous_pending_registration_stops_before_populating_or_resetting(self) -> None:
        for service in (PROFILE.service_uuid, "180f"):
            with self.subTest(service=service):
                session = PendingServiceSession()
                session.pending = True
                session.gatt.values[35] = GattAttributeValue(0, uuid_to_le_bytes(service))
                state = GattProvisioning()
                with self.assertRaisesRegex(ProfileError, "ADD_SERVICE.*pending"):
                    NrfDoctor(session, provisioning=state).run(PROFILE)
                self.assertEqual(session.mutations, [GATT_ADD_SERVICE])
                self.assertFalse(state.exclusive)
                self.assertTrue(state.service_added)

    def test_unverified_add_never_authorizes_start_or_reset(self) -> None:
        for failure in (GATT_ADD_SERVICE, GATT_GET_ATTRIBUTES):
            with self.subTest(failure=failure):
                session = PendingServiceSession()
                session.fail = failure
                state = GattProvisioning()
                with self.assertRaises((BtpCommandError, ProfileError)):
                    NrfDoctor(session, provisioning=state).run(PROFILE)
                self.assertEqual(session.mutations, [GATT_ADD_SERVICE])
                self.assertFalse(state.service_added and state.exclusive)

    def test_standalone_failure_retires_only_its_own_draft_and_allows_retry(self) -> None:
        session = PendingServiceSession()
        session.gatt.rows = [GattAttribute(35, 1, "2800")]
        session.fail = GATT_ADD_CHARACTERISTIC
        with self.assertRaisesRegex(BtpStatusError, "add characteristic"):
            NrfDoctor(session).run(PROFILE)
        self.assertEqual(
            session.mutations,
            [
                GATT_ADD_SERVICE,
                GATT_ADD_CHARACTERISTIC,
                GATT_START_SERVER,
                GATT_REMOVE_HANDLE_FROM_DB,
            ],
        )
        self.assertFalse(session.pending or session.gatt.attached)
        session.fail = None
        session.gatt = FakeGatt(PROFILE)
        self.assertEqual(NrfDoctor(session).run(PROFILE).role_handles["read-write"], 37)

    def test_interrupt_preserves_other_services_and_propagates_after_local_cleanup(self) -> None:
        session = PendingServiceSession()
        retained = GattAttribute(1, 1, "2800")
        session.gatt.values[1] = GattAttributeValue(0, uuid_to_le_bytes("180f"))
        session.gatt.rows = session.gatt.rows[:1]
        visible = session.gatt.get_attributes
        session.gatt.get_attributes = Mock(side_effect=lambda: (retained, *visible()))
        doctor = NrfDoctor(session)
        interrupt = KeyboardInterrupt()
        doctor._gatt.add_characteristic = Mock(side_effect=interrupt)
        with self.assertRaises(KeyboardInterrupt) as caught:
            doctor.run(PROFILE)
        self.assertIs(caught.exception, interrupt)
        self.assertEqual(session.gatt.get_attributes(), (retained,))
        self.assertEqual(
            session.mutations, [GATT_ADD_SERVICE, GATT_START_SERVER, GATT_REMOVE_HANDLE_FROM_DB]
        )

    def test_changed_inventory_blocks_cleanup_and_keeps_both_errors(self) -> None:
        session = PendingServiceSession()
        session.fail = GATT_ADD_CHARACTERISTIC
        session.gatt.get_attributes = Mock(side_effect=[(), (), tuple(session.gatt.rows)])
        with self.assertRaises(ExceptionGroup) as caught:
            NrfDoctor(session).run(PROFILE)
        primary, cleanup = caught.exception.exceptions
        self.assertIsInstance(primary, BtpStatusError)
        self.assertIsInstance(cleanup, ProfileError)
        self.assertEqual(session.mutations, [GATT_ADD_SERVICE, GATT_ADD_CHARACTERISTIC])

    def test_unexpected_service_after_start_blocks_targeted_and_fixture_cleanup(self) -> None:
        for standalone in (True, False):
            with self.subTest(standalone=standalone):
                session = PendingServiceSession()
                session.gatt.values[35] = GattAttributeValue(0, uuid_to_le_bytes("180f"))
                if standalone:
                    session.fail = GATT_ADD_CHARACTERISTIC
                    with self.assertRaises(ExceptionGroup) as caught:
                        NrfDoctor(session).run(PROFILE)
                    self.assertIsInstance(caught.exception.exceptions[1], ProfileError)
                else:
                    state = GattProvisioning()
                    with self.assertRaisesRegex(ProfileError, "primary service"):
                        NrfDoctor(session, provisioning=state).run(PROFILE)
                    self.assertFalse(state.exclusive)
                self.assertTrue(session.gatt.attached)
                self.assertNotIn(GATT_REMOVE_HANDLE_FROM_DB, session.mutations)
                self.assertNotIn(GATT_RESET_SERVER, session.mutations)

    def test_fixture_retains_its_existing_rollback_on_population_failure(self) -> None:
        session = PendingServiceSession()
        session.fail = GATT_ADD_CHARACTERISTIC
        state = GattProvisioning()
        with self.assertRaises(BtpStatusError):
            NrfDoctor(session, provisioning=state).run(PROFILE)
        self.assertTrue(state.exclusive and state.service_added)
        self.assertEqual(session.mutations, [GATT_ADD_SERVICE, GATT_ADD_CHARACTERISTIC])

    def test_start_failure_is_never_retried_as_cleanup(self) -> None:
        session = PendingServiceSession()
        session.fail = GATT_START_SERVER
        with self.assertRaisesRegex(BtpStatusError, "start server"):
            NrfDoctor(session).run(PROFILE)
        self.assertEqual(session.mutations.count(GATT_START_SERVER), 1)
        self.assertNotIn(GATT_REMOVE_HANDLE_FROM_DB, session.mutations)

    def test_doctor_registers_services_and_provisions_profile(self) -> None:
        session = FakeDoctorSession()
        result = NrfDoctor(session).run(PROFILE)
        self.assertEqual(result.profile_id, PROFILE.profile_id)
        self.assertEqual(
            set(result.role_handles),
            {"read-write", "updates", "indications", "read-only", "write-only"},
        )
        self.assertEqual(result.supported_services, 6)

    def test_service_registration_or_reprobe_failure_blocks_provision(self) -> None:
        for failure in ("register", "reprobe"):
            with self.subTest(failure=failure):
                doctor = NrfDoctor(FakeDoctorSession())
                error = BtpCommandError(f"failed {failure}")
                if failure == "register":
                    doctor._core.register_service = Mock(side_effect=error)
                else:
                    doctor._core.read_supported_commands = Mock(
                        side_effect=[BtpStatusError("service probe", 0x02), error]
                    )
                with (
                    patch("host.nrftest_fixture.doctor.provision") as provision,
                    self.assertRaises(BtpCommandError) as caught,
                ):
                    doctor.run(PROFILE)
                self.assertIs(caught.exception, error)
                provision.assert_not_called()

    def test_doctor_rejects_firmware_without_gatt(self) -> None:
        with self.assertRaisesRegex(BtpCommandError, "lacks required GAP/GATT"):
            session = FakeDoctorSession(1 << GAP)
            NrfDoctor(session).run(PROFILE)
        self.assertEqual(len(session.requests), 1)
        self.assertEqual(session.registered, set())
