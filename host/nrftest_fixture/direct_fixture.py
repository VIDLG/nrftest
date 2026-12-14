"""Long-lived direct BTP nRF fixture lifecycle for explicit RF lanes."""

from __future__ import annotations

import math
import time
from builtins import BaseExceptionGroup, ExceptionGroup
from collections.abc import Callable, Sequence
from contextlib import ExitStack, suppress
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any, Self

from .btp_commands import GAP, BtpCommandError
from .btp_protocol import MAX_QUEUED_EVENTS, BtpFrame, BtpSessionError
from .btp_session import BtpSession
from .btp_transport import FramedTransport
from .doctor import DoctorResult, NrfDoctor
from .gap_commands import (
    AD_COMPLETE_LOCAL_NAME,
    AD_FLAGS,
    AD_MANUFACTURER_SPECIFIC,
    AD_SERVICE_DATA_UUID128,
    AD_SERVICE_UUID128,
    CONTROLLER_INFO,
    GAP_DEVICE_CONNECTED,
    GAP_DEVICE_DISCONNECTED,
    GapCommands,
)
from .gatt_commands import (
    GattCommands,
    uuid_to_le_bytes,
)
from .profile import GattProvisioning, load_profile
from .resource_lease import DeviceLease, ResourceLeaseError, port_lease
from .serial_transport import LeasedTransport, SerialByteTransport, deadline_remaining, open_serial

if TYPE_CHECKING:
    from .btp_commands import AdvertisingState
    from .fault_control import ArmedHold, Decision, Operation, Phase, Status
    from .fixture_session import FixtureSession


COORDINATION_POLL_INTERVAL = 0.05
# How long a controller-issued disconnect may take to be reported as the link's end. It is
# this command's own budget, not a scene's: LL supervision for a phone is well inside it, and
# a link that is genuinely still up must be named instead of waited on forever.
PEER_DROP_CONFIRM_SECONDS = 15.0


def _service_data_ad(uuid_text: str) -> tuple[bytes, int]:
    """One service-data section's wire bytes and AD type, from the profile's declared form.

    A four-hex-digit UUID advertises in the 16-bit form (type 0x16); anything longer in the
    128-bit form (type 0x21). The payload is appended by the caller.
    """
    wire = uuid_to_le_bytes(uuid_text)
    return (wire, 0x16 if len(wire) == 2 else AD_SERVICE_DATA_UUID128)


# Zephyr tests/bluetooth/tester/src/btp/btp_gap.h defines this setting as bit 10.
# btp_gap.c clears it only after stop succeeds and returns it in controller_info.
_GAP_SETTING_ADVERTISING = 1 << 10


class FixtureConstructionError(BaseExceptionGroup):
    """Construction failed and local resource closure is uncertain.

    The initial group's ``exceptions[0]`` is the original construction failure;
    subsequent members are independent cleanup failures in unwind order. This is an ExceptionGroup
    when all members are Exceptions, otherwise an interruption-bearing group.
    Clean construction rejection never raises this marker.
    """

    def __new__(cls, message: str, exceptions: Sequence[BaseException]) -> Self:
        target = cls
        if cls is FixtureConstructionError and all(
            isinstance(error, Exception) for error in exceptions
        ):
            target = _FixtureConstructionExceptionGroup
        return super().__new__(target, message, exceptions)

    def derive(self, exceptions: Sequence[BaseException]) -> FixtureConstructionError:
        return FixtureConstructionError(self.message, exceptions)


class _FixtureConstructionExceptionGroup(FixtureConstructionError, ExceptionGroup):
    pass


class AdvertisingStateUnverified(RuntimeError):
    """Advertising inactivity cannot be proved by the available BTP readback."""


def require_resume_adoption_allowed(peer_present: bool, *, expect_adoption: bool) -> None:
    """Refuse an adopted peer at resume unless the scene declared adoption expected.

    Kept as one decision rather than a condition inside a wire sequence: the default stays
    strict, and only a scene whose own claim is "connect when the peer appears" asks for the
    other answer.
    """
    if peer_present and not expect_adoption:
        raise RuntimeError("advertising resume adopted a peer")


@dataclass(frozen=True)
class AdvertisingCloseReceipt:
    """BTP inactive readback and local scope closure, not an over-the-air verdict.

    A borrowed lease remains caller-owned. No receipt is returned if any wire,
    validation or resource-close step fails; unsupported readback is a gap.
    """

    session_id: str
    resource_identity: str
    boot_nonce: str
    supported_settings: int
    current_settings: int
    proof_method: str = "btp-gap-controller-info-advertising-bit-clear"
    advertising_inactive: bool = True
    resources_closed: bool = True


class DirectFixture:
    def __init__(
        self,
        port: str,
        profile_path: Path,
        *,
        lease: DeviceLease | None = None,
        fixture_session: FixtureSession | None = None,
    ) -> None:
        if (
            fixture_session is not None
            and profile_path.resolve() != fixture_session.profile_path.resolve()
        ):
            raise ValueError("direct fixture profile does not match session snapshot")
        self._port = port
        self._fixture_session = fixture_session
        self._preserve_gatt = fixture_session is not None
        self._provisioning = GattProvisioning()
        self._mutation_allowed = False
        self._advertising_state = None
        self._close_errors: list[BaseException] | None = None
        self._attested_owner: tuple[FixtureSession, BtpSession, DeviceLease, bytes] | None = None
        construction_cleanup: list[BaseException] = []
        self._close_errors = construction_cleanup
        resources = ExitStack()
        try:
            try:
                self._lease = resources.enter_context(
                    port_lease(port, purpose="nrftest direct BTP fixture", lease=lease)
                )
            except BaseExceptionGroup as error:
                # The USB recheck can fail before ExitStack owns the lease scope.
                raise FixtureConstructionError(error.message, error.exceptions) from None
            if fixture_session is not None:
                if fixture_session.port != port:
                    raise ResourceLeaseError("direct fixture port does not match session request")
                if fixture_session.resource_identity != self._lease.identity:
                    raise ResourceLeaseError(
                        "direct fixture resource identity does not match session request"
                    )
            require = resources.enter_context(self._lease.transport())
            self._verify_port = self._lease.pin_port(port)
            require()
            self._serial = open_serial(port)
            resources.callback(self._close_resource, self._serial.close)
            self._verify_port()
            self._transport = LeasedTransport(self._serial, require)
            self._transport.close_errors = construction_cleanup
            self._session = BtpSession(FramedTransport(self._transport))
            resources.callback(self._close_resource, self._session.close)
            self._gap = GapCommands(self._session)
            self._gatt = GattCommands(self._session)
            self._profile = load_profile(profile_path)
            self._start_attempted = False
            self._started = False
            self._stopping = False
            self._stop_requested = False
            self._role_handles: dict[str, int] | None = None
            self._connected_peers: set[tuple[str, int]] = set()
            self._resources = resources
            self._transport.close_errors = None
            self._close_errors = None
        except BaseException as primary:
            self._close_errors = construction_cleanup
            transport = getattr(self, "_transport", None)
            if transport is not None:
                transport.close_errors = construction_cleanup
            # Close with no active construction error: lease release must not
            # replace it or hide an independent failure in exception notes.
            try:
                resources.close()
            except BaseException as cleanup:  # noqa: BLE001 - report lease unwind independently
                cleanup.add_note("direct fixture construction: lease scope release")
                construction_cleanup.append(cleanup)
            if construction_cleanup:
                raise FixtureConstructionError(
                    "direct fixture construction and cleanup failed",
                    [primary, *construction_cleanup],
                ) from None
            raise

    @classmethod
    def doctor(cls, port: str, profile_path: Path) -> DoctorResult:
        """Run the profile check on a guarded session without starting advertising."""
        fixture = cls(port, profile_path)
        try:
            result = NrfDoctor(fixture._session).run(fixture._profile)
            fixture._verify_port()
            fixture._transport.require()
        except BaseException as primary:
            errors = [primary]
            fixture._release_resources(errors)
            if len(errors) > 1:
                raise BaseExceptionGroup("fixture doctor and cleanup failed", errors) from None
            raise
        fixture.close_resources()
        return result

    def require_active_session(self, plan: FixtureSession) -> None:
        """Require this started session and its live lease without fixture I/O.

        This is a synchronous local/lease guard, not a new image attestation or
        an RF liveness observation. Receipt verification remains caller-owned.
        """

        def require_local_state() -> None:
            if self._fixture_session != plan:
                raise ResourceLeaseError("direct fixture session does not match request")
            if self._port != plan.port:
                raise ResourceLeaseError("direct fixture port does not match request")
            if (
                not self._started
                or self._stopping
                or self._stop_requested
                or not self._mutation_allowed
                or self._session.closed
            ):
                raise RuntimeError("direct fixture session is not active")
            if self._lease.identity != plan.resource_identity:
                raise ResourceLeaseError("direct fixture resource identity does not match request")

        require_local_state()
        self._transport.require()
        require_local_state()

    def local_address(self) -> str:
        """This peripheral's own BLE address, as its controller reports it.

        A static-random address is the identity a passive sniffer follows into the connection,
        so it is read back from the controller instead of assumed from a port or a profile. The
        read is bounded, issues no state change, and works while advertising or connected.
        """
        if not self._started or self._stopping or self._stop_requested:
            raise RuntimeError("direct fixture session is not active")
        info = self._gap.read_controller_info()
        if len(info) != CONTROLLER_INFO.size:
            raise BtpCommandError("GAP controller-info response has the wrong length")
        address = CONTROLLER_INFO.unpack(info)[0]
        # BTP carries the address little-endian; display order is most significant byte first.
        return ":".join(f"{byte:02X}" for byte in reversed(address))

    def start(
        self,
        deadline: float | None = None,
        *,
        before_mutations: Callable[[], None] = lambda: None,
    ) -> dict[str, int]:
        """Start once, optionally sharing a finite absolute monotonic I/O deadline.

        An explicit deadline is validated before startup I/O and bounds every BTP
        read/write, including fragments. Hooks and local work are not preempted;
        late completion fails without sending subsequent mutations. With a deadline,
        failure only closes local resources. Ordinary startup retains the existing
        rollback rules for exclusive GATT state created by this attempt.
        """
        if self._start_attempted or self._stopping or self._stop_requested:
            raise RuntimeError("direct fixture start already attempted or stopped")
        self._start_attempted = True
        release_errors: list[BaseException] = []
        self._close_errors = release_errors
        self._transport.close_errors = release_errors
        try:
            port = None
            if deadline is not None:
                if (
                    isinstance(deadline, bool)
                    or not isinstance(deadline, (int, float))
                    or not math.isfinite(deadline)
                ):
                    raise ValueError("direct fixture startup deadline must be finite, not bool")
                deadline_remaining(deadline, "direct fixture startup")
                self._transport.io_deadline = deadline
                self._transport.deadline_operation = "direct fixture startup"
                if isinstance(self._serial, SerialByteTransport):
                    port = self._serial._port
                    previous_write_timeout = port.write_timeout
            handles = self._start(deadline=deadline, before_mutations=before_mutations)
            if port is not None:
                port.write_timeout = previous_write_timeout
            if deadline is not None:
                deadline_remaining(deadline, "direct fixture startup")
        except BaseException as primary:
            if deadline is None:
                self._stop_and_release(release_errors)
            else:
                self._release_resources(release_errors)
            if release_errors:
                raise BaseExceptionGroup(
                    "direct fixture startup failed", [primary, *release_errors]
                ) from None
            raise
        self._transport.io_deadline = None
        self._transport.deadline_operation = "passive advertising close"
        self._transport.close_errors = None
        self._close_errors = None
        return handles

    def _start(
        self,
        *,
        deadline: float | None = None,
        before_mutations: Callable[[], None],
    ) -> dict[str, int]:
        self._transport.require()
        if self._fixture_session is not None:
            from .fixture_session import attest_session

            attest_session(
                self._fixture_session,
                self._session,
                lease=self._lease,
                port=self._port,
                verify_port=self._verify_port,
            )
        # Hold/no-peer hooks need registered BTP handlers before provisioning.
        doctor = NrfDoctor(self._session, provisioning=self._provisioning)
        doctor.ensure_services()
        if self._fixture_session is not None:
            from .fault_control import FaultController

            limits = FaultController(self._session, self._fixture_session.session_id).require_idle()
            if limits.peer_present:
                raise RuntimeError("fixture startup refuses an unowned connected peer")
            self._attested_owner = (
                self._fixture_session,
                self._session,
                self._lease,
                limits.boot_nonce,
            )
        before_mutations()
        self._verify_port()
        if deadline is not None:
            deadline_remaining(deadline, "direct fixture startup")
        self._mutation_allowed = True
        # On a fresh boot STOP may report that advertising was already off.
        with suppress(BtpCommandError):
            self._gap.stop_advertising()
        # NrfDoctor either reuses and reinitializes this exact profile or fails
        # closed before advertising; it must not depend on optional reset-server.
        result = doctor.run(self._profile)
        self._role_handles = result.role_handles
        for operation in (
            lambda: self._gap.stop_advertising(),
            lambda: self._gap.set_powered(True),
            lambda: self._gap.set_connectable(True),
            lambda: self._gap.set_discoverable(True),
        ):
            # Resident firmware may reject a no-op state transition.
            with suppress(BtpCommandError):
                operation()
        # Cold GAP registration resets the policy, but STOP on a warm image only
        # disarms it. Apply and verify even one-shot after provisioning.
        if self._fixture_session is not None:
            self.advertising_state()
        self._start_advertising()
        self._started = True
        return result.role_handles

    def _start_advertising(self) -> None:
        advertising_data = {
            AD_FLAGS: b"\x06",
            AD_SERVICE_UUID128: uuid_to_le_bytes(self._profile.service_uuid),
        }
        if self._profile.manufacturer_data is not None:
            company_id, payload = self._profile.manufacturer_data
            # AD type 0xFF carries the company identifier little-endian, then the vendor payload.
            advertising_data[AD_MANUFACTURER_SPECIFIC] = company_id.to_bytes(2, "little") + payload
        # The scan response carries what does not fit beside the service UUID and the
        # manufacturer section: the complete local name, and the service-data section when the
        # profile declares one. A legacy advertisement has 31 bytes per PDU, and the controller
        # refuses an oversized one — so the sum is checked here where the profile is still the
        # thing that can be corrected.
        scan_response = {AD_COMPLETE_LOCAL_NAME: self._profile.local_name.encode("utf-8")}
        if self._profile.service_data is not None:
            service_uuid, payload = self._profile.service_data
            wire, ad_type = _service_data_ad(service_uuid)
            scan_response[ad_type] = wire + payload
        for name, fields in (
            ("advertising", advertising_data),
            ("scan response", scan_response),
        ):
            size = sum(2 + len(value) for value in fields.values())
            if size > 31:
                raise RuntimeError(f"{name} exceeds the legacy 31-byte AD budget: {size} bytes")
        self._gap.start_advertising(advertising_data, scan_response)

    def _restart_advertising(self) -> None:
        with suppress(BtpCommandError, BtpSessionError, EOFError, TimeoutError):
            self._gap.stop_advertising()
        self._start_advertising()

    def advertising_state(self) -> AdvertisingState:
        """Apply the session's advertising policy and read back its resume counters.

        The vendor command is idempotent (it sets the same policy it is asked for), so a
        test can call this after a connection cycle to see whether the image actually
        resumed advertising, instead of inferring it from a scan.
        """
        if self._fixture_session is None:
            raise RuntimeError("advertising state requires an attested fixture session")
        from .btp_commands import VendorCommands

        self._advertising_state = VendorCommands(self._session).set_advertising_policy(
            self._fixture_session.advertising_policy
        )
        return self._advertising_state

    def drain_events(
        self, *, limit: int = 64, record: list[tuple[int, bytes]] | None = None
    ) -> int:
        """Consume queued tester events through this owner's own observer.

        An in-process host is the only reader of this session, so it must pump the queue
        itself or GAP connect/disconnect events stay unread and a later passive close
        correctly refuses to run. This reads no state and issues no command.
        """
        if not self._started or self._stopping or self._stop_requested:
            raise RuntimeError("direct fixture session is not active")
        seen = 0
        for _ in range(limit):
            # The queue only holds frames some request already read; an idle owner must also
            # read the wire, exactly as the long-running fixture loop does.
            event = self._session.pop_event() or self._session.poll_event(0.01)
            if event is None:
                break
            if record is not None and event.service == 1:
                # Diagnostic only: the raw GAP frames this owner read and routed.
                record.append((event.opcode, event.payload))
            self._observe_gap_event(event)
            seen += 1
        return seen

    def _drain_peer_state(self) -> None:
        # A bounded diagnostic pump can leave an unread disconnect behind. A peer
        # decision needs an empty queue or an explicit failure under continuous load.
        if self.drain_events(limit=MAX_QUEUED_EVENTS + 1) > MAX_QUEUED_EVENTS:
            raise BtpSessionError("cannot establish GAP peer state: event backlog")

    def observed_peers(self) -> frozenset[tuple[str, int]]:
        """Peers this owner has seen connect and not yet seen disconnect (read-only)."""
        return frozenset(self._connected_peers)

    def settle_no_peer(self, *, deadline: float) -> None:
        """Pump this owner's queue until the queue and the controller agree: no peer.

        A client connects and disconnects without the fixture ever being asked anything,
        so a scenario that ran through another stack leaves **both** GAP events in this
        queue. `observed_peers()` cannot see that: it only knows peers whose events were
        already drained, so it reads empty and a caller that waits only "while a peer is
        observed" skips the wait entirely and hands a non-empty queue to the one-shot
        passive close, which refuses it.

        Draining first, then checking, is therefore the only order that can conclude
        anything. Every caller that closes after a scenario goes through here, so the
        close policy exists once instead of once per runner.
        """
        with self._session.budget(deadline):
            while True:
                self._drain_peer_state()
                present = self.peer_present(deadline=deadline)
                self._drain_peer_state()
                if not self._connected_peers and not present:
                    return
                if deadline_remaining(deadline, "peer wait") <= 5:
                    raise RuntimeError(
                        "peer never disconnected before the close budget: "
                        f"observed={sorted(self._connected_peers)}"
                    )
                time.sleep(0.2)

    def drop_peer(self, *, deadline: float | None = None) -> bytes:
        """End the link from the peer side and wait until the tester agrees it is gone.

        This is the peripheral dropping its own link, so the central sees a *remote* end
        rather than a command it issued. The address is never cached here: it is the fault
        engine's live `peer` when that engine holds a channel, and otherwise the tester's
        own GAP connection event — the same seven wire bytes, read from this owner's queue.

        A second connection is why the fallback exists: the engine's live peer is an ATT
        channel, and a central that has connected but whose channel the engine has not
        adopted leaves it null while the link is genuinely up. A drop that refuses there
        would report a missing peer the tester itself just watched connect.
        """
        from .fault_control import FaultController

        with self._session.budget(deadline):
            self._require_mutation_handles("peer drop")
            if self._fixture_session is None:
                raise RuntimeError("peer drop requires an attested fixture session")
            fault = FaultController(self._session, self._fixture_session.session_id)
            timeout = (
                1.0 if deadline is None else min(1.0, deadline_remaining(deadline, "peer drop"))
            )
            limits = self._require_idle_drained(fault, timeout=timeout)
            self._drain_peer_state()
            fallback = not limits.peer_present
            peer = limits.peer if not fallback else self._single_observed_peer()
            if self._connected_peers and self._single_observed_peer() != peer:
                raise RuntimeError("GAP and ATT identify different peers")
            self._gap.disconnect(peer[1:][::-1].hex(), peer[0])
            # A disconnect is accepted by the controller and settles on its own schedule, so the
            # wait for the end is bounded by this command's own budget and never by the caller
            # being patient. A caller that gave no budget still gets a reported end or a named
            # refusal instead of a scene that hangs until an unrelated timeout fires.
            settle_by = time.monotonic() + PEER_DROP_CONFIRM_SECONDS
            if deadline is not None:
                settle_by = min(settle_by, deadline)
            while True:
                present = self._require_idle_drained(fault, timeout=timeout).peer_present
                self._drain_peer_state()
                if not self._connected_peers and not present and time.monotonic() < settle_by:
                    return peer
                if time.monotonic() >= settle_by:
                    raise TimeoutError(
                        "the controller never confirmed the peer drop: "
                        f"peer_present={present} "
                        f"observed={sorted(self._connected_peers)} "
                        f"source={'observed' if fallback else 'fault-engine'}"
                    )
                time.sleep(COORDINATION_POLL_INTERVAL)

    def _single_observed_peer(self) -> bytes:
        """The one peer this owner's own GAP events still hold, as seven wire bytes.

        Draining first is what makes the answer current: a connection this owner has not
        read yet is still in its queue, and a queue that is only *known* empty proves
        nothing. One connection at a time is the fixture's own limit, so more than one
        observed peer is a state this command cannot answer for.
        """
        observed = sorted(self._connected_peers)
        if not observed:
            raise RuntimeError("peer drop requires a connected peer")
        if len(observed) > 1:
            raise RuntimeError(f"peer drop requires one connected peer: {len(observed)} observed")
        address, address_type = observed[0]
        return bytes([address_type]) + bytes.fromhex(address)[::-1]

    def peer_present(self, *, deadline: float | None = None) -> bool:
        """Read-only controller fact: does the tester report a connected peer?

        A host that must let a central finish its own disconnect needs this fact before
        the one-shot passive close, which refuses to run while a peer is connected. This
        reads the controller only; it never disconnects, resets or adopts anything.
        """
        with self._session.budget(deadline):
            if (
                not self._started
                or self._stopping
                or self._stop_requested
                or not self._mutation_allowed
            ):
                raise RuntimeError("direct fixture session is not active")
            if self._fixture_session is None:
                raise RuntimeError("peer presence requires an attested fixture session")
            from .fault_control import FaultController

            timeout = (
                1.0 if deadline is None else min(1.0, deadline_remaining(deadline, "peer read"))
            )
            return (
                FaultController(self._session, self._fixture_session.session_id)
                .require_idle(timeout=timeout)
                .peer_present
            )

    def prepare_next_cycle(self, *, deadline: float) -> None:
        """Make this peer ready for another scene cycle: prove the link is gone, then advertise.

        A repeated scene must not assume either half. Proving absence without draining first reads
        a stale event queue, and `resume_advertising` refuses a peer that is still connected; doing
        the two in this order is the only sequence that can conclude anything.
        """
        self.settle_no_peer(deadline=deadline)
        self.resume_advertising(deadline=deadline)

    def _require_idle_drained(self, fault: Any, *, timeout: float) -> Any:
        """Wait for transient BTP event TX (`EngineFlags.BUSY`) to drain; fail closed on quarantine.

        When a peer immediately adopts a resumed advertisement (as in `auto-connect`), Zephyr's
        BTP tester increments `fault_tx_frames_pending` while `GAP_EV_DEVICE_CONNECTED` is still
        being transmitted over UART, causing `bt_att_fault_busy()` to report `EngineFlags.BUSY`
        for ~1-5 ms. `EngineFlags.QUARANTINED` is permanent and always fails closed immediately.
        """
        from .fault_control import EngineFlags, FaultWireError

        deadline = time.monotonic() + timeout
        while True:
            remaining = min(timeout, deadline - time.monotonic())
            if remaining <= 0:
                raise FaultWireError("fault engine busy/quarantined; foreign resources remain")
            limits = fault.get_limits(timeout=remaining)
            if not limits.engine_flags:
                return limits
            if (
                limits.engine_flags & EngineFlags.QUARANTINED
                or limits.engine_flags != EngineFlags.BUSY
                or time.monotonic() >= deadline
            ):
                raise FaultWireError("fault engine busy/quarantined; foreign resources remain")
            self.drain_events()
            time.sleep(0.01)

    def resume_advertising(
        self, *, expect_adoption: bool = False, deadline: float | None = None
    ) -> None:
        """Make the peer discoverable again after a link it ended.

        The firmware stops connectable advertising when a link is established and does not
        restart it by itself, so a host that wants a *second* cycle must ask. This is one
        GAP advertising write plus the controller's own readback: no connection, reset,
        flash, retry or fault state is issued, and an unsupported readback is an explicit
        evidence gap rather than a pass.

        A peer that adopts the resumed advertisement inside the readback is normally a
        contradiction — except in the scene that states it: `auto-connect` exists to prove a
        standing "connect when the peer appears" request, so an immediate adoption is its
        expected answer, and refusing it made the scene a race against the App's own retry
        timer (measured on 2026-11-26: the same scene passed, then failed with
        "advertising resume adopted a peer" on the next sequence run). The scene, not the
        fixture, decides which answer it expects.
        """
        from .fault_control import FaultController

        with self._session.budget(deadline):
            self._require_mutation_handles("advertising resume")
            if self._fixture_session is None:
                raise RuntimeError("advertising resume requires an attested fixture session")
            timeout = (
                1.0
                if deadline is None
                else min(1.0, deadline_remaining(deadline, "advertising resume"))
            )
            fault = FaultController(self._session, self._fixture_session.session_id)
            if self._require_idle_drained(fault, timeout=timeout).peer_present:
                raise RuntimeError("advertising resume refuses a connected peer")
            self._drain_peer_state()
            if self._connected_peers:
                raise RuntimeError("advertising resume refuses a connected GAP peer")
            self._restart_advertising()
            info = self._gap.read_controller_info()
            if len(info) != CONTROLLER_INFO.size:
                raise BtpCommandError("GAP controller-info response has the wrong length")
            _, supported, current, _, _, _ = CONTROLLER_INFO.unpack(info)
            adopted = self._require_idle_drained(fault, timeout=timeout).peer_present
            self._drain_peer_state()
            adopted = adopted or bool(self._connected_peers)
            require_resume_adoption_allowed(adopted, expect_adoption=expect_adoption)
            if adopted:
                # A link *is* the proof: the controller stops connectable advertising when one is
                # established, so the advertising bit is clear **because** the peer adopted the
                # resumed advertisement. Requiring the bit here as well contradicted the scene
                # that asked for adoption (measured 2026-11-26: `auto-connect` failed with
                # "BTP controller is not advertising after resume" on the run right after the
                # adoption refusal itself was fixed).
                return
            if not supported & _GAP_SETTING_ADVERTISING:
                raise AdvertisingStateUnverified(
                    "advertising resume evidence gap: ADVERTISING setting unsupported"
                )
            if not current & _GAP_SETTING_ADVERTISING:
                raise RuntimeError("BTP controller is not advertising after resume")

    def withdraw_advertising(self, *, deadline: float | None = None) -> None:
        """Make the peer undiscoverable while this attested session stays live.

        The mirror of `resume_advertising`, and the fixture half of a connect-failure scene:
        a central that already holds an advertisement from a previous scan must be given a
        peer that no longer answers, not a peer that was merely never seen. One GAP
        advertising stop plus the controller's own readback, so the absence is a fixture fact
        rather than an inference from a failed connect.

        A connected peer is refused: its advertising was already stopped by the link, so the
        readback would prove nothing about the central's next attempt. An unsupported
        readback is an explicit evidence gap, never a pass.
        """
        from .fault_control import FaultController

        with self._session.budget(deadline):
            self._require_mutation_handles("advertising withdrawal")
            if self._fixture_session is None:
                raise RuntimeError("advertising withdrawal requires an attested fixture session")
            timeout = (
                1.0
                if deadline is None
                else min(1.0, deadline_remaining(deadline, "advertising withdrawal"))
            )
            fault = FaultController(self._session, self._fixture_session.session_id)
            if self._require_idle_drained(fault, timeout=timeout).peer_present:
                raise RuntimeError("advertising withdrawal refuses a connected peer")
            self._drain_peer_state()
            if self._connected_peers:
                raise RuntimeError("advertising withdrawal refuses a connected GAP peer")
            self._gap.stop_advertising()
            info = self._gap.read_controller_info()
            if len(info) != CONTROLLER_INFO.size:
                raise BtpCommandError("GAP controller-info response has the wrong length")
            _, supported, current, _, _, _ = CONTROLLER_INFO.unpack(info)
            adopted = self._require_idle_drained(fault, timeout=timeout).peer_present
            self._drain_peer_state()
            if adopted or self._connected_peers:
                raise RuntimeError("advertising withdrawal adopted a peer")
            if not supported & _GAP_SETTING_ADVERTISING:
                raise AdvertisingStateUnverified(
                    "advertising withdrawal evidence gap: ADVERTISING setting unsupported"
                )
            if current & _GAP_SETTING_ADVERTISING:
                raise RuntimeError("BTP controller is still advertising after withdrawal")

    def arm_read_hold(self, role: str, *, deadline: float | None = None) -> ArmedHold:
        """ARM one remote read on `role` and return the ticket this fixture now holds."""
        from .fault_control import Operation

        return self.arm_hold(Operation.READ, role, deadline=deadline)

    def arm_write_hold(
        self, role: str, requested: bytes, *, deadline: float | None = None
    ) -> ArmedHold:
        """ARM one remote characteristic write on `role` for exactly `requested`.

        The request bytes are part of the binding, not an expectation after the fact: the
        firmware only captures the write that matches them, so a central that writes
        something else keeps its normal path and never becomes a hold.
        """
        from .fault_control import Operation

        return self.arm_hold(Operation.RESPONSE_WRITE, role, requested, deadline=deadline)

    def arm_ccc_hold(
        self,
        role: str,
        requested: bytes,
        *,
        before: bytes | None = None,
        deadline: float | None = None,
    ) -> ArmedHold:
        """ARM one remote CCC write on `role`'s managed descriptor for exactly `requested`.

        A CCC write is addressed by the descriptor, so the handle this binds is the one the
        server's own attribute table gives that role — never the characteristic value.
        `requested` is the exact u16 the central will write, which is also what makes an
        enable distinct from a disable: a no-op can never stand in for the operation a
        scene claims to be holding.

        `before` is the pre-state the caller already proved. The Tester value getter reads
        a managed CCC descriptor's *stored* value, not the state the central enabled, so a
        host that knows the state from the subscription itself states it here — and the
        firmware still re-checks it at capture, so a wrong claim never captures.
        """
        from .fault_control import Operation

        return self.arm_hold(Operation.CCC_WRITE, role, requested, before=before, deadline=deadline)

    def arm_hold(
        self,
        operation: Operation,
        role: str,
        requested: bytes = b"",
        *,
        before: bytes | None = None,
        deadline: float | None = None,
    ) -> ArmedHold:
        """ARM one remote operation and return the ticket this fixture now holds.

        ARM binds the firmware's boot/connection/bearer epochs and the exact live GAP
        peer, so a stale or foreign connection cannot be held and the host cannot mint a
        ticket for one. This method only arms: the request must still be dispatched by the
        central under test, which is why an armed ticket is not an observation.

        `before` is read through this fixture's own GATT server unless the caller already
        proved it. The firmware re-checks the expected before-state at capture and at
        commit, so a stale or invented claim is a hold that never captures.
        """
        from .fault_control import ArmedHold, FaultController, Operation

        with self._session.budget(deadline):
            if type(operation) is not Operation:
                raise TypeError("operation must be a fault_control.Operation")
            handles = self._require_mutation_handles("fault hold")
            if role not in handles:
                raise ValueError(f"direct fixture profile has no {role!r} characteristic handle")
            if not isinstance(requested, bytes):
                raise TypeError("requested must be bytes")
            if operation is not Operation.READ and not requested:
                raise ValueError(f"{operation.name} hold requires the exact request bytes")
            if before is not None and not isinstance(before, bytes):
                raise TypeError("before must be bytes when the caller states it")
            if self._fixture_session is None:
                raise RuntimeError("fault hold requires an attested fixture session")
            target = (
                self.require_ccc_handle(role, deadline=deadline)
                if operation is Operation.CCC_WRITE
                else handles[role]
            )
            timeout = (
                1.0 if deadline is None else min(1.0, deadline_remaining(deadline, "fault hold"))
            )
            fault = FaultController(self._session, self._fixture_session.session_id)
            limits = fault.require_idle(timeout=timeout)
            if not limits.peer_present:
                raise RuntimeError(f"{operation.name} hold requires a connected peer")
            if before is None:
                observed = self._gatt.get_attribute_value(target)
                if observed.att_response != 0:
                    raise RuntimeError(
                        f"fault hold could not read the current value: ATT {observed.att_response}"
                    )
                declared = observed.value
            else:
                declared = before
            if operation is Operation.CCC_WRITE:
                if len(declared) != 2:
                    raise RuntimeError("CCC hold requires the managed u16 descriptor value")
                if len(requested) != 2:
                    raise ValueError("CCC hold request must be the exact u16")
            if operation is not Operation.READ and requested == declared:
                # The firmware would still capture this, but a no-op can never stand in for the
                # enable/disable a caller claims to hold, so refuse it as a caller error.
                raise ValueError(f"{operation.name} hold request is a no-op on the current value")
            ticket = fault.arm_bound(
                operation, target, declared, requested, expected_limits=limits, timeout=timeout
            ).ticket
            return ArmedHold(
                ticket=ticket,
                operation=operation,
                handle=target,
                before=declared,
                requested=requested,
                peer=limits.peer,
            )

    def require_ccc_handle(self, role: str, *, deadline: float | None = None) -> int:
        """Resolve one role's managed CCC descriptor handle from the native inventory.

        A CCC write is addressed by its descriptor, and the only authority for that handle
        is the server's own ordered attribute table: the value entry the role names, then
        the single `0x2902` entry before the next declaration or service boundary. Nothing
        here is taken from a profile layout claim, and an ambiguous table is refused
        instead of resolved by position.
        """
        with self._session.budget(deadline):
            handles = self._require_mutation_handles("CCC hold")
            if role not in handles:
                raise ValueError(f"direct fixture profile has no {role!r} characteristic handle")
            value_handle = handles[role]
            attributes = self._gatt.get_attributes()
            index = next(
                (
                    position
                    for position, item in enumerate(attributes)
                    if item.handle == value_handle
                ),
                None,
            )
            if index is None:
                raise RuntimeError(
                    f"native inventory does not hold the {role!r} value handle 0x{value_handle:04x}"
                )
            following = attributes[index + 1 :]
            end = next(
                (item.handle for item in following if item.uuid in ("2800", "2801", "2803")),
                0x10000,
            )
            descriptors = [item for item in following if item.handle < end and item.uuid == "2902"]
            if len(descriptors) != 1:
                raise RuntimeError(
                    f"{role!r} does not own exactly one CCC descriptor: "
                    f"{[item.handle for item in descriptors]}"
                )
            if descriptors[0].permissions != 3:
                raise RuntimeError(
                    f"{role!r} CCC descriptor is not readable and writable: "
                    f"permissions=0x{descriptors[0].permissions:02x}"
                )
            return descriptors[0].handle

    def hold_phase(self, hold: ArmedHold, *, deadline: float | None = None) -> Phase:
        """Read one armed ticket's phase without waiting for the hold to capture."""
        return self.hold_status(hold, deadline=deadline).phase

    def hold_status(self, hold: ArmedHold, *, deadline: float | None = None) -> Status:
        """Read only this session's exact ticket, including its retained result after link loss."""
        from .fault_control import FaultController

        with self._session.budget(deadline):
            self._require_mutation_handles("fault hold")
            if self._fixture_session is None:
                raise RuntimeError("fault hold requires an attested fixture session")
            timeout = (
                1.0 if deadline is None else min(1.0, deadline_remaining(deadline, "fault hold"))
            )
            fault = FaultController(self._session, self._fixture_session.session_id)
            return fault.status(hold.ticket, timeout=timeout)

    def require_hold_held(self, hold: ArmedHold, *, deadline: float | None = None) -> None:
        """Wait until the peer is holding the armed operation, never inventing one.

        ARMED means the engine is ready and nothing has arrived; HELD is the firmware's
        own statement that the exact remote request is parked inside it. A ticket that
        leaves ARMED in any other direction is reported instead of polled until a timeout.

        The report carries the firmware's own evidence — the request it observed, the
        before-state the arm claimed and the infrastructure error — because a retired
        ticket is otherwise an unanswerable "it did not hold": the three outcomes that
        leave ARMED early (conflicting traffic, a changed precondition, an expired arm)
        are told apart by those fields, not by the scene's own timing.
        """
        from .fault_control import FaultController, Phase

        with self._session.budget(deadline):
            self._require_mutation_handles("fault hold")
            if self._fixture_session is None:
                raise RuntimeError("fault hold requires an attested fixture session")
            fault = FaultController(self._session, self._fixture_session.session_id)
            while True:
                timeout = (
                    1.0
                    if deadline is None
                    else min(1.0, deadline_remaining(deadline, "fault hold"))
                )
                snapshot = fault.status(hold.ticket, timeout=timeout)
                if snapshot.phase is Phase.HELD:
                    return
                if snapshot.phase is not Phase.ARMED:
                    raise RuntimeError(
                        f"armed {hold.operation.name.lower()} left ARMED without a held "
                        f"request: phase={snapshot.phase.name} outcome={snapshot.outcome.name} "
                        f"infrastructure={snapshot.infrastructure_error.name} "
                        f"opcode=0x{snapshot.request_opcode:02x} "
                        f"observed={snapshot.observed.hex()} "
                        f"before={snapshot.before.hex()} "
                        f"expected={hold.requested.hex()} "
                        f"expected_before={hold.before.hex()}"
                    )
                if deadline is not None and time.monotonic() >= deadline:
                    raise TimeoutError(f"{hold.operation.name.lower()} never reached HELD")
                time.sleep(COORDINATION_POLL_INTERVAL)

    def release_hold(
        self,
        hold: ArmedHold,
        decision: Decision,
        *,
        att_error_code: int | None = None,
        deadline: float | None = None,
    ) -> Status:
        """Resolve one held operation with the peer's own decision and wait for retirement.

        COMMIT must produce the normal completion that operation is defined to have: a
        read answered in order, or a write whose callback ran and whose after-snapshot is
        exactly the request. REJECT must produce the firmware's refused receipt: request
        copied, response ordered, no callback, no commit, stored value unchanged. A ticket
        that retires any other way is a failure, not a slow operation. The retired receipt
        is returned so the caller can state what the peer decided instead of inferring it
        from a symptom.
        """
        from .fault_control import (
            RESOLUTION_MAX_MS,
            RETIREMENT_MAX_MS,
            Decision,
            FaultController,
            Operation,
            Phase,
            evidence_draining,
            injected_reject,
            mutation_committed,
            read_completed,
        )

        if deadline is None:
            deadline = time.monotonic() + (RESOLUTION_MAX_MS + RETIREMENT_MAX_MS) / 1000
        with self._session.budget(deadline):
            if type(decision) is not Decision:
                raise TypeError("decision must be a fault_control.Decision")
            self._require_mutation_handles("fault hold")
            if self._fixture_session is None:
                raise RuntimeError("fault hold requires an attested fixture session")
            fault = FaultController(self._session, self._fixture_session.session_id)
            timeout = min(1.0, deadline_remaining(deadline, "fault release"))
            fault.resolve(hold.ticket, decision, att_error_code=att_error_code, timeout=timeout)
            retired: Status | None = None
            while True:
                timeout = min(1.0, deadline_remaining(deadline, "fault release"))
                snapshot = fault.status(hold.ticket, timeout=timeout)
                if retired is not None and replace(snapshot, refs=retired.refs) != retired:
                    raise RuntimeError("retired fault result changed while draining evidence")
                if snapshot.phase is Phase.QUARANTINED:
                    raise RuntimeError(
                        "held operation was quarantined: "
                        f"outcome={snapshot.outcome.name} "
                        f"infrastructure={snapshot.infrastructure_error.name}"
                    )
                if evidence_draining(snapshot):
                    # The retired ticket is immutable. Unrelated Tester TX can
                    # still occupy the final evidence counter between STATUS reads.
                    retired = snapshot
                elif snapshot.phase is Phase.RETIRED:
                    settled = (
                        injected_reject(snapshot)
                        if decision is Decision.REJECT
                        else read_completed(snapshot)
                        if hold.operation is Operation.READ
                        else mutation_committed(snapshot, hold.requested)
                    )
                    if settled:
                        return snapshot
                    wanted = "rejection" if decision is Decision.REJECT else "normal completion"
                    raise RuntimeError(
                        f"held {hold.operation.name.lower()} retired without a {wanted}: "
                        f"winner={snapshot.winner.name} outcome={snapshot.outcome.name} "
                        f"flags=0x{int(snapshot.flags):03x} before={snapshot.before.hex()} "
                        f"after={snapshot.after.hex()} refs={snapshot.refs} "
                        f"infrastructure={snapshot.infrastructure_error.name}"
                    )
                time.sleep(
                    min(COORDINATION_POLL_INTERVAL, deadline_remaining(deadline, "fault release"))
                )

    def _require_mutation_handles(self, operation: str) -> dict[str, int]:
        """This session's role handles, under the same active-session guard as writes."""
        if (
            not self._started
            or self._stopping
            or self._stop_requested
            or not self._mutation_allowed
        ):
            raise RuntimeError(f"direct fixture session is not active for {operation}")
        if self._role_handles is None:
            raise RuntimeError("direct fixture started without role handles")
        return self._role_handles

    def publish_notification(self, value_role: str) -> bytes:
        """Write the profile's notification value once, through this live session.

        The firmware only emits when the peer's CCC is already enabled, so the
        caller must have observed its own successful enable first. The return value
        is the exact payload this fixture applied; it is a fixture-side fact, never
        proof that a central received it.
        """
        handles = self._require_mutation_handles("notification")
        if value_role not in handles:
            raise ValueError(f"direct fixture profile has no {value_role!r} characteristic handle")
        value = self._profile.notification_value
        self._gatt.set_value(handles[value_role], value)
        return value

    def publish_notification_sequence(
        self, value_role: str, count: int, *, gap_seconds: float = 0.04
    ) -> int:
        """Write this profile's notification value `count` times over one live session.

        The firmware fixes one length per characteric value, so every write reuses the
        profile's own payload; what varies is only how many admissions the peer makes.
        A gap keeps the peer's TX queue from being the limiter, so a bounded-consumer
        result is about the central's budget, not about controller buffering.
        """
        if type(count) is not int or not 1 <= count <= 512:
            raise ValueError("notification sequence needs 1..512 values")
        if not math.isfinite(gap_seconds) or gap_seconds < 0:
            raise ValueError("notification sequence gap must be finite and >= 0")
        for _ in range(count):
            self.publish_notification(value_role)
            if gap_seconds:
                time.sleep(gap_seconds)
        return count

    def _observe_gap_event(self, event: BtpFrame) -> None:
        if event.service != 1:
            return
        if event.opcode == GAP_DEVICE_CONNECTED and len(event.payload) >= 7:
            self._connected_peers.add((event.payload[1:7][::-1].hex(), event.payload[0]))
        elif event.opcode == GAP_DEVICE_DISCONNECTED and len(event.payload) >= 7:
            self._connected_peers.discard((event.payload[1:7][::-1].hex(), event.payload[0]))

    def _disconnect_connected_peers(self) -> None:
        """Disconnect peers through this fixture's sole BTP session before exit."""
        # Drain events collected by the main loop and give the dispatcher one
        # final request boundary for a connection event that raced with stop.
        while (event := self._session.pop_event()) is not None:
            self._observe_gap_event(event)
        self._gatt.get_attributes()
        while (event := self._session.pop_event()) is not None:
            self._observe_gap_event(event)

        for address, address_type in tuple(self._connected_peers):
            self._gap.disconnect(address, address_type)

        deadline = time.monotonic() + 5
        while self._connected_peers:
            remaining = deadline_remaining(deadline, "GAP disconnect confirmation")
            event = self._session.pop_event() or self._session.poll_event(min(0.2, remaining))
            if event is not None:
                self._observe_gap_event(event)
        while (event := self._session.pop_event()) is not None:
            self._observe_gap_event(event)
        if self._connected_peers:
            raise RuntimeError("unexpected GAP connection during fixture shutdown")

    def _close_resource(self, close: Callable[[], None]) -> None:
        try:
            close()
        except BaseException as error:
            if self._close_errors is None:
                raise
            error.add_note("direct fixture: owned resource close")
            self._close_errors.append(error)

    def _release_resources(self, errors: list[BaseException]) -> None:
        self._started = False
        self._stopping = True
        self._mutation_allowed = False
        self._close_errors = errors
        self._transport.close_errors = errors
        try:
            self._resources.close()
        except BaseException as error:  # noqa: BLE001 - preserve lease interruption
            error.add_note("direct fixture: lease scope release")
            errors.append(error)

    def close_resources(self) -> None:
        """Retire local resources only, from any state, without any BTP commands.

        Idempotent even after failed startup/close. Independently close session,
        serial and lease scope, preserving all failures (including interruptions).
        Consumes this fixture: later start is refused and legacy stop is a no-op.
        Returns no receipt and makes no claim about advertising or peer state.
        """
        errors: list[BaseException] = []
        self._release_resources(errors)
        if len(errors) == 1:
            raise errors[0]
        if errors:
            raise BaseExceptionGroup("direct fixture resource close failed", errors)

    def stop_advertising_and_close(self, *, deadline: float) -> AdvertisingCloseReceipt:
        """One-shot passive teardown on the same live-attested BTP owner.

        ``deadline`` is a finite absolute monotonic deadline shared by all wire
        I/O (including fragmented reads and serial writes), checks and completion.
        Local resource release is unconditional, even after expiry. OS close
        may outlast the deadline. Late completion never returns a receipt.

        Refuse unknown/busy fault state, boot drift and any peer observation. Send
        STOP_ADVERTISING once, then require exact controller-info readback with
        the supported ADVERTISING bit clear and another idle/no-peer snapshot.
        Unsupported readback raises an explicit evidence gap, never a pass.
        No disconnect, reset, flash, retry or second serial/session is permitted.

        Single failures are re-raised unchanged. Multiple failures form a
        BaseExceptionGroup, primary first, followed by resource-release errors.
        All outcomes consume this fixture: subsequent legacy stop() is a no-op.
        """
        from .fault_control import FaultController

        if self._stopping:
            raise RuntimeError("direct fixture already stopped or closing")
        release_errors: list[BaseException] = []
        self._close_errors = release_errors
        self._transport.close_errors = release_errors
        primary: BaseException | None = None
        receipt: AdvertisingCloseReceipt | None = None
        try:
            if not math.isfinite(deadline):
                raise ValueError("passive advertising close deadline must be finite")
            deadline_remaining(deadline)
            owner = self._attested_owner
            if (
                owner is None
                or self._fixture_session != owner[0]
                or self._session is not owner[1]
                or self._lease is not owner[2]
            ):
                raise RuntimeError("passive close requires the same live-attested session")
            plan, session, _, boot_nonce = owner
            self.require_active_session(plan)
            self._stopping = True
            self._started = False
            self._transport.io_deadline = deadline
            fault = FaultController(session, plan.session_id)

            def require_no_peer() -> None:
                self._transport.require()
                limits = fault.require_idle(timeout=min(1.0, deadline_remaining(deadline)))
                self._transport.require()
                deadline_remaining(deadline)
                if limits.boot_nonce != boot_nonce:
                    raise RuntimeError("passive close refuses changed fixture boot")
                if limits.peer_present or self._connected_peers:
                    raise RuntimeError("passive close refuses a connected peer")
                # A fresh RX snapshot is necessary but not enough if a peer event
                # raced with it. Do not adopt, discard or disconnect that peer.
                for _ in range(256):
                    deadline_remaining(deadline)
                    event = session.pop_event()
                    if event is None:
                        return
                    if event.service == GAP and event.opcode in (
                        GAP_DEVICE_CONNECTED,
                        GAP_DEVICE_DISCONNECTED,
                    ):
                        raise RuntimeError("passive close refuses a GAP peer event")
                raise RuntimeError("passive close cannot establish no-peer: event backlog")

            require_no_peer()
            self._gap.stop_advertising()
            self._transport.require()
            deadline_remaining(deadline)
            info = self._gap.read_controller_info()
            if len(info) != CONTROLLER_INFO.size:
                raise BtpCommandError("GAP controller-info response has the wrong length")
            _, supported, current, _, _, _ = CONTROLLER_INFO.unpack(info)
            require_no_peer()
            if not supported & _GAP_SETTING_ADVERTISING:
                raise AdvertisingStateUnverified(
                    "advertising inactive evidence gap: ADVERTISING setting unsupported"
                )
            if current & _GAP_SETTING_ADVERTISING:
                raise RuntimeError("BTP controller is still advertising after stop")
            receipt = AdvertisingCloseReceipt(
                plan.session_id,
                plan.resource_identity,
                boot_nonce.hex(),
                supported,
                current,
            )
        except BaseException as error:  # noqa: BLE001 - release and re-raise failures
            primary = error
        finally:
            self._release_resources(release_errors)
        errors = ([primary] if primary is not None else []) + release_errors
        if not errors:
            try:
                deadline_remaining(deadline)
            except TimeoutError as error:
                errors.append(error)
        if len(errors) == 1:
            raise errors[0]
        if errors:
            raise BaseExceptionGroup("passive advertising close failed", errors)
        assert receipt is not None
        return receipt

    def stop(self) -> None:
        errors: list[BaseException] = []
        self._stop_and_release(errors)
        if len(errors) == 1:
            raise errors[0]
        if errors:
            raise BaseExceptionGroup("direct fixture stop failed", errors)

    def _stop_and_release(self, errors: list[BaseException]) -> None:
        if self._stopping:
            return
        started = self._started
        self._started = False
        self._stopping = True
        self._transport.close_errors = errors
        try:
            if not self._mutation_allowed or self._session.closed:
                return
            self._transport.require()
            # A failed profile inspection never reached advertising or acquired peers.
            if self._role_handles is not None:
                try:
                    self._disconnect_connected_peers()
                except (BtpCommandError, BtpSessionError, EOFError, TimeoutError) as error:
                    errors.append(error)
                if not self._session.closed:
                    self._gap.stop_advertising()
                if errors or self._session.closed:
                    return
            # A completed sessionless run owns its validated profile. A failed
            # start can only roll back a service this attempt actually added.
            if (
                self._preserve_gatt
                or not self._provisioning.exclusive
                or not (started or self._provisioning.service_added)
            ):
                return
            with suppress(EOFError):
                # A pending ATT indication can leave the resident dynamic GATT server
                # unable to accept the next profile's initial values. Reset only the
                # host-owned dynamic server at teardown; supported firmware may close
                # the BTP transport as part of this reset, which is also safe here.
                self._gatt.reset_server()
        except BaseException as error:  # noqa: BLE001 - finish all local releases
            errors.append(error)
        finally:
            self._release_resources(errors)
