"""Lease-bound Zephyr test service. Never remove a service by handle or toggle its state."""

from __future__ import annotations

import time
from typing import Any

from .btp_commands import GATT, CoreCommands
from .direct_fixture import DirectFixture
from .fault_control import FaultController, Limits
from .gap_commands import CONTROLLER_INFO
from .gatt_commands import GATT_CHANGE_DB, GattAttribute, GattCommands
from .profile import service_uuids_by_handle

# test_uuid in Zephyr tester btp_gatt.c, in display order.
TEST_SERVICE = "5bc7c0ec-7f2f-07b2-9542-1ccda9b69994"


def _service_changed_ccc(table: tuple[GattAttribute, ...]) -> int:
    (value,) = [i for i, attr in enumerate(table) if attr.uuid == "2a05"]
    descriptors = []
    for item in table[value + 1 :]:
        if item.uuid in ("2800", "2801", "2803"):
            break
        if item.uuid == "2902":
            descriptors.append(item.handle)
    (handle,) = descriptors
    return handle


def _read(gatt: GattCommands, handle: int, peer: bytes | None = None) -> bytes:
    value = (
        gatt.get_attribute_value(handle)
        if peer is None
        else gatt.get_attribute_value(
            # GET_LIMITS and GET_ATTRIBUTE_VALUE both carry bt_addr_le_t in wire order.
            handle,
            peer_address_type=peer[0],
            peer_address=peer[1:].hex(),
        )
    )
    if value.att_response:
        raise RuntimeError(f"ATT {value.att_response} reading fixture handle {handle}")
    return value.value


class ServiceChange:
    def __init__(self, challenge: bytes, evidence: dict[str, Any]) -> None:
        self.challenge = challenge
        self.evidence = evidence
        self.created = False
        self.marked = False
        self.link: Limits | None = None

    def preflight(self, fixture: DirectFixture) -> None:
        owner = fixture._attested_owner
        if owner is None or owner[0].advertising_policy != "one-shot":
            raise RuntimeError("Service Changed requires a one-shot attested fixture")
        self.fixture = fixture
        self.owner = owner
        self.gatt = fixture._gatt
        self.fault = FaultController(owner[1], owner[0].session_id)
        mask = CoreCommands(owner[1]).read_supported_commands(GATT)
        self.evidence["gatt_mask"] = hex(mask)
        if not mask & (1 << GATT_CHANGE_DB):
            raise RuntimeError("tester lacks GATT CHANGE_DB")
        settings = CONTROLLER_INFO.unpack(fixture._gap.read_controller_info())[2]
        if settings & (1 << 10) or not settings & 1:
            raise RuntimeError("unexpected advertising or controller state")
        self._absent()
        limits = self.fault.require_idle()
        if limits.peer_present or limits.boot_nonce != owner[3] or owner[1].pop_event():
            raise RuntimeError("unowned fixture activity before provisioning")

    def _absent(self) -> tuple[GattAttribute, ...]:
        table = self.gatt.get_attributes()
        if TEST_SERVICE in service_uuids_by_handle(self.gatt, table).values():
            raise RuntimeError("refusing preexisting Zephyr test service")
        return table

    def _limits(self, *, connected: bool) -> Limits:
        f = self.fixture
        plan, session, lease, boot = self.owner
        f.require_active_session(plan)
        if f._session is not session or f._lease is not lease or f._attested_owner != self.owner:
            raise RuntimeError("fixture owner changed")
        limits = f._require_idle_drained(self.fault, timeout=1.0)
        if limits.boot_nonce != boot or limits.peer_present != connected:
            raise RuntimeError("unexpected fixture boot or link state")
        if connected and f._single_observed_peer() != limits.peer:
            raise RuntimeError("GAP and active ATT peer differ")
        return limits

    def prepare(self) -> None:
        self.baseline = self._absent()
        self.ccc = _service_changed_ccc(self.baseline)
        self.value = self.fixture._require_mutation_handles("challenge")["updates"]
        self.updates_ccc = self.fixture.require_ccc_handle("updates")
        self.initial = _read(self.gatt, self.value)
        self._limits(connected=False)
        self.gatt.set_value(self.value, self.challenge)
        self.marked = True
        if _read(self.gatt, self.value) != self.challenge:
            raise RuntimeError("fixture challenge readback failed")
        self.evidence.update(attributes=len(self.baseline), sc_ccc_handle=self.ccc)

    def bind(self) -> None:
        # The bound App has read the exact challenge before requesting indications.
        if not self.marked or self.link is not None:
            raise RuntimeError("unexpected Service Changed peer binding")
        link = self._limits(connected=True)
        updates = _read(self.gatt, self.updates_ccc, link.peer)
        self.evidence.update(
            connection_epoch=link.connection_epoch,
            bearer_epoch=link.bearer_epoch,
            database_epoch=link.database_epoch,
            updates_ccc=updates.hex(),
            initial_sc_ccc=_read(self.gatt, self.ccc, link.peer).hex(),
        )
        if updates != b"\x00\x00" or _read(self.gatt, self.value, link.peer) != self.challenge:
            raise RuntimeError("peer subscription or challenge differs")
        self.link = link

    def add(self) -> None:
        link = self.link
        if link is None or self.created or self._absent() != self.baseline:
            raise RuntimeError("unexpected service change or duplicate publication")
        if self._limits(connected=True) != link:
            raise RuntimeError("peer or epochs changed after challenge")
        deadline = time.monotonic() + 3
        while True:
            sc = _read(self.gatt, self.ccc, link.peer)
            self.evidence["service_changed_ccc"] = sc.hex()
            if self._limits(connected=True) != link:
                raise RuntimeError("peer or epochs changed before ADD")
            if sc == b"\x02\x00":
                break
            if time.monotonic() >= deadline:
                raise RuntimeError(f"Service Changed indications unavailable (CCCD {sc.hex()})")
            time.sleep(0.1)
        self.gatt.change_test_service(add=True)
        self.created = True
        self.evidence["added"] = True
        self.evidence["test_service_handle"] = self._owned_handle()
        after = self._changed_link(link, "after ADD")
        self.evidence["added_epoch"] = after.database_epoch

    def _changed_link(self, link: Limits, phase: str) -> Limits:
        after = self._limits(connected=True)
        if (
            after.peer,
            after.connection_epoch,
            after.bearer_epoch,
            after.database_epoch,
        ) != (
            link.peer,
            link.connection_epoch,
            link.bearer_epoch,
            link.database_epoch + 1,
        ):
            raise RuntimeError(f"unexpected peer or epoch {phase}")
        return after

    def confirm_recovery(self) -> None:
        if self.link is None or not self.created or "recovered_same_peer" in self.evidence:
            raise RuntimeError("unexpected Service Changed recovery handoff")
        recovered = self._changed_link(self.link, "after recovered read")
        self.evidence.update(
            recovered_same_peer=True,
            recovered_connection_epoch=recovered.connection_epoch,
            recovered_bearer_epoch=recovered.bearer_epoch,
            recovered_database_epoch=recovered.database_epoch,
        )

    def _owned_handle(self) -> int:
        table = self.gatt.get_attributes()
        services = service_uuids_by_handle(self.gatt, table)
        matches = [row for row in table if services.get(row.handle) == TEST_SERVICE]
        if len(matches) != 1 or matches[0].uuid != "2800":
            raise RuntimeError("expected one primary Zephyr test service")
        handle = matches[0].handle
        if tuple(a for a in table if a.handle != handle) != self.baseline:
            raise RuntimeError("unexpected database alongside the test service")
        return handle

    def restore(self) -> None:
        if not self.marked and not self.created:
            return
        # The runner closes the owned App first, including on a failed handoff.
        self.fixture.settle_no_peer(deadline=time.monotonic() + 15)
        self._limits(connected=False)
        if self.created:
            handle = self._owned_handle()
            if handle != self.evidence.get("test_service_handle", handle):
                raise RuntimeError("owned service handle changed")
            self._limits(connected=False)
            self.gatt.change_test_service(add=False)
            self.created = False
            self.evidence["removed"] = True
        if self._absent() != self.baseline:
            raise RuntimeError("GATT inventory not restored")
        if self.marked:
            if _read(self.gatt, self.value) != self.challenge:
                raise RuntimeError("refusing to overwrite a different fixture value")
            self._limits(connected=False)
            self.gatt.set_value(self.value, self.initial)
            if _read(self.gatt, self.value) != self.initial:
                raise RuntimeError("fixture value not restored")
            self.marked = False
        self.evidence["restored"] = True
