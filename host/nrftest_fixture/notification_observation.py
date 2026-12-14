"""Direct BTP wire codec for read-only notification TX observation (vendor opcode 0x23)."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from enum import IntEnum

from .btp_commands import INDEX_NONE, VENDOR, BtpCommandError, require_success
from .btp_session import BtpSession

NOTIFICATION_OBSERVATION_VERSION = 1
OPCODE_CONFIGURE = 0x21
OPCODE_READ = 0x22
OPCODE_QUERY = 0x23
QUERY_RESPONSE_LENGTH = 156
COUNTER_COUNT = 23

_UINT32_MAX = (1 << 32) - 1
_EVICTED = 1 << 0
_EXHAUSTED = 1 << 1
_HISTORY_INCOMPLETE = 1 << 2
_COUNTER_SATURATED = 1 << 3
_TRACE_LOSS = 1 << 4
_PDU_EXHAUSTED = 1 << 5
_TOKEN_LOSS = 1 << 2

COUNTER_NAMES = (
    "records",
    "updates",
    "update_only",
    "calls",
    "api_ok",
    "api_errors",
    "pdus",
    "queued",
    "att_errors",
    "submit_attempts",
    "submit_ok",
    "submit_errors",
    "tx_ok",
    "tx_errors",
    "releases",
    "disconnects",
    "evictions",
    "unmatched",
    "omitted",
    "queue_retries",
    "bindings",
    "trace_losses",
    "owner_rotations",
)


class ObservationResult(IntEnum):
    OK = 0
    INVALID = 1
    VERSION = 2
    NOT_READY = 3
    BOOT_MISMATCH = 4
    OWNER_MISMATCH = 5
    NOT_FOUND = 6
    BUSY = 7
    STALE_OWNER = 8
    OWNER_EXHAUSTED = 9


class ObservationWireError(ValueError):
    """Malformed notification observation wire payload."""


class ObservationCommandError(BtpCommandError):
    """Well-formed non-success firmware result from notification observation."""

    def __init__(self, result: int) -> None:
        self.result = result
        try:
            name = ObservationResult(result).name
        except ValueError:
            name = f"UNKNOWN({result})"
        super().__init__(f"notification observation error: {name}")


@dataclass(frozen=True)
class NotificationObservationSnapshot:
    version: int
    boot: str
    owner: str
    owner_generation: int
    enabled: bool
    capacity: int
    value_max: int
    profile: int
    batch_flags: int
    flush_ms: int
    trace_capacity: int
    tx_group_capacity: int
    trace_loss: int
    state_flags: int
    last_sequence: int
    oldest_sequence: int
    newest_sequence: int
    count: int
    counters: dict[str, int]

    def as_document(self) -> dict[str, object]:
        return {
            "version": self.version,
            "boot": self.boot,
            "owner": self.owner,
            "owner_generation": self.owner_generation,
            "enabled": self.enabled,
            "capacity": self.capacity,
            "value_max": self.value_max,
            "profile": self.profile,
            "batch_flags": self.batch_flags,
            "flush_ms": self.flush_ms,
            "trace_capacity": self.trace_capacity,
            "tx_group_capacity": self.tx_group_capacity,
            "trace_loss": self.trace_loss,
            "state_flags": self.state_flags,
            "last_sequence": self.last_sequence,
            "oldest_sequence": self.oldest_sequence,
            "newest_sequence": self.newest_sequence,
            "count": self.count,
            "counters": dict(self.counters),
        }


def _validate_batching(profile: int, batch_flags: int, flush_ms: int) -> None:
    compiled = bool(batch_flags & 1)
    automatic = bool(batch_flags & 2)
    live_peer = bool(batch_flags & 4)
    peer_batching = bool(batch_flags & 8)
    if batch_flags & ~0x0F or (peer_batching and not (live_peer and automatic)):
        raise ObservationWireError(f"invalid notification batch_flags: {batch_flags:#x}")
    # MULTIPLE can be compiled with a zero flush interval (profile 1).
    if (
        profile != (2 if automatic else 1)
        or automatic != bool(flush_ms)
        or (automatic and not compiled)
        or flush_ms > 4000
    ):
        raise ObservationWireError(
            f"inconsistent notification profile={profile}, batch_flags={batch_flags:#x}, "
            f"flush_ms={flush_ms}"
        )


def _validate_history(snapshot: NotificationObservationSnapshot) -> None:
    flags = snapshot.state_flags
    loss = snapshot.trace_loss
    counters = snapshot.counters
    if flags & ~0x3F or loss & ~0x07:
        raise ObservationWireError("reserved notification state_flags or trace_loss bits")
    if (flags or counters["unmatched"]) and not flags & _HISTORY_INCOMPLETE:
        raise ObservationWireError("missing notification HISTORY_INCOMPLETE flag")
    if (
        bool(flags & _TRACE_LOSS) != bool(loss)
        or bool(flags & _PDU_EXHAUSTED) != bool(loss & _TOKEN_LOSS)
        or bool(counters["trace_losses"]) != bool(loss)
    ):
        raise ObservationWireError("inconsistent notification trace loss")
    if flags & _COUNTER_SATURATED and _UINT32_MAX not in counters.values():
        raise ObservationWireError("notification COUNTER_SATURATED without a saturated counter")

    # The ring is boot-scoped. Neither disabling capture nor rotating owners clears it.
    last = snapshot.last_sequence
    count = min(last, snapshot.capacity)
    if (
        snapshot.count != count
        or snapshot.newest_sequence != last
        or snapshot.oldest_sequence != (last - count + 1 if last else 0)
        or counters["records"] != last
    ):
        raise ObservationWireError("inconsistent notification sequence, count or records")
    if counters["evictions"] != last - count or bool(flags & _EVICTED) != (last > count):
        raise ObservationWireError("inconsistent notification evictions")
    if bool(flags & _EXHAUSTED) != bool(counters["omitted"]) or (
        flags & _EXHAUSTED and last != _UINT32_MAX
    ):
        raise ObservationWireError("inconsistent notification sequence exhaustion")

    generation = snapshot.owner_generation
    if (
        (snapshot.owner == "00" * 16) != (generation == 0)
        or (not generation and (snapshot.enabled or last))
        or counters["owner_rotations"] != max(generation - 1, 0)
    ):
        raise ObservationWireError("inconsistent notification owner, generation or rotations")


def _validate_counters(snapshot: NotificationObservationSnapshot) -> None:
    counts = snapshot.counters
    if not counts["update_only"] + counts["calls"] <= counts["updates"] <= counts["records"]:
        raise ObservationWireError("inconsistent notification update and call counters")
    if (
        counts["api_ok"] + counts["api_errors"] > counts["calls"]
        or counts["bindings"] > counts["calls"]
    ):
        raise ObservationWireError("notification API results or bindings exceed calls")
    if not counts["bindings"] and (counts["pdus"] or counts["trace_losses"]):
        raise ObservationWireError("notification PDU or trace loss without a binding")
    # A dropped batch can release before ATT send. A repeated PDU latches incomplete.
    if counts["releases"] > counts["bindings"] or (
        counts["pdus"] > counts["bindings"] and not snapshot.state_flags & _HISTORY_INCOMPLETE
    ):
        raise ObservationWireError("inconsistent notification PDU, release or binding counters")
    if not counts["queued"] and (counts["queue_retries"] or counts["submit_attempts"]):
        raise ObservationWireError("notification retry or submission without a queued PDU")

    # TX can precede the submit result, but a failed submission has no TX callback.
    for parts, total in (
        (("queued", "att_errors"), "pdus"),
        (("submit_ok", "submit_errors"), "submit_attempts"),
        (("tx_ok", "tx_errors", "submit_errors"), "submit_attempts"),
    ):
        if counts[total] == _UINT32_MAX and snapshot.state_flags & _COUNTER_SATURATED:
            continue
        if sum(counts[name] for name in parts) > counts[total]:
            raise ObservationWireError(f"notification {' + '.join(parts)} exceeds {total}")


def decode_query_response(payload: bytes) -> NotificationObservationSnapshot:
    if len(payload) < 2:
        raise ObservationWireError("notification observation response is truncated")
    version, result = payload[0], payload[1]
    if version != NOTIFICATION_OBSERVATION_VERSION:
        raise ObservationWireError(f"unsupported notification observation version: {version}")
    if result != ObservationResult.OK:
        if len(payload) != 2:
            raise ObservationWireError("notification observation error response has trailing bytes")
        try:
            ObservationResult(result)
        except ValueError as error:
            raise ObservationWireError(f"unknown notification result: {result}") from error
        raise ObservationCommandError(result)
    if len(payload) != QUERY_RESPONSE_LENGTH:
        raise ObservationWireError(
            f"notification observation QUERY length must be {QUERY_RESPONSE_LENGTH}, "
            f"got {len(payload)}"
        )
    boot = payload[2:18].hex()
    owner = payload[18:34].hex()
    (
        owner_generation,
        enabled,
        capacity,
        value_max,
        profile,
        batch_flags,
        flush_ms,
        trace_capacity,
        tx_group_capacity,
        trace_loss,
        state_flags,
        last_sequence,
        oldest_sequence,
        newest_sequence,
        count,
        counter_count,
    ) = struct.unpack_from("<IBBBBBHBBBHIIIBB", payload, 34)
    if boot == "00" * 16:
        raise ObservationWireError("notification observation boot nonce is zero")
    if enabled not in (0, 1):
        raise ObservationWireError(f"invalid notification observation enabled flag: {enabled}")
    if (capacity, value_max, trace_capacity, tx_group_capacity) != (8, 20, 8, 8):
        raise ObservationWireError(
            f"invalid notification capacity={capacity}, value_max={value_max}, "
            f"trace_capacity={trace_capacity}, tx_group_capacity={tx_group_capacity}"
        )
    _validate_batching(profile, batch_flags, flush_ms)
    if counter_count != COUNTER_COUNT:
        raise ObservationWireError(
            f"expected {COUNTER_COUNT} notification observation counters, got {counter_count}"
        )
    raw_counters = struct.unpack_from(f"<{COUNTER_COUNT}I", payload, 64)
    counters = dict(zip(COUNTER_NAMES, raw_counters, strict=True))
    snapshot = NotificationObservationSnapshot(
        version=version,
        boot=boot,
        owner=owner,
        owner_generation=owner_generation,
        enabled=bool(enabled),
        capacity=capacity,
        value_max=value_max,
        profile=profile,
        batch_flags=batch_flags,
        flush_ms=flush_ms,
        trace_capacity=trace_capacity,
        tx_group_capacity=tx_group_capacity,
        trace_loss=trace_loss,
        state_flags=state_flags,
        last_sequence=last_sequence,
        oldest_sequence=oldest_sequence,
        newest_sequence=newest_sequence,
        count=count,
        counters=counters,
    )
    _validate_history(snapshot)
    _validate_counters(snapshot)
    return snapshot


def query_notification_observation(
    session: BtpSession, *, timeout: float = 5.0
) -> NotificationObservationSnapshot:
    """Send read-only vendor QUERY 0x23 once without altering advertising policy."""
    frame = session.request(
        service=VENDOR,
        opcode=OPCODE_QUERY,
        index=INDEX_NONE,
        payload=bytes((NOTIFICATION_OBSERVATION_VERSION,)),
        timeout=timeout,
    )
    response = require_success(frame, operation="notification observation QUERY")
    return decode_query_response(response)


__all__ = [
    "COUNTER_COUNT",
    "COUNTER_NAMES",
    "INDEX_NONE",
    "NOTIFICATION_OBSERVATION_VERSION",
    "OPCODE_CONFIGURE",
    "OPCODE_QUERY",
    "OPCODE_READ",
    "QUERY_RESPONSE_LENGTH",
    "VENDOR",
    "NotificationObservationSnapshot",
    "ObservationCommandError",
    "ObservationResult",
    "ObservationWireError",
    "decode_query_response",
    "query_notification_observation",
]
