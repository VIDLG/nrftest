"""Read-only notification observation probe over an already attested BTP session."""

from __future__ import annotations

from dataclasses import dataclass
from uuid import UUID

from . import fault_control
from .btp_commands import (
    INDEX_NONE,
    STATUS_UNKNOWN_CMD,
    VENDOR,
    BtpCommandError,
    BtpStatusError,
    require_success,
)
from .btp_protocol import BtpError, BtpSessionError
from .btp_session import BtpSession
from .btp_transport import BtpTransportError
from .fixture_attestation import (
    FixtureAttestationError,
    InstalledImageAttestation,
    verify_reviewed_attestation,
)
from .fixture_contract import (
    NOTIFICATION_OBSERVATION_CAPABILITY,
    FixtureContractError,
)
from .image_identity import (
    FirmwareImageError,
    validate_attestation_envelope,
    validate_image_identity,
)
from .notification_observation import (
    ObservationCommandError,
    ObservationWireError,
    query_notification_observation,
)


@dataclass(frozen=True)
class NotificationObservationProbe:
    status: str
    snapshot: dict[str, object] | None
    detail: str | None = None
    result: int | None = None


def _validate_attestation(
    attestation: InstalledImageAttestation, expected_board: str | None
) -> bool:
    """Validate even a prospective skip and return whether a reviewed digest matched."""
    service = attestation.service_uuid
    try:
        if not isinstance(service, str) or str(UUID(service)) != service:
            raise ValueError
    except ValueError as error:
        raise FirmwareImageError("service_uuid must be a canonical UUID") from error
    if not isinstance(attestation.capabilities, tuple):
        raise FirmwareImageError("attestation capabilities must be an ordered tuple")
    identity = attestation.as_document()
    validate_image_identity(identity)
    validate_attestation_envelope(identity)
    return verify_reviewed_attestation(attestation, expected_board=expected_board)


def _get_limits(session: BtpSession) -> fault_control.Limits:
    # Keep BTP STATUS separate from fault v2 results, without creating a ticket owner.
    frame = session.request(
        service=VENDOR,
        opcode=fault_control.Opcode.GET_LIMITS,
        index=INDEX_NONE,
        payload=bytes((fault_control.VERSION,)),
        timeout=1.0,
    )
    return fault_control.decode_limits(require_success(frame, operation="ATT fault GET_LIMITS"))


def probe_notification(
    session: BtpSession,
    attestation: InstalledImageAttestation,
    *,
    expected_board: str | None = None,
) -> NotificationObservationProbe:
    """Check the installed identity, then issue at most one GET_LIMITS and one QUERY."""
    try:
        reviewed = _validate_attestation(attestation, expected_board)
    except (FirmwareImageError, FixtureAttestationError, FixtureContractError) as error:
        return NotificationObservationProbe("noncompliant", None, str(error))
    if NOTIFICATION_OBSERVATION_CAPABILITY not in attestation.capabilities:
        return NotificationObservationProbe(
            "unsupported",
            None,
            f"installed image does not declare {NOTIFICATION_OBSERVATION_CAPABILITY}",
        )

    operation = "GET_LIMITS"
    try:
        limits = _get_limits(session)
        operation = "QUERY"
        snapshot = query_notification_observation(session)
    except fault_control.FaultCommandError as error:
        return NotificationObservationProbe("limits-rejected", None, str(error), int(error.result))
    except ObservationCommandError as error:
        return NotificationObservationProbe("query-rejected", None, str(error), error.result)
    except BtpStatusError as error:
        if operation == "QUERY" and error.status == STATUS_UNKNOWN_CMD:
            return NotificationObservationProbe("query-unsupported", None, f"{error} (UNKNOWN_CMD)")
        return NotificationObservationProbe("btp-status-error", None, str(error))
    except (
        fault_control.FaultWireError,
        ObservationWireError,
        BtpError,
        BtpSessionError,
        BtpCommandError,
    ) as error:
        return NotificationObservationProbe("protocol-error", None, f"{operation}: {error}")
    except (BtpTransportError, OSError, EOFError) as error:
        return NotificationObservationProbe(
            "transport-error", None, f"{operation}: {type(error).__name__}: {error}"
        )

    if snapshot.boot != limits.boot_nonce.hex():
        return NotificationObservationProbe(
            "protocol-error", None, "QUERY boot differs from GET_LIMITS"
        )
    if reviewed and (snapshot.profile, snapshot.batch_flags & 0x03, snapshot.flush_ms) != (2, 3, 1):
        return NotificationObservationProbe(
            "noncompliant",
            None,
            "reviewed image requires profile=2, batch_flags & 3=3, flush_ms=1, "
            f"got profile={snapshot.profile}, batch_flags={snapshot.batch_flags:#x}, "
            f"flush_ms={snapshot.flush_ms}",
        )
    return NotificationObservationProbe("supported", snapshot.as_document())
