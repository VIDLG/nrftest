"""Minimal Core/GAP/GATT server BTP command wrappers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .btp_protocol import BtpFrame
from .btp_session import BtpSession
from .fixture_attestation_wire import READ_IMAGE_ATTESTATION, decode_attestation

if TYPE_CHECKING:
    from .fixture_attestation import InstalledImageAttestation

CORE = 0x00
GAP = 0x01
GATT = 0x02
VENDOR = 0xFF
INDEX_NONE = 0xFF
STATUS_SUCCESS = 0x00
STATUS_UNKNOWN_CMD = 0x02

CORE_READ_SUPPORTED_COMMANDS = 0x01
CORE_READ_SUPPORTED_SERVICES = 0x02
CORE_REGISTER_SERVICE = 0x03
CORE_UNREGISTER_SERVICE = 0x04

GAP_READ_CONTROLLER_INFO = 0x03
GAP_SET_POWERED = 0x05
GAP_SET_CONNECTABLE = 0x06
GAP_SET_DISCOVERABLE = 0x08
GAP_START_ADVERTISING = 0x0A
GAP_STOP_ADVERTISING = 0x0B

GATT_ADD_SERVICE = 0x02
GATT_ADD_CHARACTERISTIC = 0x03
GATT_ADD_DESCRIPTOR = 0x04
GATT_SET_VALUE = 0x06
GATT_START_SERVER = 0x07
GATT_GET_ATTRIBUTES = 0x1C
GATT_GET_ATTRIBUTE_VALUE = 0x1D
GATT_GET_HANDLE_FROM_UUID = 0x22

# Vendor command: per-session advertising policy (service 0xff, opcode 0x20).
VENDOR_SET_ADVERTISING_POLICY = 0x20
ADVERTISING_POLICY_VERSION = 1
ADVERTISING_POLICY_CODES = {"one-shot": 0, "persistent": 1}
ADVERTISING_POLICY_NAMES = {code: name for name, code in ADVERTISING_POLICY_CODES.items()}
ADVERTISING_POLICY_RESPONSE_SIZE = 9


@dataclass(frozen=True)
class AdvertisingState:
    """What the image reports after applying an advertising policy.

    ``armed`` is the host's declared intent (a connection does not clear it) and
    ``advertising`` is the controller's actual state; ``restarts`` counts the
    disconnect resumes the image performed under a persistent policy.
    """

    version: int
    policy: str
    armed: bool
    advertising: bool
    restarts: int
    restart_failures: int
    last_resume_error: int


def decode_advertising_state(payload: bytes) -> AdvertisingState:
    """Decode the nine-byte advertising policy response from the Tester."""
    if len(payload) != ADVERTISING_POLICY_RESPONSE_SIZE:
        raise BtpCommandError(
            "advertising policy response has the wrong length: "
            f"{len(payload)} != {ADVERTISING_POLICY_RESPONSE_SIZE}"
        )
    version, code, armed, advertising = payload[0], payload[1], payload[2], payload[3]
    if version != ADVERTISING_POLICY_VERSION:
        raise BtpCommandError(f"unsupported advertising policy version {version}")
    if armed not in (0, 1) or advertising not in (0, 1):
        raise BtpCommandError("invalid advertising policy state flags")
    policy = ADVERTISING_POLICY_NAMES.get(code)
    if policy is None:
        raise BtpCommandError(f"firmware reported unknown advertising policy 0x{code:02x}")
    return AdvertisingState(
        version=version,
        policy=policy,
        armed=bool(armed),
        advertising=bool(advertising),
        restarts=int.from_bytes(payload[4:6], "little"),
        restart_failures=int.from_bytes(payload[6:8], "little"),
        last_resume_error=int.from_bytes(payload[8:9], "little", signed=True),
    )


class BtpCommandError(RuntimeError):
    """Raised for a non-success BTP command response."""


class BtpStatusError(BtpCommandError):
    """A correlated tester rejection with its original nonzero wire status."""

    def __init__(self, operation: str, status: int) -> None:
        self.status = status
        super().__init__(f"{operation} failed with BTP status 0x{status:02x}")


def require_success(response: BtpFrame, *, operation: str) -> bytes:
    """Zephyr echoes the command opcode on success, even for an empty reply."""
    if response.opcode == 0:
        status = response.error_status
        if status is None:
            raise BtpCommandError(f"{operation} returned a malformed BTP status")
        raise BtpStatusError(operation, status)
    return response.payload


class CoreCommands:
    def __init__(self, session: BtpSession) -> None:
        self._session = session

    def read_supported_services(self) -> int:
        response = self._session.request(
            service=CORE,
            opcode=CORE_READ_SUPPORTED_SERVICES,
            index=INDEX_NONE,
        )
        payload = require_success(response, operation="Core supported-services")
        if len(payload) == 5 and payload[-1] == 0:
            payload = payload[:4]
        elif len(payload) == 5 and payload[0] == 0:
            payload = payload[1:]
        if len(payload) != 4:
            raise BtpCommandError(
                "Core supported-services response must be four bytes: "
                f"service=0x{response.service:02x} opcode=0x{response.opcode:02x} "
                f"index=0x{response.index:02x} payload={response.payload.hex()}"
            )
        return int.from_bytes(payload, "little")

    def read_supported_commands(self, service: int) -> int:
        response = self._session.request(
            service=service,
            opcode=CORE_READ_SUPPORTED_COMMANDS,
            index=INDEX_NONE,
        )
        payload = require_success(response, operation="Core supported-commands")
        if len(payload) > 1 and payload[0] == 0:
            payload = payload[1:]
        if not payload:
            raise BtpCommandError("Core supported-commands response is empty")
        return int.from_bytes(payload, "little")

    def register_service(self, service: int) -> None:
        response = self._session.request(
            service=CORE,
            opcode=CORE_REGISTER_SERVICE,
            index=INDEX_NONE,
            payload=bytes((service,)),
        )
        require_success(response, operation="Core register service")

    def unregister_service(self, service: int) -> None:
        response = self._session.request(
            service=CORE,
            opcode=CORE_UNREGISTER_SERVICE,
            index=INDEX_NONE,
            payload=bytes((service,)),
        )
        require_success(response, operation="Core unregister service")


class VendorCommands:
    """Vendor fixture control commands."""

    def __init__(self, session: BtpSession) -> None:
        self._session = session

    def read_image_attestation(self) -> InstalledImageAttestation:
        """Read identity from firmware; never infer it from host build files."""
        response = self._session.request(
            service=VENDOR,
            opcode=READ_IMAGE_ATTESTATION,
            index=INDEX_NONE,
        )
        if response.opcode == 0:
            if response.error_status == STATUS_UNKNOWN_CMD:
                raise BtpCommandError(
                    "fixture firmware does not implement image attestation "
                    "vendor command (service=0xff opcode=0x01)"
                )
            raise BtpCommandError(
                f"fixture image attestation is unavailable: status=0x{response.payload.hex()}"
            )
        return decode_attestation(response.payload)

    def set_advertising_policy(self, policy: str) -> AdvertisingState:
        """Declare the session's advertising policy and read back what was applied.

        Idempotent by design: the same call is also the state read-back, so a test can
        re-issue it after a connection cycle to see the resume counters. An image that
        does not implement the command fails by name instead of silently staying
        one-shot.
        """
        code = ADVERTISING_POLICY_CODES.get(policy)
        if code is None:
            raise ValueError(
                "advertising policy must be one of " + ", ".join(ADVERTISING_POLICY_CODES)
            )
        response = self._session.request(
            service=VENDOR,
            opcode=VENDOR_SET_ADVERTISING_POLICY,
            index=INDEX_NONE,
            payload=bytes((code,)),
        )
        if response.opcode == 0:
            if response.error_status == STATUS_UNKNOWN_CMD:
                raise BtpCommandError(
                    "fixture firmware does not implement the advertising policy "
                    "vendor command (service=0xff opcode=0x20)"
                )
            raise BtpCommandError(
                f"advertising policy is unavailable: status=0x{response.payload.hex()}"
            )
        state = decode_advertising_state(response.payload)
        if state.policy != policy:
            raise BtpCommandError(
                f"firmware applied advertising policy {state.policy}, not {policy}"
            )
        return state
