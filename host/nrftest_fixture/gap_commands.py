"""Minimal GAP Peripheral-control BTP command wrappers."""

from __future__ import annotations

import struct

from .btp_commands import GAP, BtpCommandError, require_success
from .btp_session import BtpSession

GAP_READ_CONTROLLER_INFO = 0x03
GAP_SET_POWERED = 0x05
GAP_SET_CONNECTABLE = 0x06
GAP_SET_DISCOVERABLE = 0x08
GAP_SET_BONDABLE = 0x09
GAP_START_ADVERTISING = 0x0A
GAP_STOP_ADVERTISING = 0x0B
GAP_DISCONNECT = 0x0F
GAP_SET_IO_CAP = 0x10
GAP_PAIR = 0x11
GAP_UNPAIR = 0x12
GAP_PASSKEY_ENTRY = 0x13
GAP_PASSKEY_CONFIRM = 0x14
GAP_SET_MITM = 0x17
GAP_PAIR_V2 = 0x1E
GAP_DEVICE_CONNECTED = 0x82
GAP_DEVICE_DISCONNECTED = 0x83
GAP_SEC_LEVEL_CHANGED = 0x88
GAP_PAIRING_FAILED = 0x89

GAP_GENERAL_DISCOVERABLE = 0x01
GAP_NON_DISCOVERABLE = 0x00
GAP_IO_CAP_NO_INPUT_NO_OUTPUT = 0x03
GAP_PAIR_V2_MODE_1 = 0x01
GAP_PAIR_V2_MODE_2 = 0x02
GAP_PAIR_V2_MODE_ANY = 0xFF

# Bluetooth Assigned Numbers AD types used by the fixture advertiser.
AD_FLAGS = 0x01
AD_SERVICE_UUID128 = 0x07
AD_COMPLETE_LOCAL_NAME = 0x09
AD_SERVICE_DATA_UUID128 = 0x21
AD_MANUFACTURER_SPECIFIC = 0xFF

CONTROLLER_INFO = struct.Struct("<6sII3s249s11s")


def _tlv(data: dict[int, bytes]) -> bytes:
    encoded = bytearray()
    for ad_type, value in data.items():
        if not 0 <= ad_type <= 0xFF or len(value) > 0xFF:
            raise BtpCommandError("advertising field does not fit BTP AD format")
        encoded.extend((ad_type, len(value)))
        encoded.extend(value)
    return bytes(encoded)


class GapCommands:
    def __init__(self, session: BtpSession) -> None:
        self._session = session

    def read_controller_info(self) -> bytes:
        response = self._session.request(service=GAP, opcode=GAP_READ_CONTROLLER_INFO, index=0)
        payload = require_success(response, operation="GAP controller-info")
        if len(payload) < CONTROLLER_INFO.size:
            raise BtpCommandError("GAP controller-info response is too short")
        return payload

    def set_powered(self, powered: bool) -> None:
        self._set_one_byte(GAP_SET_POWERED, int(powered), "GAP set powered")

    def set_connectable(self, connectable: bool) -> None:
        self._set_one_byte(GAP_SET_CONNECTABLE, int(connectable), "GAP set connectable")

    def set_discoverable(self, discoverable: bool) -> None:
        value = GAP_GENERAL_DISCOVERABLE if discoverable else GAP_NON_DISCOVERABLE
        self._set_one_byte(GAP_SET_DISCOVERABLE, value, "GAP set discoverable")

    def set_bondable(self, bondable: bool) -> None:
        self._set_one_byte(GAP_SET_BONDABLE, int(bondable), "GAP set bondable")

    def set_io_cap(self, io_cap: int = GAP_IO_CAP_NO_INPUT_NO_OUTPUT) -> None:
        self._set_one_byte(GAP_SET_IO_CAP, io_cap, "GAP set IO capability")

    def start_advertising(
        self,
        advertising_data: dict[int, bytes],
        scan_response: dict[int, bytes] | None = None,
        *,
        duration: int = 0,
        own_address_type: int = 0,
    ) -> None:
        ad = _tlv(advertising_data)
        sd = _tlv(scan_response or {})
        if not 0 <= duration <= 0xFFFFFFFF:
            raise BtpCommandError("advertising duration does not fit uint32")
        if not 0 <= own_address_type <= 0xFF:
            raise BtpCommandError("own address type does not fit one byte")
        payload = bytes((len(ad), len(sd))) + ad + sd + struct.pack("<I", duration)
        payload += bytes((own_address_type,))
        response = self._session.request(
            service=GAP,
            opcode=GAP_START_ADVERTISING,
            index=0,
            payload=payload,
        )
        require_success(response, operation="GAP start advertising")

    def _peer_address_payload(self, address: str, address_type: int) -> bytes:
        compact = address.replace(":", "")
        if len(compact) != 12:
            raise BtpCommandError("peer address must contain six bytes")
        try:
            encoded_address = bytes.fromhex(compact)[::-1]
        except ValueError as error:
            raise BtpCommandError("peer address is not hexadecimal") from error
        if not 0 <= address_type <= 0xFF:
            raise BtpCommandError("peer address type does not fit one byte")
        return bytes((address_type,)) + encoded_address

    def disconnect(self, address: str, address_type: int) -> None:
        response = self._session.request(
            service=GAP,
            opcode=GAP_DISCONNECT,
            index=0,
            payload=self._peer_address_payload(address, address_type),
        )
        require_success(response, operation="GAP disconnect")

    def pair(self, address: str, address_type: int) -> None:
        response = self._session.request(
            service=GAP,
            opcode=GAP_PAIR,
            index=0,
            payload=self._peer_address_payload(address, address_type),
        )
        require_success(response, operation="GAP pair")

    def pair_v2(
        self,
        address: str,
        address_type: int,
        *,
        mode: int = GAP_PAIR_V2_MODE_1,
        level: int = 0,
        flags: int = 0,
    ) -> None:
        for name, value in (("mode", mode), ("level", level), ("flags", flags)):
            if not 0 <= value <= 0xFF:
                raise BtpCommandError(f"GAP pair_v2 {name} does not fit one byte")
        payload = self._peer_address_payload(address, address_type) + bytes((mode, level, flags))
        response = self._session.request(
            service=GAP,
            opcode=GAP_PAIR_V2,
            index=0,
            payload=payload,
        )
        require_success(response, operation="GAP pair v2")

    def unpair(self, address: str, address_type: int) -> None:
        response = self._session.request(
            service=GAP,
            opcode=GAP_UNPAIR,
            index=0,
            payload=self._peer_address_payload(address, address_type),
        )
        require_success(response, operation="GAP unpair")

    def passkey_entry(self, address: str, address_type: int, passkey: int) -> None:
        if not 0 <= passkey <= 999_999:
            raise BtpCommandError("GAP passkey must be between 0 and 999999")
        payload = self._peer_address_payload(address, address_type) + struct.pack("<I", passkey)
        response = self._session.request(
            service=GAP,
            opcode=GAP_PASSKEY_ENTRY,
            index=0,
            payload=payload,
        )
        require_success(response, operation="GAP passkey entry")

    def passkey_confirm(self, address: str, address_type: int, *, match: bool = True) -> None:
        payload = self._peer_address_payload(address, address_type) + bytes((int(match),))
        response = self._session.request(
            service=GAP,
            opcode=GAP_PASSKEY_CONFIRM,
            index=0,
            payload=payload,
        )
        require_success(response, operation="GAP passkey confirm")

    def set_mitm(self, enabled: bool) -> None:
        self._set_one_byte(GAP_SET_MITM, int(enabled), "GAP set MITM")

    def stop_advertising(self) -> None:
        response = self._session.request(service=GAP, opcode=GAP_STOP_ADVERTISING, index=0)
        require_success(response, operation="GAP stop advertising")

    def _set_one_byte(self, opcode: int, value: int, operation: str) -> None:
        response = self._session.request(
            service=GAP, opcode=opcode, index=0, payload=bytes((value,))
        )
        require_success(response, operation=operation)
