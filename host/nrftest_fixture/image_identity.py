"""Pure image identity checks shared by the fixture host and firmware tooling."""

from __future__ import annotations

import re
from collections.abc import Mapping
from typing import cast

from . import fixture_attestation_wire as wire
from .fixture_contract import MULTIFUNCTION_CAPABILITIES

ATTESTATION_CAPABILITY_SLOTS = wire.FIRMWARE_CAPABILITY_MAX
ATTESTATION_CAPABILITY_MAX_BYTES = wire.FIRMWARE_CAPABILITY_NAME_MAX
ATTESTATION_TEXT_MAX_BYTES = wire.FIRMWARE_TEXT_BUDGET
ATTESTATION_PAYLOAD_MAX_BYTES = wire.MAX_PAYLOAD_LENGTH
SUPPORTED_IMAGE_BOARDS = frozenset({"nrf52840dk/nrf52840", "nrf52840dongle/nrf52840"})

# These reviewed bindings must be independent of the profile and attestation under test.
_IMAGES = {
    "nrf-multifunction-rf-v2-a": ("a", "fd600000-0000-4000-8000-000000000000"),
    "nrf-multifunction-rf-v2-b": ("b", "fd700000-0000-4000-8000-000000000000"),
}


class FirmwareImageError(ValueError):
    """Raised when an image identity or build request is unsafe or inconsistent."""


def safe_image_text(value: object, field: str) -> str:
    if not isinstance(value, str):
        raise FirmwareImageError(f"{field} must be a string")
    try:
        encoded = value.encode("utf-8")
    except UnicodeEncodeError as error:
        raise FirmwareImageError(f"{field} must contain valid UTF-8 text") from error
    if (
        not value
        or value != value.strip()
        or len(encoded) > 255
        or any(
            ord(char) < 32 or ord(char) == 127 or char in '\\"\u0085\u2028\u2029' for char in value
        )
    ):
        raise FirmwareImageError(
            f"{field} must be non-empty, safe Kconfig text (at most 255 bytes)"
        )
    return value


def validate_image_identity(identity: Mapping[str, object]) -> None:
    """Check generic build identity independently of RF admission policy."""
    image_id = safe_image_text(identity.get("image_id"), "image_id")
    if re.fullmatch(r"[a-z0-9][a-z0-9_-]{0,127}", image_id) is None or re.fullmatch(
        r"con|prn|aux|nul|com[1-9]|lpt[1-9]", image_id
    ):
        raise FirmwareImageError("image_id must be a strict safe lowercase directory name")
    for field in ("image_version", "profile_id"):
        _ = safe_image_text(identity.get(field), field)
    board = safe_image_text(identity.get("board"), "board")
    if board not in SUPPORTED_IMAGE_BOARDS:
        raise FirmwareImageError(f"unsupported image declaration board: {board}")
    if "fixture_role" in identity:
        _ = safe_image_text(identity["fixture_role"], "fixture_role")


def validate_capability_count(count: int) -> None:
    if not 1 <= count <= ATTESTATION_CAPABILITY_SLOTS:
        raise FirmwareImageError(
            f"attestation capability count must be between 1 and {ATTESTATION_CAPABILITY_SLOTS}"
        )


def validate_attestation_envelope(identity: Mapping[str, object]) -> int:
    """Check schema-1 wire budgets in UTF-8 bytes; never truncate caller identity."""
    text_size = sum(
        len(safe_image_text(identity.get(field), field).encode("utf-8"))
        for field in ("image_id", "image_version", "board", "profile_id", "local_name")
    )
    raw = identity.get("capabilities")
    if not isinstance(raw, (list, tuple)):
        raise FirmwareImageError("attestation capabilities must be a list or tuple")
    items = cast(list[object] | tuple[object, ...], raw)
    validate_capability_count(len(items))
    capabilities = [safe_image_text(value, "capability") for value in items]
    sizes = [len(value.encode("utf-8")) for value in capabilities]
    if len(set(capabilities)) != len(capabilities) or any(
        size > ATTESTATION_CAPABILITY_MAX_BYTES for size in sizes
    ):
        raise FirmwareImageError(
            f"attestation capabilities are duplicate or exceed {ATTESTATION_CAPABILITY_MAX_BYTES} "
            "UTF-8 bytes"
        )
    # Schema 1 has a header, eight TLV headers, a raw digest, a UUID and a capability count.
    payload_size = 75 + text_size + len(capabilities) + sum(sizes)
    if text_size > ATTESTATION_TEXT_MAX_BYTES:
        raise FirmwareImageError(
            f"attestation five text fields exceed {ATTESTATION_TEXT_MAX_BYTES} UTF-8 bytes"
        )
    if payload_size > ATTESTATION_PAYLOAD_MAX_BYTES:
        raise FirmwareImageError(
            f"attestation payload exceeds {ATTESTATION_PAYLOAD_MAX_BYTES} bytes"
        )
    return payload_size


def validate_multifunction_fixture_identity(identity: Mapping[str, object]) -> None:
    """Check slot and unified capability pairing for multifunction RF images."""
    validate_image_identity(identity)
    image_id = identity.get("image_id")
    if not isinstance(image_id, str) or image_id not in _IMAGES:
        raise FirmwareImageError("image_id must be nrf-multifunction-rf-v2-a or -b")
    if identity.get("image_version") != "2":
        raise FirmwareImageError("image_version must be string 2")
    if identity.get("board") != "nrf52840dk/nrf52840":
        raise FirmwareImageError("board must be the DK board nrf52840dk/nrf52840")
    slot, service_uuid = _IMAGES[image_id]
    profile_id = f"nrf52840-multifunction-v2-{slot}"
    if identity.get("profile_id") != profile_id:
        raise FirmwareImageError("profile_id must match the selected v2 A/B image_id")
    if "service_uuid" in identity and identity["service_uuid"] != service_uuid:
        raise FirmwareImageError("service_uuid must match the selected v2 A/B image_id")
    if identity.get("fixture_role", "multifunction-rf") != "multifunction-rf":
        raise FirmwareImageError("fixture_role must be multifunction-rf")
    if identity.get("capabilities") != list(MULTIFUNCTION_CAPABILITIES):
        raise FirmwareImageError(
            "multifunction-rf capabilities must match the exact unified ordered set"
        )
    _ = validate_attestation_envelope(identity)
