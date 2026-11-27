"""Named BleHub RF admission, separate from generic image build safety.

These family/capability values describe the current reviewed contract, not
permission for another caller-owned image to enter BleHub RF tests.
"""

from __future__ import annotations

from collections.abc import Mapping

from host.nrftest.profile import EXTENDED_GATT_ROLES
from tools.firmware_image import (
    NOTIFICATION_OBSERVATION_CAPABILITY,
    NOTIFICATION_OBSERVATION_SETTINGS,
    FirmwareImageError,
    FirmwareImageRequest,
    validate_attestation_envelope,
    validate_image_identity,
    validate_image_settings,
)

MULTIFUNCTION_CAPABILITIES = (
    "normal-rf",
    "gatt-reset",
    "notification",
    "indication",
    "passive-disconnect",
    "att-read-fault-v2",
    "att-write-fault-v2",
    "att-ccc-fault-v2",
    "att-precommit-defer-v2",
    "att-fault-arm-timeout-10000",
    "att-fault-hold-timeout-20000",
    "advertising-persistent-v1",
)
MULTIFUNCTION_SETTINGS = (
    ("CONFIG_BT_TESTING_ATT_FAULT", "y"),
    ("CONFIG_BTTESTER_ATT_FAULT", "y"),
    ("CONFIG_BTTESTER_BLEHUB_ATTESTATION", "y"),
    ("CONFIG_BT_MAX_CONN", "1"),
    ("CONFIG_BT_EATT", "n"),
)


def validate_blehub_fixture_identity(identity: Mapping[str, object]) -> None:
    """Admit the two exact A/B v2 capability variants, never arbitrary supersets."""
    validate_image_identity(identity)
    image_id = identity.get("image_id")
    profiles = {
        f"nrf-multifunction-rf-v2-{slot}": f"blehub-nrf52840-multifunction-v2-{slot}"
        for slot in ("a", "b")
    }
    if not isinstance(image_id, str) or image_id not in profiles:
        raise FirmwareImageError("image_id must be nrf-multifunction-rf-v2-a or -b")
    if identity.get("image_version") != "2":
        raise FirmwareImageError("image_version must be string 2")
    if identity.get("board") != "nrf52840dk/nrf52840":
        raise FirmwareImageError("board must be the DK board nrf52840dk/nrf52840")
    if identity.get("profile_id") != profiles[image_id]:
        raise FirmwareImageError("profile_id must match the selected v2 A/B image_id")
    if identity.get("fixture_role", "multifunction-rf") != "multifunction-rf":
        raise FirmwareImageError("fixture_role must be multifunction-rf (forward-only v2)")
    if identity.get("capabilities") not in (
        list(MULTIFUNCTION_CAPABILITIES),
        [*MULTIFUNCTION_CAPABILITIES, NOTIFICATION_OBSERVATION_CAPABILITY],
    ):
        raise FirmwareImageError(
            "multifunction-rf capabilities must be the exact ordered twelve, "
            "optionally followed only by " + NOTIFICATION_OBSERVATION_CAPABILITY
        )


def validate_blehub_fixture_request(request: FirmwareImageRequest) -> None:
    """Check RF-specific settings and profile layout before contract export."""
    identity = {**request.declaration.document(), "local_name": request.profile.local_name}
    validate_blehub_fixture_identity(identity)
    _ = validate_attestation_envelope(identity)
    settings = dict(validate_image_settings(dict(request.declaration.settings)))
    expected = dict(MULTIFUNCTION_SETTINGS)
    if NOTIFICATION_OBSERVATION_CAPABILITY in request.declaration.capabilities:
        expected.update(NOTIFICATION_OBSERVATION_SETTINGS)
    else:
        _ = settings.pop("CONFIG_BT_TESTING_ATT_FAULT_REGRESSION", None)
    if settings != expected:
        raise FirmwareImageError(
            "BleHub multifunction-rf settings must match the exact capability variant"
        )
    if (
        frozenset(item.role for item in request.profile.service.characteristics)
        != EXTENDED_GATT_ROLES
    ):
        raise FirmwareImageError("multifunction-rf profile must define all five GATT roles")
    target = request.profile.characteristic_for_role("read-write")
    if not target.readable or target.initial_value != b"\x00":
        raise FirmwareImageError(
            "multifunction-rf read-write must be normally readable with initial value 00"
        )
    properties = {
        name for item in request.profile.service.characteristics for name in item.properties
    }
    for capability, property_name in (("notification", "notify"), ("indication", "indicate")):
        if capability in request.declaration.capabilities and property_name not in properties:
            raise FirmwareImageError(f"RF profile does not support declared {capability}")
