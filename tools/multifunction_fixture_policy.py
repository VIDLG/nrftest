"""Admission policy for the unified multifunction RF fixture images."""

from __future__ import annotations

from host.nrftest_fixture.fixture_contract import (
    MULTIFUNCTION_CAPABILITIES as MULTIFUNCTION_CAPABILITIES,
)
from host.nrftest_fixture.image_identity import (
    FirmwareImageError,
    validate_multifunction_fixture_identity,
)
from host.nrftest_fixture.profile_schema import EXTENDED_GATT_ROLES
from tools.firmware_image import (
    NOTIFICATION_OBSERVATION_SETTINGS,
    FirmwareImageRequest,
    validate_image_settings,
)

MULTIFUNCTION_SETTINGS = (
    ("CONFIG_BT_TESTING_ATT_FAULT", "y"),
    ("CONFIG_BTTESTER_ATT_FAULT", "y"),
    ("CONFIG_BTTESTER_FIXTURE_ATTESTATION", "y"),
    ("CONFIG_BT_MAX_CONN", "1"),
    ("CONFIG_BT_EATT", "n"),
    *NOTIFICATION_OBSERVATION_SETTINGS,
)


def validate_multifunction_fixture_request(request: FirmwareImageRequest) -> None:
    """Check RF-specific settings and profile layout before contract export or comparison."""
    identity = {
        **request.declaration.document(),
        "local_name": request.profile.local_name,
        "service_uuid": request.profile.service.uuid,
    }
    validate_multifunction_fixture_identity(identity)
    settings = dict(validate_image_settings(dict(request.declaration.settings)))
    expected = dict(MULTIFUNCTION_SETTINGS)
    if settings != expected:
        raise FirmwareImageError("multifunction-rf settings must match the unified capability set")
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
