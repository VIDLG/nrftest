"""Synthetic dynamic attribute table shared by provisioning and doctor tests."""

from host.nrftest_fixture.gatt_commands import (
    GattAttribute,
    GattAttributeValue,
    uuid_to_le_bytes,
)
from host.nrftest_fixture.profile import ProfilePlan, _btp_uuid


class FakeGatt:
    def __init__(self, profile: ProfilePlan) -> None:
        self.calls: list[tuple[str, object]] = []
        self.attached = False

        self.rows = [GattAttribute(0x23, 1, "2800")]
        self.values = {0x23: GattAttributeValue(0, uuid_to_le_bytes(profile.service_uuid))}
        for ch in profile.characteristics:
            handle = self.rows[-1].handle + 1
            self.rows.append(GattAttribute(handle, 1, "2803"))
            self.values[handle] = GattAttributeValue(
                0,
                bytes([ch.properties])
                + (handle + 1).to_bytes(2, "little")
                + uuid_to_le_bytes(ch.uuid),
            )
            self.rows.append(GattAttribute(handle + 1, ch.permissions | 0x40, ch.uuid))
            if ch.requires_ccc:
                self.rows.append(GattAttribute(handle + 2, 3, "2902"))
            for desc in ch.descriptors:
                self.rows.append(
                    GattAttribute(
                        self.rows[-1].handle + 1,
                        desc.permissions | 0x40,
                        _btp_uuid(desc.uuid),
                    )
                )

    def add_service(self, service_type: int, service_uuid: str) -> None:
        self.calls.append(("service", (service_type, service_uuid)))

    def add_characteristic(
        self, handle: int, properties: int, permissions: int, characteristic_uuid: str
    ) -> None:
        self.calls.append(
            ("characteristic", (handle, properties, permissions, characteristic_uuid))
        )

    def add_descriptor(self, handle: int, permissions: int, descriptor_uuid: str) -> None:
        self.calls.append(("descriptor", (handle, permissions, descriptor_uuid)))

    def set_value(self, handle: int, value: bytes) -> None:
        self.calls.append(("value", (handle, value)))

    def start_server(self) -> None:
        self.calls.append(("start", None))
        self.attached = True

    def get_attributes(self) -> tuple[GattAttribute, ...]:
        return tuple(self.rows) if self.attached else ()

    def get_attribute_value(self, handle: int) -> GattAttributeValue:
        return self.values[handle]
