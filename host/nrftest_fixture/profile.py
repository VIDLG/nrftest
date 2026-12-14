"""Scenario-to-GATT provisioning plan for the nRF BTP provider."""

from __future__ import annotations

import struct
import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from importlib.resources import files
from importlib.resources.abc import Traversable
from itertools import pairwise

from .btp_commands import BtpCommandError
from .gatt_commands import (
    GattAttribute,
    GattCommands,
    tester_characteristic_native_permissions,
)
from .profile_schema import CharacteristicSpec, PeripheralProfile
from .profile_schema import ProfileError as ProfileError
from .profile_schema import btp_uuid as _btp_uuid

PROPERTY_BITS = {
    "read": 1 << 1,
    "write_without_response": 1 << 2,
    "write": 1 << 3,
    "notify": 1 << 4,
    "indicate": 1 << 5,
}
PERMISSION_READ = 1 << 0
PERMISSION_WRITE = 1 << 1

PRIMARY_SERVICE = 0
CCC_UUID = "2902"
_SERVICE_DECLARATIONS = {"2800", "2801"}


@dataclass(frozen=True)
class DescriptorPlan:
    uuid: str
    permissions: int
    initial_value: bytes


@dataclass(frozen=True)
class CharacteristicPlan:
    role: str
    uuid: str
    properties: int
    permissions: int
    initial_value: bytes
    requires_ccc: bool
    descriptors: tuple[DescriptorPlan, ...] = ()


@dataclass(frozen=True)
class ProfilePlan:
    profile_id: str
    local_name: str
    service_uuid: str
    notification_value: bytes
    characteristics: tuple[CharacteristicPlan, ...]
    require_local_name: bool = False
    #: One manufacturer-specific AD section, as ``(company_id, payload)``. Absent means the
    #: advertisement carries none, which is what a scanner's manufacturer predicate then reports.
    manufacturer_data: tuple[int, bytes] | None = None
    #: One service-data AD section, as ``(uuid, payload)``. The UUID is the scanner-visible form:
    #: a 128-bit canonical string, or a four-hex-digit vendor UUID that advertises in the 16-bit
    #: form. Absent means the advertisement carries none — a different fact from an empty payload.
    service_data: tuple[str, bytes] | None = None

    def characteristic_for_role(self, role: str) -> CharacteristicPlan:
        for characteristic in self.characteristics:
            if characteristic.role == role:
                return characteristic
        raise ProfileError(f"fixture profile has no {role!r} role")

    def recovery_target(self) -> RecoveryTargetSpec:
        """Project the declared profile facts needed by a recovery host.

        This is deliberately a provider-side value object, not a UniFFI record. The
        platform adapter maps it to ``ForeignRecoveryTarget`` after it has chosen
        the platform's notification mode.
        """
        updates = self.characteristic_for_role("updates")
        if not updates.requires_ccc:
            raise ProfileError("recovery updates characteristic must support notifications")
        if not updates.properties & PROPERTY_BITS["read"]:
            raise ProfileError("recovery updates characteristic must be readable")
        return RecoveryTargetSpec(
            service_uuid=self.service_uuid,
            characteristic_uuid=updates.uuid,
            expected_value=self.notification_value,
            scan_service_uuids=(self.service_uuid,),
            scan_name_prefix=self.local_name if self.require_local_name else None,
        )


@dataclass(frozen=True)
class RecoveryTargetSpec:
    """Provider-owned recovery facts before native FFI conversion."""

    service_uuid: str
    characteristic_uuid: str
    expected_value: bytes
    scan_service_uuids: tuple[str, ...]
    scan_name_prefix: str | None


def _permissions(properties: frozenset[str]) -> int:
    permissions = PERMISSION_READ if "read" in properties else 0
    if "write" in properties or "write_without_response" in properties:
        permissions |= PERMISSION_WRITE
    return permissions


def _characteristic_plan(spec: CharacteristicSpec) -> CharacteristicPlan:
    return CharacteristicPlan(
        role=spec.role,
        uuid=spec.uuid,
        properties=sum(PROPERTY_BITS[name] for name in spec.properties),
        permissions=_permissions(spec.properties),
        initial_value=spec.initial_value,
        requires_ccc=spec.notifiable or spec.indicatable,
        descriptors=tuple(
            DescriptorPlan(item.uuid, _permissions(item.properties), item.initial_value)
            for item in spec.descriptors
        ),
    )


def _project_profile(profile: PeripheralProfile) -> ProfilePlan:
    return ProfilePlan(
        profile_id=profile.profile_id,
        local_name=profile.local_name,
        service_uuid=profile.service.uuid,
        notification_value=profile.notification_value,
        characteristics=tuple(
            _characteristic_plan(item) for item in profile.service.characteristics
        ),
        require_local_name=profile.require_local_name,
        manufacturer_data=profile.manufacturer_data,
        service_data=profile.service_data,
    )


def multifunction_profile(slot: str) -> ProfilePlan:
    """Canonical offline defaults. Live runs load the profile frozen with the lease."""
    if slot not in ("a", "b"):
        raise ProfileError("expected fixture slot a or b")
    return load_profile(
        files(__package__) / "firmware" / "profiles" / f"multifunction-rf-v2-{slot}.json"
    )


def load_profile(path: Traversable) -> ProfilePlan:
    return _project_profile(PeripheralProfile.load(path))


def parse_profile(document: object) -> ProfilePlan:
    """Project the exact document used for session policy and identity checks."""
    return _project_profile(PeripheralProfile.from_document(document))


def _canonical_attribute_uuid(value: bytes) -> str:
    if len(value) == 2:
        return f"0000{value[::-1].hex()}-0000-1000-8000-00805f9b34fb"
    if len(value) == 16:
        return str(uuid.UUID(bytes=value[::-1]))
    raise ProfileError(f"unsupported declaration UUID length: {len(value)}")


def _read_declaration(commands: GattCommands, handle: int) -> bytes:
    try:
        result = commands.get_attribute_value(handle)
    except BtpCommandError as error:
        raise ProfileError(f"cannot inspect declaration at handle {handle}") from error
    if result.att_response:
        raise ProfileError(
            f"declaration at handle {handle} returned ATT 0x{result.att_response:02x}"
        )
    return result.value


@dataclass
class GattProvisioning:
    """Facts retained by one fixture even if provisioning fails partway through."""

    exclusive: bool = False
    service_added: bool = False


def service_uuids_by_handle(
    commands: GattCommands, attributes: tuple[GattAttribute, ...]
) -> dict[int, str]:
    """Read primary and secondary declarations without hiding an ambiguous handle."""
    previous = 0
    for row in attributes:
        if not previous < row.handle <= 0xFFFF:
            raise ProfileError("GATT handles must be unique and strictly increasing")
        previous = row.handle
    services = {}
    for attribute in attributes:
        if _btp_uuid(attribute.uuid) not in _SERVICE_DECLARATIONS:
            continue
        value = _read_declaration(commands, attribute.handle)
        services[attribute.handle] = _btp_uuid(_canonical_attribute_uuid(value))
    return services


@dataclass(frozen=True)
class _Inventory:
    table: tuple[GattAttribute, ...]
    services: dict[int, str]

    @classmethod
    def read(cls, commands: GattCommands) -> _Inventory:
        try:
            table = commands.get_attributes()
        except BtpCommandError as error:
            raise ProfileError("cannot inspect resident GATT database") from error
        if table and _btp_uuid(table[0].uuid) not in _SERVICE_DECLARATIONS:
            raise ProfileError("GATT inventory starts outside a service")
        return cls(table, service_uuids_by_handle(commands, table))

    def check_retained_includes(self, commands: GattCommands, removing: list[int]) -> None:
        # Include stores a reference to the service declaration. Its handle changes
        # on unregister even though GET_ATTRIBUTES still shows the same 0x2802 row.
        owner = None
        for row in self.table:
            if row.handle in self.services:
                owner = row.handle
            elif owner not in removing and _btp_uuid(row.uuid) == "2802":
                value = _read_declaration(commands, row.handle)
                if len(value) not in (4, 6):
                    raise ProfileError(f"invalid GATT Include length at handle {row.handle}")
                start, end = struct.unpack_from("<HH", value)
                if (
                    start not in self.services
                    or end < start
                    or any(start < root <= end for root in self.services)
                    or (len(value) == 6 and value[4:][::-1].hex() != self.services[start])
                ):
                    raise ProfileError(f"invalid GATT Include at handle {row.handle}")
                if start in removing:
                    raise ProfileError(
                        f"retained GATT Include at handle {row.handle} references service {start}"
                    )


def _remove_verified(commands: GattCommands, handle: int, expected: _Inventory) -> None:
    # Zephyr 0x23 can also succeed for an already unregistered service.
    commands.remove_service_containing_handle(handle)
    after = _Inventory.read(commands)
    if any(row.handle == handle for row in after.table):
        raise ProfileError(f"GATT service removal made no progress at handle {handle}")
    if after != expected:
        raise ProfileError(f"unexpected GATT database change removing service at handle {handle}")


def remove_profile_services(commands: GattCommands, service_uuid: str) -> Iterator[int]:
    """Yield each verified removal from a fixed inventory, including duplicate roots."""
    target = _btp_uuid(service_uuid)
    inventory = _Inventory.read(commands)
    matches = [handle for handle, value in inventory.services.items() if value == target]
    if not matches:
        return
    if len(matches) > 16:
        raise ProfileError("refusing to remove more than 16 matching dynamic services")

    inventory.check_retained_includes(commands, matches)
    for handle in matches:
        stop = next((other for other in inventory.services if other > handle), 0x10000)
        inventory = _Inventory(
            tuple(row for row in inventory.table if not handle <= row.handle < stop),
            {h: value for h, value in inventory.services.items() if h != handle},
        )
        _remove_verified(commands, handle, inventory)
        yield handle


def _descriptor_writes(
    ch: CharacteristicPlan, owned: tuple[GattAttribute, ...]
) -> list[tuple[int, bytes]]:
    descriptors = {_btp_uuid(item.uuid): item for item in owned}
    if len(descriptors) != len(owned):
        raise ProfileError(f"duplicate descriptor on {ch.role}")
    if ch.requires_ccc:
        ccc = descriptors.pop(CCC_UUID, None)
        if ccc is None or ccc.permissions != (PERMISSION_READ | PERMISSION_WRITE):
            raise ProfileError(f"missing or invalid CCC on {ch.role}")

    # Tester adds PREPARE_WRITE to ordinary descriptors as well as values.
    # The managed CCC above has its own permissions and never receives SET_VALUE.
    writes = []
    for desc in ch.descriptors:
        item = descriptors.pop(_btp_uuid(desc.uuid), None)
        if item is None or item.permissions != tester_characteristic_native_permissions(
            desc.permissions
        ):
            raise ProfileError(f"missing or invalid descriptor {desc.uuid} on {ch.role}")
        writes.append((item.handle, desc.initial_value))
    if descriptors:
        raise ProfileError(f"unexpected descriptors on {ch.role}: {sorted(descriptors)}")
    return writes


def _expected_characteristics(profile: ProfilePlan) -> dict[str, CharacteristicPlan]:
    expected = {_btp_uuid(ch.uuid): ch for ch in profile.characteristics}
    if not expected or len(expected) != len(profile.characteristics):
        raise ProfileError("profile must have unique characteristic UUIDs")
    if len({ch.role for ch in profile.characteristics}) != len(expected):
        raise ProfileError("profile must have unique characteristic roles")
    for ch in profile.characteristics:
        descriptors = {_btp_uuid(desc.uuid) for desc in ch.descriptors}
        if CCC_UUID in descriptors or len(descriptors) != len(ch.descriptors):
            raise ProfileError(f"duplicate or managed descriptor on {ch.role}")
    return expected


def _profile_bindings(
    commands: GattCommands,
    profile: ProfilePlan,
    inventory: _Inventory,
    expected: dict[str, CharacteristicPlan],
    provisioning: GattProvisioning | None = None,
) -> tuple[dict[str, int], list[tuple[int, bytes]]] | None:
    """Resolve every write before mutating a resident database. None means absent."""
    table, services = inventory.table, inventory.services
    target = _btp_uuid(profile.service_uuid)
    roots = [handle for handle, service in services.items() if service == target]
    if provisioning is not None:
        # RESET_SERVER removes every dynamic service. Only the built-in GAP and
        # GATT services can safely coexist with the fixture's own service.
        provisioning.exclusive = all(
            service in ("1800", "1801", target) for service in services.values()
        )
    if not roots:
        if any(_btp_uuid(row.uuid) in expected for row in table):
            raise ProfileError("profile characteristics exist outside the requested service")
        return None
    if len(roots) != 1:
        raise ProfileError(
            f"profile root service {profile.service_uuid} appears {len(roots)} times"
        )
    start = next(i for i, row in enumerate(table) if row.handle == roots[0])
    if _btp_uuid(table[start].uuid) != "2800":
        raise ProfileError("profile root must be a primary service")
    end = start + 1
    while end < len(table) and _btp_uuid(table[end].uuid) not in _SERVICE_DECLARATIONS:
        end += 1
    declarations = [i for i in range(start + 1, end) if _btp_uuid(table[i].uuid) == "2803"]
    if len(declarations) != len(expected) or declarations[0] != start + 1:
        raise ProfileError(
            f"profile root service {profile.service_uuid} has an incomplete characteristic topology"
        )

    handles: dict[str, int] = {}
    writes: list[tuple[int, bytes]] = []
    for index, stop in pairwise([*declarations, end]):
        if index + 1 >= stop:
            raise ProfileError("characteristic declaration has no value")
        value = table[index + 1]
        key = _btp_uuid(value.uuid)
        ch = expected.get(key)
        if ch is None or ch.role in handles:
            raise ProfileError(f"unexpected or duplicate characteristic {key}")
        # GATT 0x2803 carries properties, the little-endian value handle and its UUID.
        declaration = _read_declaration(commands, table[index].handle)
        if (
            len(declaration) not in (5, 19)
            or declaration[0] != ch.properties
            or int.from_bytes(declaration[1:3], "little") != value.handle
            or _btp_uuid(_canonical_attribute_uuid(declaration[3:])) != key
            or value.permissions != tester_characteristic_native_permissions(ch.permissions)
        ):
            raise ProfileError(f"invalid characteristic declaration or permissions for {ch.role}")
        handles[ch.role] = value.handle
        writes.append((value.handle, ch.initial_value))

        writes.extend(_descriptor_writes(ch, table[index + 2 : stop]))
    return handles, writes


def _populate_service(commands: GattCommands, profile: ProfilePlan) -> None:
    for characteristic in profile.characteristics:
        commands.add_characteristic(
            0,
            characteristic.properties,
            characteristic.permissions,
            characteristic.uuid,
        )
        try:
            commands.set_value(0, characteristic.initial_value)
        except BtpCommandError as error:
            raise ProfileError(
                f"failed to initialize role {characteristic.role} ({characteristic.uuid}): {error}"
            ) from error
        if characteristic.requires_ccc:
            commands.add_descriptor(0, PERMISSION_READ | PERMISSION_WRITE, CCC_UUID)
        for descriptor in characteristic.descriptors:
            commands.add_descriptor(0, descriptor.permissions, _btp_uuid(descriptor.uuid))
            try:
                commands.set_value(0, descriptor.initial_value)
            except BtpCommandError as error:
                raise ProfileError(
                    f"failed to initialize descriptor {descriptor.uuid} "
                    f"on {characteristic.role}: {error}"
                ) from error


def _require_pending(commands: GattCommands, before: _Inventory) -> None:
    # ADD_SERVICE publishes any previous draft before opening ours. The new
    # service itself must remain invisible until START_SERVER.
    if _Inventory.read(commands) != before:
        raise ProfileError(
            "GATT inventory changed after ADD_SERVICE. A previous pending service may have "
            "registered and the new draft may still be pending. Refusing further changes."
        )


def _start_service(
    commands: GattCommands,
    before: _Inventory,
    service_uuid: str,
    provisioning: GattProvisioning | None = None,
) -> tuple[_Inventory, int]:
    commands.start_server()
    # A rejected START still belongs to the existing rollback path. After an
    # acknowledged START, verify ownership again before allowing a broad reset.
    exclusive = provisioning is not None and provisioning.exclusive
    if provisioning is not None:
        provisioning.exclusive = False
    after = _Inventory.read(commands)
    offset = len(before.table)
    if (
        len(after.table) <= offset
        or after.table[:offset] != before.table
        or _btp_uuid(after.table[offset].uuid) != "2800"
        or after.services != before.services | {after.table[offset].handle: _btp_uuid(service_uuid)}
    ):
        raise ProfileError(f"expected only the new primary service {service_uuid} after start")
    if provisioning is not None:
        provisioning.exclusive = exclusive
    return after, after.table[offset].handle


def _retire_pending(commands: GattCommands, before: _Inventory, service_uuid: str) -> None:
    # Only a confirmed local ADD with no START attempt can reach this path.
    _require_pending(commands, before)
    after, handle = _start_service(commands, before, service_uuid)
    after.check_retained_includes(commands, [handle])
    _remove_verified(commands, handle, before)


def provision(
    commands: GattCommands,
    profile: ProfilePlan,
    provisioning: GattProvisioning | None = None,
) -> dict[str, int]:
    """Provision or attach one fixed profile and return role-to-handle mappings."""
    expected = _expected_characteristics(profile)
    before = _Inventory.read(commands)
    bindings = _profile_bindings(commands, profile, before, expected, provisioning)
    if bindings is not None:
        handles, writes = bindings
        for handle, value in writes:
            commands.set_value(handle, value)
        return handles

    # An unexpected registration invalidates even a previously exclusive inventory.
    exclusive = provisioning is not None and provisioning.exclusive
    if provisioning is not None:
        provisioning.exclusive = False
    commands.add_service(PRIMARY_SERVICE, profile.service_uuid)
    if provisioning is not None:
        provisioning.service_added = True
    _require_pending(commands, before)
    if provisioning is not None:
        provisioning.exclusive = exclusive
    try:
        _populate_service(commands, profile)
    except BaseException as primary:
        # A fixture that supplied provisioning facts owns its existing rollback.
        if provisioning is None:
            try:
                _retire_pending(commands, before, profile.service_uuid)
            except BaseException as cleanup:
                raise BaseExceptionGroup(
                    "GATT provisioning and pending service cleanup failed", [primary, cleanup]
                ) from None
        raise

    after, _ = _start_service(commands, before, profile.service_uuid, provisioning)
    bindings = _profile_bindings(commands, profile, after, expected)
    if bindings is None:
        raise ProfileError(f"profile root service {profile.service_uuid} missing after start")
    return bindings[0]
