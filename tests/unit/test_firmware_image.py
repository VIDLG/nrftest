import hashlib
import json
from dataclasses import replace
from pathlib import Path
from typing import Any, cast

import pytest

from tools.blehub_fixture_policy import (
    MULTIFUNCTION_CAPABILITIES,
    MULTIFUNCTION_SETTINGS,
    validate_blehub_fixture_identity,
    validate_blehub_fixture_request,
)
from tools.config import PROJECT_ROOT
from tools.firmware_image import (
    NOTIFICATION_OBSERVATION_CAPABILITY,
    NOTIFICATION_OBSERVATION_SETTINGS,
    REGRESSION_SETTING,
    FirmwareImageError,
    FirmwareImageRequest,
    ImageDeclaration,
    JsonSource,
    validate_attestation_envelope,
)


def json_object(value: object) -> dict[str, object]:
    """Narrow decoded test JSON without copying identity/snapshot dictionaries."""
    assert isinstance(value, dict)
    fields = cast(dict[object, object], value)
    assert all(isinstance(key, str) for key in fields)
    return cast(dict[str, object], fields)


def load_json_object(path: Path) -> dict[str, object]:
    """Decode synthetic JSON through an object-typed boundary, not implicit Any."""
    return json_object(JsonSource.load(path).document())


def string_list(value: object) -> list[str]:
    """Check mutable JSON capability lists before tests deliberately modify them."""
    assert isinstance(value, list)
    items = cast(list[object], value)
    assert all(isinstance(item, str) for item in items)
    return cast(list[str], items)


def write_fault_source_tree(root: Path) -> None:
    """Minimal synthetic source inventory; never used by live tooling or real builds."""
    from tools.build_firmware import FAULT_SOURCE_REQUIRED_FILES

    for name in sorted(FAULT_SOURCE_REQUIRED_FILES):
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if not path.exists():
            path.write_text(f"synthetic committed source: {name}\n", encoding="utf-8")


def multifunction_document(slot: str = "b") -> dict[str, Any]:
    return {
        "schema_version": 1,
        "image_id": f"nrf-multifunction-rf-v2-{slot}",
        "image_version": "2",
        "board": "nrf52840dk/nrf52840",
        "profile_id": f"blehub-nrf52840-multifunction-v2-{slot}",
        "fixture_role": "multifunction-rf",
        "capabilities": list(MULTIFUNCTION_CAPABILITIES),
        "settings": dict(MULTIFUNCTION_SETTINGS),
    }


def multifunction_profile_document(slot: str = "b") -> dict[str, Any]:
    profile = json.loads((PROJECT_ROOT / "profiles/blehub-nrf-basic-v1.json").read_bytes())
    profile["profile_id"] = f"blehub-nrf52840-multifunction-v2-{slot}"
    profile["advertising"]["local_name"] = f"BleHubMultiRfV2DK{slot.upper()}"
    service = profile["services"][0]
    service["uuid"] = f"fd{'6' if slot == 'a' else '7'}00000-0000-4000-8000-000000000000"
    profile["advertising"]["service_uuids"] = [service["uuid"]]
    service["characteristics"].insert(
        2,
        {
            "role": "indications",
            "uuid": "fff50000-0000-4000-8000-000000000000",
            "properties": ["read", "indicate"],
            "initial_value_hex": "00",
        },
    )
    return profile


def caller_owned_documents(*, fault: bool = False) -> tuple[dict[str, object], dict[str, object]]:
    """Safe non-BleHub input; successful construction is not RF admission."""
    declaration: dict[str, object] = {
        "schema_version": 1,
        "image_id": "lab-image",
        "image_version": "7",
        "board": "nrf52840dk/nrf52840",
        "profile_id": "lab-profile",
        "fixture_role": "diagnostic",
        "capabilities": ["lab-observation"],
        "settings": {
            "CONFIG_BT_TESTING_ATT_FAULT": "y" if fault else "n",
            "CONFIG_BTTESTER_ATT_FAULT": "y" if fault else "n",
            "CONFIG_BTTESTER_BLEHUB_ATTESTATION": "y",
            "CONFIG_BT_MAX_CONN": "1",
            "CONFIG_BT_EATT": "n",
        },
    }
    profile = load_json_object(PROJECT_ROOT / "profiles/blehub-nrf-basic-v1.json")
    profile["profile_id"] = "lab-profile"
    return declaration, profile


@pytest.mark.parametrize("fault", [False, True])
def test_caller_identity_is_buildable_without_blehub_family_admission(
    tmp_path: Path, fault: bool
) -> None:
    declaration, profile = caller_owned_documents(fault=fault)
    declaration_path, profile_path = tmp_path / "image.json", tmp_path / "profile.json"
    _ = declaration_path.write_text(json.dumps(declaration), encoding="utf-8")
    _ = profile_path.write_text(json.dumps(profile), encoding="utf-8")
    request = FirmwareImageRequest.load(declaration_path, profile_path)
    rendered = request.render_attestation_config()
    assert 'CONFIG_BTTESTER_BLEHUB_IMAGE_ID="lab-image"\n' in rendered
    assert 'CONFIG_BTTESTER_BLEHUB_IMAGE_VERSION="7"\n' in rendered
    assert 'CONFIG_BTTESTER_BLEHUB_CAPABILITY_0="lab-observation"\n' in rendered
    assert "CONFIG_BTTESTER_BLEHUB_CAPABILITY_COUNT=1\n" in rendered
    assert 'CONFIG_BTTESTER_BLEHUB_CAPABILITY_15=""\n' in rendered
    assert (f"{REGRESSION_SETTING}=n\n" in rendered) is fault
    with pytest.raises(FirmwareImageError, match="image_id"):
        validate_blehub_fixture_request(request)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("image_id", "nrf-multifunction-rf-v1-b"),
        ("image_id", "nrf-multifunction-rf-v2-c"),
        ("image_version", "1"),
        ("profile_id", "blehub-nrf52840-multifunction-v2-a"),
        ("board", "nrf52840dongle/nrf52840"),
        ("fixture_role", "normal-rf"),
        ("fixture_role", "diagnostic-watchdog"),
        ("fixture_role", "multifunction-fault-rf"),
        ("capabilities", list(MULTIFUNCTION_CAPABILITIES[:-1])),
        ("capabilities", list(reversed(MULTIFUNCTION_CAPABILITIES))),
        ("capabilities", [*MULTIFUNCTION_CAPABILITIES, "cancellation"]),
        ("capabilities", [*MULTIFUNCTION_CAPABILITIES[:-1], "att-read-hold"]),
        ("capabilities", [*MULTIFUNCTION_CAPABILITIES[:-1], "att-write-fault-v1"]),
    ],
)
def test_safe_declaration_does_not_relax_exact_blehub_admission(field: str, value: object) -> None:
    document: dict[str, object] = {**multifunction_document(), field: value}
    _ = ImageDeclaration.from_document(document)
    with pytest.raises(FirmwareImageError):
        validate_blehub_fixture_identity(document)


@pytest.mark.parametrize(
    ("setting", "value"),
    [
        ("CONFIG_BT_MAX_CONN", "2"),
        ("CONFIG_BT_EATT", "y"),
        ("CONFIG_BTTESTER_BLEHUB_ATTESTATION", "n"),
        ("CONFIG_BT_TESTING_ATT_FAULT", "n"),
        (REGRESSION_SETTING, "y"),
        ("CONFIG_UART_CONSOLE", "y"),
        ("CONFIG_BTTESTER_BLEHUB_IMAGE_ID", '"injected"'),
        ("CONFIG_BTTESTER_BLEHUB_CAPABILITY_COUNT", "17"),
        ("CONFIG_BTTESTER_ATT_FAULT\nCONFIG_BT_EATT", "y"),
        ("CONFIG_BTTESTER_ATT_FAULT", "y\nCONFIG_BT_EATT=y"),
        ("CONFIG_BTTESTER_ATT_FAULT", '"y"'),
        ("CONFIG_BT_MAX_CONN", 1),
        ("CONFIG_BT_MAX_CONN", 1.0),
        ("CONFIG_BTTESTER_ATT_FAULT", True),
    ],
)
def test_settings_safety_is_checked_at_parse_and_render_boundaries(
    tmp_path: Path, setting: str, value: object
) -> None:
    document: dict[str, object] = multifunction_document()
    settings = {**json_object(document["settings"]), setting: value}
    with pytest.raises(FirmwareImageError, match="settings"):
        _ = ImageDeclaration.from_document({**document, "settings": settings})
    declaration_path, profile_path = tmp_path / "image.json", tmp_path / "profile.json"
    _ = declaration_path.write_text(json.dumps(document), encoding="utf-8")
    _ = profile_path.write_text(json.dumps(multifunction_profile_document()), encoding="utf-8")
    request = FirmwareImageRequest.load(declaration_path, profile_path)
    # The runtime guard must reject unsafe values even if a typed object was forged.
    forged = replace(
        request.declaration, settings=cast(tuple[tuple[str, str], ...], tuple(settings.items()))
    )
    with pytest.raises(FirmwareImageError, match="settings"):
        _ = replace(request, declaration=forged).render_attestation_config()


@pytest.mark.parametrize("count", [1, 16])
@pytest.mark.parametrize("board", ["nrf52840dk/nrf52840", "nrf52840dongle/nrf52840"])
def test_generic_declaration_retains_supported_board_and_capability_budgets(
    count: int, board: str
) -> None:
    document, _profile = caller_owned_documents()
    document["board"] = board
    document["capabilities"] = [f"{index:02d}" + "é" * 15 for index in range(count)]
    declaration = ImageDeclaration.from_document(document)
    assert len(declaration.capabilities) == count
    for invalid in (["x" * 33], [str(index) for index in range(17)], ["same", "same"]):
        with pytest.raises(FirmwareImageError, match="capabilit"):
            _ = ImageDeclaration.from_document({**document, "capabilities": invalid})


def test_blehub_admission_requires_fault_even_with_exact_family_and_layout(tmp_path: Path) -> None:
    document: dict[str, object] = multifunction_document()
    settings = json_object(document["settings"])
    settings.update({"CONFIG_BT_TESTING_ATT_FAULT": "n", "CONFIG_BTTESTER_ATT_FAULT": "n"})
    declaration_path, profile_path = tmp_path / "image.json", tmp_path / "profile.json"
    _ = declaration_path.write_text(json.dumps(document), encoding="utf-8")
    _ = profile_path.write_text(json.dumps(multifunction_profile_document()), encoding="utf-8")
    request = FirmwareImageRequest.load(declaration_path, profile_path)
    with pytest.raises(FirmwareImageError, match="settings"):
        validate_blehub_fixture_request(request)


@pytest.mark.parametrize("slot", ["a", "b"])
def test_request_snapshots_identity_and_renders_all_sixteen_slots(
    tmp_path: Path, slot: str
) -> None:
    declaration, profile = tmp_path / "image.json", tmp_path / "profile.json"
    declaration_bytes = (json.dumps(multifunction_document(slot)) + "\n").encode()
    profile_bytes = (json.dumps(multifunction_profile_document(slot)) + "\n").encode()
    declaration.write_bytes(declaration_bytes)
    profile.write_bytes(profile_bytes)
    request = FirmwareImageRequest.load(declaration, profile)
    declaration.unlink()
    profile.unlink()
    rendered = request.render_attestation_config()
    for setting, value in MULTIFUNCTION_SETTINGS:
        assert rendered.count(f"{setting}={value}\n") == 1
    assert "CONFIG_BTTESTER_BLEHUB_CAPABILITY_COUNT=11\n" in rendered
    for index in range(16):
        capability = MULTIFUNCTION_CAPABILITIES[index] if index < 11 else ""
        assert f'CONFIG_BTTESTER_BLEHUB_CAPABILITY_{index}="{capability}"\n' in rendered
    assert "CAPABILITY_16=" not in rendered
    assert "READ_HOLD" not in rendered and "att-read-hold" not in rendered
    assert request.render_attestation_config("ab" * 32) == rendered.replace("0" * 64, "ab" * 32)
    assert request.profile.characteristic_for_role("read-write").initial_value == b"\x00"
    provenance = request.provenance()
    declaration_provenance = json_object(provenance["declaration"])
    profile_provenance = json_object(provenance["rf_profile"])
    assert declaration_provenance["sha256"] == hashlib.sha256(declaration_bytes).hexdigest()
    assert profile_provenance["sha256"] == hashlib.sha256(profile_bytes).hexdigest()
    assert profile_provenance["source_path"] == str(profile)


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("extra", "not allowed"),
        ("schema_version", True),
        ("schema_version", 1.0),
        ("schema_version", 2),
        ("image_id", "../unsafe"),
        ("image_version", "unsafe\nCONFIG_BT_EATT=y"),
        ("image_version", 2),
        ("profile_id", 'unsafe"text'),
        ("board", "unsupported/board"),
        ("fixture_role", "unsafe\nrole"),
        ("settings", {}),
        ("settings", {**dict(MULTIFUNCTION_SETTINGS), "CONFIG_BTTESTER_GATT_READ_HOLD": "y"}),
        ("capabilities", []),
        ("capabilities", "normal-rf"),
        ("capabilities", ["normal-rf", {}]),
        ("capabilities", ["unsafe\nCONFIG_BT_EATT=y"]),
        ("capabilities", [*MULTIFUNCTION_CAPABILITIES[:-1], "normal-rf"]),
    ],
)
def test_declaration_rejects_unsafe_shape_or_text(field: str, value: object) -> None:
    with pytest.raises(FirmwareImageError):
        ImageDeclaration.from_document({**multifunction_document(), field: value})


@pytest.mark.parametrize("setting", dict(MULTIFUNCTION_SETTINGS))
@pytest.mark.parametrize("wrong", [None, "wrong", True])
def test_settings_are_exact_strings(setting: str, wrong: object) -> None:
    document = multifunction_document()
    if wrong is None:
        document["settings"].pop(setting)
    else:
        document["settings"][setting] = wrong
    with pytest.raises(FirmwareImageError, match="settings"):
        ImageDeclaration.from_document(document)


@pytest.mark.parametrize("missing", list(multifunction_document()))
def test_declaration_requires_exact_fields(missing: str) -> None:
    document = multifunction_document()
    del document[missing]
    with pytest.raises(FirmwareImageError, match="exactly"):
        ImageDeclaration.from_document(document)


@pytest.mark.parametrize("raw", [[], None, "image"])
def test_declaration_root_must_be_an_object(raw: object) -> None:
    with pytest.raises(FirmwareImageError):
        ImageDeclaration.from_document(raw)


@pytest.mark.parametrize(
    "image_id",
    ["../other", "/absolute", "a/b", "a\\b", ".", "..", "a.b", "A", "a ", "con", "lpt1", "a" * 129],
)
def test_image_id_is_a_strict_safe_directory(image_id: str) -> None:
    with pytest.raises(FirmwareImageError, match="image_id"):
        ImageDeclaration.from_document({**multifunction_document(), "image_id": image_id})


@pytest.mark.parametrize(
    "mutation",
    [
        "profile-id",
        "two-services",
        "advertisement",
        "name",
        "roles",
        "initial",
        "unreadable",
        "true",
        "integer",
        "string",
        "updates",
        "indications",
        "read-only",
        "write-only",
        "context",
        "false",
        "missing",
    ],
)
def test_profile_requires_normal_five_roles_without_read_authorization(
    tmp_path: Path, mutation: str
) -> None:
    profile = multifunction_profile_document()
    chars = profile["services"][0]["characteristics"]
    if mutation == "profile-id":
        profile["profile_id"] = "different-profile"
    elif mutation == "two-services":
        profile["services"] *= 2
    elif mutation == "advertisement":
        profile["advertising"]["service_uuids"] = []
    elif mutation == "name":
        profile["advertising"]["local_name"] = "bad\nCONFIG_BTTESTER_ATT_FAULT=n"
    elif mutation == "roles":
        chars.pop(2)
    elif mutation == "initial":
        chars[0]["initial_value_hex"] = "01"
    elif mutation == "unreadable":
        chars[0]["properties"].remove("read")
    elif mutation == "context":
        profile["advertising"]["read_authorization"] = False
    elif mutation in {"true", "false", "integer", "string"}:
        chars[0]["read_authorization"] = {
            "true": True,
            "false": False,
            "integer": 1,
            "string": "true",
        }[mutation]
    elif mutation != "missing":
        next(item for item in chars if item["role"] == mutation)["read_authorization"] = True
    declaration_path, profile_path = tmp_path / "image.json", tmp_path / "profile.json"
    declaration_path.write_text(json.dumps(multifunction_document()), encoding="utf-8")
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    if mutation in {"false", "missing"}:
        validate_blehub_fixture_request(FirmwareImageRequest.load(declaration_path, profile_path))
    else:
        with pytest.raises(FirmwareImageError):
            request = FirmwareImageRequest.load(declaration_path, profile_path)
            validate_blehub_fixture_request(request)


@pytest.mark.parametrize("slot", ["a", "b"])
def test_notification_observation_request_is_exact_and_preserves_notify_multiple(
    tmp_path: Path, slot: str
) -> None:
    document = multifunction_document(slot)
    capability = NOTIFICATION_OBSERVATION_CAPABILITY
    assert capability == "notification-tx-observation-v1" and len(capability.encode()) == 30
    document["capabilities"].append(capability)
    document["settings"].update(NOTIFICATION_OBSERVATION_SETTINGS)
    declaration, profile = tmp_path / "image.json", tmp_path / "profile.json"
    declaration.write_text(json.dumps(document), encoding="utf-8")
    profile.write_text(json.dumps(multifunction_profile_document(slot)), encoding="utf-8")
    request = FirmwareImageRequest.load(declaration, profile)
    validate_blehub_fixture_request(request)
    rendered = request.render_attestation_config()
    assert "CONFIG_BTTESTER_BLEHUB_CAPABILITY_COUNT=12\n" in rendered
    assert f'CONFIG_BTTESTER_BLEHUB_CAPABILITY_11="{capability}"\n' in rendered
    for key, value in NOTIFICATION_OBSERVATION_SETTINGS:
        assert f"{key}={value}\n" in rendered
    assert "CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER=" not in rendered
    assert (
        validate_attestation_envelope({**document, "local_name": request.profile.local_name})
        <= 1019
    )

    for observed in (False, True):
        base = multifunction_document(slot)
        if observed:
            base["capabilities"].append(capability)
            base["settings"].update(NOTIFICATION_OBSERVATION_SETTINGS)
        # Safe generic switches cannot silently widen named RF admission.
        for key, value in (
            (REGRESSION_SETTING, "n"),
            ("CONFIG_BTTESTER_NOTIFY_OBSERVATION", "n"),
            ("CONFIG_BT_GATT_NOTIFY_MULTIPLE", "y"),
            ("CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS", "1"),
        ):
            settings = {**base["settings"], key: value}
            if settings == base["settings"] or (not observed and key == REGRESSION_SETTING):
                continue
            declaration.write_text(json.dumps({**base, "settings": settings}), encoding="utf-8")
            with pytest.raises(FirmwareImageError):
                validate_blehub_fixture_request(FirmwareImageRequest.load(declaration, profile))


@pytest.mark.parametrize(
    "capabilities",
    [
        [
            *MULTIFUNCTION_CAPABILITIES[:index],
            NOTIFICATION_OBSERVATION_CAPABILITY,
            *MULTIFUNCTION_CAPABILITIES[index:],
        ]
        for index in range(len(MULTIFUNCTION_CAPABILITIES))
    ]
    + [
        [*MULTIFUNCTION_CAPABILITIES, NOTIFICATION_OBSERVATION_CAPABILITY, extra]
        for extra in (
            "unknown",
            "notification-tx-observation-v2",
            "notification-tx-observation-v1x",
        )
    ]
    + [
        [
            *MULTIFUNCTION_CAPABILITIES[:index],
            MULTIFUNCTION_CAPABILITIES[index + 1],
            MULTIFUNCTION_CAPABILITIES[index],
            *MULTIFUNCTION_CAPABILITIES[index + 2 :],
            NOTIFICATION_OBSERVATION_CAPABILITY,
        ]
        for index in range(len(MULTIFUNCTION_CAPABILITIES) - 1)
    ],
)
def test_observer_does_not_admit_reordering_or_unknown_supersets(capabilities: list[str]) -> None:
    with pytest.raises(FirmwareImageError, match="exact ordered eleven"):
        validate_blehub_fixture_identity({**multifunction_document(), "capabilities": capabilities})


@pytest.mark.parametrize("capability", [False, True])
@pytest.mark.parametrize("enabled", [False, True])
def test_notification_capability_must_match_requested_config(
    capability: bool, enabled: bool
) -> None:
    document = multifunction_document()
    if capability:
        document["capabilities"].append(NOTIFICATION_OBSERVATION_CAPABILITY)
    if enabled:
        document["settings"].update(NOTIFICATION_OBSERVATION_SETTINGS)
    if capability != enabled:
        with pytest.raises(FirmwareImageError, match="capability must match"):
            ImageDeclaration.from_document(document)
    else:
        ImageDeclaration.from_document(document)


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("CONFIG_BTTESTER_NOTIFY_OBSERVATION", "y\nCONFIG_BT_EATT=y"),
        ("CONFIG_BT_GATT_NOTIFY_MULTIPLE", "n"),
        ("CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS", "0"),
        ("CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS", "2"),
        ("CONFIG_BT_GATT_NOTIFY_MULTIPLE_FLUSH_MS", 1),
        ("CONFIG_BT_TESTING_ATT_NOTIFY_OBSERVER", "y"),
        ("CONFIG_BTTESTER_NOTIFY_UNKNOWN", "y"),
    ]
    + [(key, None) for key, _ in NOTIFICATION_OBSERVATION_SETTINGS],
)
def test_observation_settings_remain_bounded(key: str, value: object) -> None:
    document = multifunction_document()
    document["capabilities"].append(NOTIFICATION_OBSERVATION_CAPABILITY)
    document["settings"].update(NOTIFICATION_OBSERVATION_SETTINGS)
    if value is None:
        document["settings"].pop(key)
    else:
        document["settings"][key] = value
    with pytest.raises(FirmwareImageError):
        ImageDeclaration.from_document(document)


def test_observer_requires_existing_fault_safety() -> None:
    document = multifunction_document()
    document["capabilities"].append(NOTIFICATION_OBSERVATION_CAPABILITY)
    document["settings"].update(NOTIFICATION_OBSERVATION_SETTINGS)
    document["settings"].update(
        {"CONFIG_BT_TESTING_ATT_FAULT": "n", "CONFIG_BTTESTER_ATT_FAULT": "n"}
    )
    with pytest.raises(FirmwareImageError, match="require the fault engine"):
        ImageDeclaration.from_document(document)


def envelope() -> dict[str, Any]:
    return {**multifunction_document(), "local_name": "Fixture"}


def test_attestation_byte_budget_accepts_exact_limits_without_truncation() -> None:
    identity = envelope()
    for field in ("image_id", "image_version", "board", "profile_id", "local_name"):
        identity[field] = "é" * 32
    identity["capabilities"] = [str(index).zfill(2) + "é" * 15 for index in range(16)]
    assert validate_attestation_envelope(identity) == 75 + 320 + 16 + 512 == 923
    assert all(len(value.encode()) == 32 for value in identity["capabilities"])
    identity["local_name"] += "é"
    with pytest.raises(FirmwareImageError, match="320 UTF-8 bytes"):
        validate_attestation_envelope(identity)


@pytest.mark.parametrize(
    "mutation", ["count", "name", "duplicate", "surrogate", "control", "quote", "empty", "type"]
)
def test_attestation_envelope_rejects_oversize_or_unsafe_names(mutation: str) -> None:
    identity = envelope()
    identity["capabilities"] = {
        "count": [str(index) for index in range(17)],
        "name": ["é" * 16 + "x"],
        "duplicate": ["same", "same"],
        "surrogate": ["\ud800"],
        "control": ["bad\x00name"],
        "quote": ['bad"name'],
        "empty": [],
        "type": [1],
    }[mutation]
    with pytest.raises(FirmwareImageError):
        validate_attestation_envelope(identity)


@pytest.mark.parametrize(
    "content", [b'{"schema_version":1,"schema_version":1}', b'{"value":NaN}', b"\xff", b"{"]
)
def test_json_source_rejects_ambiguous_or_invalid_json(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "image.json"
    path.write_bytes(content)
    with pytest.raises(FirmwareImageError):
        JsonSource.load(path).document()


def test_request_rejects_aggregate_text_overflow_before_rendering(tmp_path: Path) -> None:
    document = multifunction_document("a")
    profile = multifunction_profile_document("a")
    fixed_size = sum(
        len(document[field].encode())
        for field in ("image_id", "image_version", "board", "profile_id")
    )
    remaining = 320 - fixed_size
    local_name = "é" * (remaining // 2) + "x" * (remaining % 2)
    profile["advertising"]["local_name"] = local_name
    declaration_path, profile_path = tmp_path / "image.json", tmp_path / "profile.json"
    declaration_path.write_text(json.dumps(document), encoding="utf-8")
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    request = FirmwareImageRequest.load(declaration_path, profile_path)
    assert (
        f'CONFIG_BTTESTER_BLEHUB_LOCAL_NAME="{local_name}"\n' in request.render_attestation_config()
    )
    profile["advertising"]["local_name"] += "x"
    profile_path.write_text(json.dumps(profile), encoding="utf-8")
    with pytest.raises(FirmwareImageError, match="320 UTF-8 bytes"):
        FirmwareImageRequest.load(declaration_path, profile_path)
