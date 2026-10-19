import hashlib
import json
from contextlib import contextmanager
from copy import copy
from dataclasses import dataclass, field
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from host.nrftest import resource_lease
from host.nrftest.resource_lease import DeviceLease, ResourceLeaseError
from tests.unit.test_firmware_image import (
    json_object,
    load_json_object,
    multifunction_document,
    multifunction_profile_document,
    string_list,
    write_fault_source_tree,
)
from tools import build_firmware as firmware
from tools import flash_dk_firmware as flash_module
from tools import provision_dk_firmware as provision
from tools.blehub_fixture_policy import MULTIFUNCTION_CAPABILITIES
from tools.build_firmware import NRF52840DK_TARGET
from tools.config import ResolvedValue
from tools.firmware_image import NOTIFICATION_OBSERVATION_CAPABILITY
from tools.flash_dk_firmware import DkFirmwareSnapshot
from tools.provision_dk_firmware import ProvisionError, assert_attestation_matches_contract
from tools.setup_upstream import load_upstream_pins

IDENTITY = {
    "image_id": "nrf-multifunction-rf-v2-a",
    "image_version": "2",
    "image_sha256": "ab" * 32,
    "board": "nrf52840dk/nrf52840",
    "profile_id": "blehub-nrf52840-multifunction-v2-a",
    "service_uuid": "fd600000-0000-4000-8000-000000000000",
    "local_name": "BleHubMultiRfV2DKA",
}


def _write_documents(tmp_path: Path) -> tuple[Path, Path]:
    contract = tmp_path / "contract.json"
    attestation = tmp_path / "attestation.json"
    contract.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "fixture_role": "multifunction-rf",
                **IDENTITY,
                "capabilities": list(MULTIFUNCTION_CAPABILITIES),
            }
        ),
        encoding="utf-8",
    )
    attestation.write_text(
        json.dumps(
            {
                "schema_version": 1,
                **IDENTITY,
                "capabilities": list(MULTIFUNCTION_CAPABILITIES),
            }
        ),
        encoding="utf-8",
    )
    return contract, attestation


def test_installed_attestation_matches_contract(tmp_path: Path) -> None:
    contract, attestation = _write_documents(tmp_path)

    assert_attestation_matches_contract(contract, attestation)


@pytest.mark.parametrize("expected_observer", [False, True])
@pytest.mark.parametrize("installed_observer", [False, True])
def test_reviewed_capability_variants_must_match_exactly(
    tmp_path: Path, expected_observer: bool, installed_observer: bool
) -> None:
    contract, attestation = _write_documents(tmp_path)
    for path, observed in ((contract, expected_observer), (attestation, installed_observer)):
        document = json.loads(path.read_text(encoding="utf-8"))
        if observed:
            document["capabilities"].append(NOTIFICATION_OBSERVATION_CAPABILITY)
        path.write_text(json.dumps(document), encoding="utf-8")
    if expected_observer == installed_observer:
        assert_attestation_matches_contract(contract, attestation)
    else:
        with pytest.raises(ProvisionError, match="capabilities"):
            assert_attestation_matches_contract(contract, attestation)


def test_wrong_image_fails_closed(tmp_path: Path) -> None:
    contract, attestation = _write_documents(tmp_path)
    document = json.loads(attestation.read_text(encoding="utf-8"))
    document["image_sha256"] = "cd" * 32
    attestation.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ProvisionError, match="image_sha256"):
        assert_attestation_matches_contract(contract, attestation)


def test_missing_capability_fails_closed(tmp_path: Path) -> None:
    contract, attestation = _write_documents(tmp_path)
    document = json.loads(attestation.read_text(encoding="utf-8"))
    document["capabilities"] = ["diagnostic-btp"]
    attestation.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ProvisionError, match="capabilities"):
        assert_attestation_matches_contract(contract, attestation)


@dataclass
class ProvisionCase:
    settings: dict[str, ResolvedValue]
    confirmed_sha256: str
    contract: Path
    attestation: Path
    manifest: Path
    installed: dict[str, object]
    calls: list[str] = field(default_factory=list)
    leases: list[DeviceLease] = field(default_factory=list)
    snapshots: list[DkFirmwareSnapshot] = field(default_factory=list)

    def run(
        self, confirmed_sha256: str | None = None, *, manifest_path: Path | None = None
    ) -> Path:
        return provision.provision_dk(
            self.settings,
            confirmed_sha256=self.confirmed_sha256
            if confirmed_sha256 is None
            else confirmed_sha256,
            contract_path=self.contract,
            attestation_path=self.attestation,
            manifest_path=manifest_path,
        )

    def report(self) -> dict[str, object]:
        reports = Path(str(self.settings["reports_dir"].value)) / "firmware-provision-dk"
        paths = list(reports.glob("*.json"))
        assert len(paths) == 1
        return json.loads(paths[0].read_text(encoding="utf-8"))


@pytest.fixture
def provision_case(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> ProvisionCase:
    monkeypatch.setattr(resource_lease, "RESOURCE_LOCK_ROOT", tmp_path / "leases")

    def forbidden_programmer(*args: object, **kwargs: object) -> None:
        pytest.fail("unit tests must never construct a hardware programmer")

    monkeypatch.setattr(flash_module, "PyLinkFirmwareProgrammer", forbidden_programmer)
    monkeypatch.setattr(
        provision.list_ports,
        "comports",
        lambda: [
            SimpleNamespace(
                device="/mock/dk",
                description="mock DK",
                hwid="mock",
                vid=0x1366,
                pid=0x1061,
                serial_number="0001050252028",
            )
        ],
    )
    contract, attestation = _write_documents(tmp_path)
    installed = json.loads(attestation.read_text(encoding="utf-8"))
    attestation.unlink()
    build_dir = tmp_path / "build"
    build_root = build_dir / NRF52840DK_TARGET.output_directory
    hex_path = build_root / "zephyr" / "zephyr.hex"
    hex_path.parent.mkdir(parents=True)
    hex_bytes = b"mock firmware HEX; no programmer is invoked"
    hex_path.write_bytes(hex_bytes)
    confirmed_sha256 = hashlib.sha256(hex_bytes).hexdigest()
    source = tmp_path / "source"
    write_fault_source_tree(source)
    pins = load_upstream_pins()
    with patch.object(
        firmware,
        "_git_bytes",
        side_effect=lambda _root, *args: (
            pins.zephyr.commit.encode() if args[0] == "rev-parse" else b""
        ),
    ):
        inputs = firmware._capture_build_inputs(source, NRF52840DK_TARGET, pins.zephyr.commit)
    manifest = build_root / "nrftest-build-manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "target": NRF52840DK_TARGET.name,
                "board": NRF52840DK_TARGET.board,
                "zephyr": {
                    "repository": load_upstream_pins().zephyr.repository,
                    "commit": load_upstream_pins().zephyr.commit,
                    "source_audit": inputs.provenance(),
                },
                "artifacts": [{"path": "zephyr/zephyr.hex", "sha256": confirmed_sha256}],
                "inputs": {
                    "config": {"path": "firmware/app/nrf52840dk.conf", "sha256": "12" * 32},
                    "overlay": {"path": "firmware/app/nrf52840dk.overlay", "sha256": "34" * 32},
                    "tester_patch": None,
                },
                "attestation": {
                    "normalized_image_sha256": installed["image_sha256"],
                    "installed_identity": installed,
                    "profile_path": "firmware/app/profile.conf",
                    "profile_sha256": "56" * 32,
                    "generated_config_path": "blehub-attestation.conf",
                    "generated_config_sha256": "78" * 32,
                },
            }
        ),
        encoding="utf-8",
    )
    case = ProvisionCase(
        settings={
            "build_dir": ResolvedValue(str(build_dir), "test"),
            "reports_dir": ResolvedValue(str(tmp_path / "reports"), "test"),
            "debugger_serial": ResolvedValue("1050252028", "test"),
            "device_serial": ResolvedValue("001050252028", "test"),
        },
        confirmed_sha256=confirmed_sha256,
        contract=contract,
        attestation=attestation,
        manifest=manifest,
        installed=installed,
    )

    def flash(
        settings: dict[str, ResolvedValue],
        confirmed_sha256: str,
        *,
        lease: DeviceLease,
        snapshot: DkFirmwareSnapshot,
        manifest_path: Path | None = None,
    ) -> None:
        assert settings is case.settings
        if manifest_path is not None:
            assert snapshot.original_manifest_path == manifest_path
            assert snapshot.original_hex_path == manifest_path.parent / "zephyr" / "zephyr.hex"
        assert confirmed_sha256 == case.confirmed_sha256
        lease.require("jlink", "1050252028")
        snapshot.verify(confirmed_sha256)
        case.leases.append(lease)
        case.snapshots.append(snapshot)
        case.calls.append("flash")

    def capture(
        settings: dict[str, ResolvedValue],
        *,
        output_path: Path,
        port_name: str,
        lease: DeviceLease,
    ) -> Path:
        assert settings["debugger_serial"] == case.settings["debugger_serial"]
        assert settings["device_serial"].value == "0001050252028"
        assert port_name == "/mock/dk"
        assert output_path == case.attestation
        lease.require("jlink", "1050252028")
        case.leases.append(lease)
        case.calls.append("attest")
        output_path.write_text(json.dumps(case.installed), encoding="utf-8")
        return tmp_path / "mock-attestation-report.json"

    monkeypatch.setattr(provision, "flash_dk_firmware", flash)
    monkeypatch.setattr(provision, "run_attestation", capture)
    return case


@pytest.mark.parametrize("mismatch", ["contract", "installed"])
def test_variant_mismatch_rejects_before_flash_or_after_attestation(
    provision_case: ProvisionCase, mismatch: str
) -> None:
    case = provision_case
    if mismatch == "contract":
        document = json.loads(case.contract.read_text(encoding="utf-8"))
        document["capabilities"].append(NOTIFICATION_OBSERVATION_CAPABILITY)
        case.contract.write_text(json.dumps(document), encoding="utf-8")
    else:
        case.installed["capabilities"] = [
            *MULTIFUNCTION_CAPABILITIES,
            NOTIFICATION_OBSERVATION_CAPABILITY,
        ]
    with pytest.raises(ProvisionError, match="capabilities"):
        case.run()
    assert case.calls == ([] if mismatch == "contract" else ["flash", "attest"])
    report = case.report()
    assert report["outcome"] == "failure"
    assert report["phase"] == ("preflight" if mismatch == "contract" else "contract_verify")


def test_contract_and_attestation_b_cannot_authorize_manifest_a(
    provision_case: ProvisionCase,
) -> None:
    case = provision_case
    contract = json.loads(case.contract.read_text(encoding="utf-8"))
    contract["image_sha256"] = "cd" * 32
    case.contract.write_text(json.dumps(contract), encoding="utf-8")
    case.installed["image_sha256"] = "cd" * 32
    case.attestation.write_text(json.dumps(case.installed), encoding="utf-8")
    assert_attestation_matches_contract(case.contract, case.attestation)

    with pytest.raises(ProvisionError, match="image_sha256"):
        case.run()

    assert case.calls == []
    assert case.report()["outcome"] == "failure"


@pytest.mark.parametrize("attestation", [None, {"normalized_image_sha256": "ab" * 32}])
def test_normal_and_old_manifests_reject_before_flash(
    provision_case: ProvisionCase, attestation: object
) -> None:
    case = provision_case
    manifest = json.loads(case.manifest.read_text(encoding="utf-8"))
    manifest["attestation"] = attestation
    case.manifest.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ProvisionError, match="installed_identity"):
        case.run()

    assert case.calls == []
    assert case.report()["outcome"] == "failure"


@pytest.mark.parametrize(
    ("field", "value", "message"),
    [
        ("image_sha256", "cd" * 32, "disagrees with normalized hash"),
        ("image_sha256", "not-a-hash", "not canonical"),
        ("board", "nrf52840dongle/nrf52840", "not the DK board"),
        ("schema_version", True, "schema_version"),
        ("capabilities", ["att-read-hold", 1], "only strings"),
    ],
)
def test_invalid_manifest_identity_rejects_before_flash(
    provision_case: ProvisionCase, field: str, value: object, message: str
) -> None:
    case = provision_case
    manifest = json.loads(case.manifest.read_text(encoding="utf-8"))
    manifest["attestation"]["installed_identity"][field] = value
    case.manifest.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ProvisionError, match=message):
        case.run()

    assert case.calls == []


def test_contract_missing_manifest_capability_rejects_before_flash(
    provision_case: ProvisionCase,
) -> None:
    case = provision_case
    contract = json.loads(case.contract.read_text(encoding="utf-8"))
    contract["capabilities"].append("unsupported-capability")
    case.contract.write_text(json.dumps(contract), encoding="utf-8")

    with pytest.raises(ProvisionError, match="capabilities"):
        case.run()

    assert case.calls == []


def test_hex_confirmation_is_validated_before_flash(provision_case: ProvisionCase) -> None:
    with pytest.raises(ProvisionError, match="HEX confirmation mismatch"):
        provision_case.run(confirmed_sha256="ff" * 32)

    assert provision_case.calls == []


def test_manifest_change_during_hex_snapshot_keeps_original_identity(
    provision_case: ProvisionCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = provision_case
    original_hash = hashlib.sha256(case.manifest.read_bytes()).hexdigest()
    read_bytes = flash_module._read_stable_bytes

    def read_then_change_manifest(path: Path) -> bytes:
        content = read_bytes(path)
        if path == case.manifest.parent / "zephyr" / "zephyr.hex":
            replacement = json.loads(case.manifest.read_text(encoding="utf-8"))
            replacement["attestation"]["installed_identity"]["image_sha256"] = "cd" * 32
            case.manifest.write_text(json.dumps(replacement), encoding="utf-8")
        return content

    monkeypatch.setattr(flash_module, "_read_stable_bytes", read_then_change_manifest)

    case.run()

    assert case.calls == ["flash", "attest"]
    assert case.report()["manifest_sha256"] == original_hash
    assert (
        json_object(case.report()["expected_identity"])["image_sha256"] == IDENTITY["image_sha256"]
    )


def test_changed_hex_is_rejected_before_flash(provision_case: ProvisionCase) -> None:
    case = provision_case
    (case.manifest.parent / "zephyr" / "zephyr.hex").write_bytes(b"changed")

    with pytest.raises(ProvisionError, match="HEX changed after validation"):
        case.run()

    assert case.calls == []


@pytest.mark.parametrize(
    "field",
    [
        "image_id",
        "image_version",
        "image_sha256",
        "board",
        "profile_id",
        "service_uuid",
        "local_name",
    ],
)
def test_wrong_postflash_identity_fails(provision_case: ProvisionCase, field: str) -> None:
    case = provision_case
    case.installed[field] = "cd" * 32 if field == "image_sha256" else "wrong-identity"

    with pytest.raises(ProvisionError, match=field):
        case.run()

    assert case.calls == ["flash", "attest"]
    assert case.report()["outcome"] == "failure"


@pytest.mark.parametrize(
    "capabilities",
    [
        ["att-read-hold", "diagnostic-btp"],
        ["att-read-hold", "diagnostic-btp", "gatt-reset", "unexpected-capability"],
    ],
)
def test_postflash_capabilities_must_equal_manifest_set(
    provision_case: ProvisionCase, capabilities: list[str]
) -> None:
    case = provision_case
    case.installed["capabilities"] = capabilities

    with pytest.raises(ProvisionError, match="capabilities"):
        case.run()

    assert case.calls == ["flash", "attest"]
    assert case.report()["outcome"] == "failure"


@pytest.mark.parametrize("mutation", [None, "missing", "extra", "reorder", "duplicate", "contract"])
def test_multifunction_provision_accepts_manifest_and_requires_exact_ordered_capabilities(
    provision_case: ProvisionCase, mutation: str | None
) -> None:
    case = provision_case
    declaration = multifunction_document()
    profile = multifunction_profile_document()
    declared_capabilities = string_list(declaration["capabilities"])
    identity: dict[str, object] = {
        **case.installed,
        "image_id": declaration["image_id"],
        "profile_id": declaration["profile_id"],
        "local_name": profile["advertising"]["local_name"],
        "service_uuid": profile["services"][0]["uuid"],
        "capabilities": declared_capabilities,
    }
    manifest = json.loads(case.manifest.read_bytes())
    manifest["image_request"] = declaration
    manifest["attestation"]["installed_identity"] = identity
    manifest["zephyr"] = {
        **manifest["zephyr"],
    }
    case.manifest.write_text(json.dumps(manifest), encoding="utf-8")
    contract = {**identity, "fixture_role": "multifunction-rf"}
    if mutation == "contract":
        contract["capabilities"] = declared_capabilities[:-1]
    case.contract.write_text(json.dumps(contract), encoding="utf-8")
    installed_capabilities = list(declared_capabilities)
    case.installed = {**identity, "capabilities": installed_capabilities}
    if mutation == "missing":
        installed_capabilities.pop()
    elif mutation == "extra":
        installed_capabilities.append("diagnostic-btp")
    elif mutation == "reorder":
        installed_capabilities.reverse()
    elif mutation == "duplicate":
        installed_capabilities.append("normal-rf")
    if mutation is None:
        case.run(manifest_path=case.manifest)
        assert case.calls == ["flash", "attest"]  # Both are mocks, never a hardware programmer.
        assert case.report()["manifest_zephyr_source"] == manifest["zephyr"]
        assert case.report()["installed_identity"] == identity
    else:
        with pytest.raises(ProvisionError, match="capabilities"):
            case.run(manifest_path=case.manifest)
        assert case.calls == ([] if mutation == "contract" else ["flash", "attest"])


def test_happy_provision_reports_bound_identity_and_input_hashes(
    provision_case: ProvisionCase,
) -> None:
    case = provision_case
    expected = json.loads(case.manifest.read_text(encoding="utf-8"))["attestation"][
        "installed_identity"
    ]
    manifest_hash = hashlib.sha256(case.manifest.read_bytes()).hexdigest()
    contract_hash = hashlib.sha256(case.contract.read_bytes()).hexdigest()

    report_path = case.run(confirmed_sha256=" " + case.confirmed_sha256.upper() + " ")

    assert report_path.is_file()
    assert case.calls == ["flash", "attest"]
    report = case.report()
    assert report["outcome"] == "passed"
    assert report["confirmed_hex_sha256"] == case.confirmed_sha256
    assert report["normalized_image_sha256"] == IDENTITY["image_sha256"]
    assert report["manifest_sha256"] == manifest_hash
    assert report["contract_sha256"] == contract_hash
    assert report["expected_identity"] == expected
    assert report["installed_identity"] == case.installed
    contract_snapshot = json_object(report["contract_snapshot"])
    manifest_inputs = json_object(report["manifest_inputs"])
    attestation_inputs = json_object(report["attestation_inputs"])
    assert contract_snapshot["capabilities"] == list(MULTIFUNCTION_CAPABILITIES)
    assert json_object(manifest_inputs["config"])["sha256"] == "12" * 32
    assert json_object(manifest_inputs["overlay"])["sha256"] == "34" * 32
    assert attestation_inputs["profile_sha256"] == "56" * 32
    assert attestation_inputs["generated_config_sha256"] == "78" * 32
    assert report["device_identity"] == "jlink:1050252028"
    assert len(case.leases) == 2
    assert case.leases[0] is case.leases[1]
    assert not case.leases[0].active
    assert not case.snapshots[0].hex_path.exists()
    with DeviceLease("jlink", "001050252028", purpose="after-provision"):
        pass


@pytest.mark.parametrize("return_wrong_identity", [False, True])
def test_contract_changes_after_preflight_do_not_change_expected_identity(
    provision_case: ProvisionCase,
    monkeypatch: pytest.MonkeyPatch,
    return_wrong_identity: bool,
) -> None:
    case = provision_case
    original_contract = json.loads(case.contract.read_text(encoding="utf-8"))
    original_hash = hashlib.sha256(case.contract.read_bytes()).hexdigest()

    def flash(
        settings: dict[str, ResolvedValue],
        confirmed_sha256: str,
        *,
        lease: DeviceLease,
        snapshot: DkFirmwareSnapshot,
        manifest_path: Path | None = None,
    ) -> None:
        lease.require("jlink", "1050252028")
        snapshot.verify(confirmed_sha256)
        case.calls.append("flash")
        replacement = {**original_contract, "image_sha256": "cd" * 32}
        case.contract.write_text(json.dumps(replacement), encoding="utf-8")
        if return_wrong_identity:
            case.installed["image_sha256"] = "cd" * 32

    monkeypatch.setattr(provision, "flash_dk_firmware", flash)

    if return_wrong_identity:
        with pytest.raises(ProvisionError, match="image_sha256"):
            case.run()
    else:
        case.run()

    assert case.calls == ["flash", "attest"]
    report = case.report()
    assert report["outcome"] == ("failure" if return_wrong_identity else "passed")
    assert report["contract_snapshot"] == original_contract
    assert report["contract_sha256"] == original_hash


def test_manifest_changes_after_preflight_do_not_change_expected_identity(
    provision_case: ProvisionCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    case = provision_case
    original_hash = hashlib.sha256(case.manifest.read_bytes()).hexdigest()

    def flash(
        settings: dict[str, ResolvedValue],
        confirmed_sha256: str,
        *,
        lease: DeviceLease,
        snapshot: DkFirmwareSnapshot,
        manifest_path: Path | None = None,
    ) -> None:
        lease.require("jlink", "1050252028")
        snapshot.verify(confirmed_sha256)
        case.calls.append("flash")
        replacement = json.loads(case.manifest.read_text(encoding="utf-8"))
        replacement["attestation"]["normalized_image_sha256"] = "cd" * 32
        replacement["attestation"]["installed_identity"]["image_sha256"] = "cd" * 32
        case.manifest.write_text(json.dumps(replacement), encoding="utf-8")
        case.installed["image_sha256"] = "cd" * 32

    monkeypatch.setattr(provision, "flash_dk_firmware", flash)

    with pytest.raises(ProvisionError, match="image_sha256"):
        case.run()

    assert case.calls == ["flash", "attest"]
    report = case.report()
    assert report["manifest_sha256"] == original_hash
    assert json_object(report["expected_identity"])["image_sha256"] == IDENTITY["image_sha256"]


@pytest.mark.parametrize("failure_stage", [None, "snapshot", "preflight", "flash", "attest"])
def test_one_lease_covers_every_stage_and_releases_on_failure(
    provision_case: ProvisionCase,
    monkeypatch: pytest.MonkeyPatch,
    failure_stage: str | None,
) -> None:
    case = provision_case
    held: list[DeviceLease] = []
    stages: list[str] = []
    acquire = DeviceLease.acquire
    snapshot_context = provision.snapshot_dk_firmware
    preflight = provision._preflight
    flash = provision.flash_dk_firmware
    attest = provision.run_attestation

    def record_acquire(lease: DeviceLease) -> None:
        acquire(lease)
        held.append(lease)

    def check(stage: str) -> None:
        assert len(held) == 1
        held[0].require("jlink", "0001050252028")
        with (
            pytest.raises(ResourceLeaseError, match="busy"),
            DeviceLease("jlink", "001050252028", purpose=f"competing-{stage}"),
        ):
            pytest.fail("competing lease acquired")
        stages.append(stage)
        if stage == failure_stage:
            raise RuntimeError(f"injected {stage} failure")

    @contextmanager
    def snapshot(
        settings: dict[str, ResolvedValue],
        confirmed_sha256: str,
        *,
        manifest_path: Path | None = None,
    ):
        check("snapshot")
        assert manifest_path == case.manifest
        with snapshot_context(settings, confirmed_sha256, manifest_path=manifest_path) as value:
            try:
                yield value
            finally:
                held[0].require("jlink", "1050252028")

    def checked_preflight(*args, **kwargs):
        check("preflight")
        return preflight(*args, **kwargs)

    def checked_flash(*args, **kwargs):
        check("flash")
        assert kwargs["manifest_path"] == case.manifest
        assert kwargs["lease"] is held[0]
        return flash(*args, **kwargs)

    def checked_attest(*args, **kwargs):
        check("attest")
        assert kwargs["lease"] is held[0]
        return attest(*args, **kwargs)

    monkeypatch.setattr(DeviceLease, "acquire", record_acquire)
    monkeypatch.setattr(provision, "snapshot_dk_firmware", snapshot)
    monkeypatch.setattr(provision, "_preflight", checked_preflight)
    monkeypatch.setattr(provision, "flash_dk_firmware", checked_flash)
    monkeypatch.setattr(provision, "run_attestation", checked_attest)

    if failure_stage is None:
        case.run(manifest_path=case.manifest)
    else:
        with pytest.raises(ProvisionError, match=f"injected {failure_stage} failure"):
            case.run(manifest_path=case.manifest)
    expected_stages = ["snapshot", "preflight", "flash", "attest"]
    if failure_stage is not None:
        expected_stages = expected_stages[: expected_stages.index(failure_stage) + 1]
    assert stages == expected_stages
    assert not held[0].active
    with DeviceLease("jlink", "1050252028", purpose="after-attempt"):
        pass
    assert all(not snapshot.hex_path.exists() for snapshot in case.snapshots)


@pytest.mark.parametrize("device_serial", [None, "invalid", "1050252029"])
def test_wrong_device_identity_rejects_before_snapshot(
    provision_case: ProvisionCase, monkeypatch: pytest.MonkeyPatch, device_serial: str | None
) -> None:
    case = provision_case
    case.settings["device_serial"] = ResolvedValue(device_serial, "test")

    def forbidden_snapshot(*args, **kwargs):
        pytest.fail("invalid device identity must fail before snapshot")

    monkeypatch.setattr(provision, "snapshot_dk_firmware", forbidden_snapshot)
    with pytest.raises(ProvisionError, match="device_serial"):
        case.run()
    assert case.calls == []


def test_busy_dk_rejects_before_snapshot(
    provision_case: ProvisionCase, monkeypatch: pytest.MonkeyPatch
) -> None:
    def forbidden_snapshot(*args, **kwargs):
        pytest.fail("busy device must fail before snapshot")

    monkeypatch.setattr(provision, "snapshot_dk_firmware", forbidden_snapshot)
    with (
        DeviceLease("jlink", "0001050252028", purpose="other-consumer"),
        pytest.raises(ProvisionError, match="busy"),
    ):
        provision_case.run()
    assert provision_case.calls == []


@pytest.mark.parametrize("linked", [False, True])
def test_existing_attestation_rejects_before_flash(
    provision_case: ProvisionCase, linked: bool
) -> None:
    case = provision_case
    if linked:
        case.attestation.symlink_to(case.attestation.parent / "missing")
    else:
        case.attestation.write_text(json.dumps(case.installed), encoding="utf-8")
    with pytest.raises(ProvisionError, match="attestation output already exists or is linked"):
        case.run()
    assert case.calls == []


@pytest.mark.parametrize("port_case", ["wrong-device", "dongle", "ambiguous", "wrong-port"])
def test_attestation_cannot_select_another_device(
    provision_case: ProvisionCase, monkeypatch: pytest.MonkeyPatch, port_case: str
) -> None:
    case = provision_case
    ports = provision.list_ports.comports()
    if port_case == "wrong-device":
        ports[0].serial_number = "1050252029"
    elif port_case == "dongle":
        ports[0].vid, ports[0].pid = 0x2FE3, 0x0004
    elif port_case == "ambiguous":
        other_port = copy(ports[0])
        other_port.device = "/mock/other"
        ports.append(other_port)
    else:
        case.settings["device_port"] = ResolvedValue("/mock/other", "test")
    monkeypatch.setattr(provision.list_ports, "comports", lambda: ports)
    with pytest.raises(
        ProvisionError, match="selection is ambiguous or empty|not uniquely present"
    ):
        case.run()
    assert case.calls == ["flash"]
    assert not case.leases[0].active


def test_physical_run_attestation_borrows_provision_lease(
    provision_case: ProvisionCase, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    from host.nrftest import cli

    case = provision_case
    case.settings["autopts_root"] = ResolvedValue(str(tmp_path / "autopts"), "test")
    pin = SimpleNamespace(repository="mock", commit="mock")
    monkeypatch.setattr(cli, "load_upstream_pins", lambda: SimpleNamespace(zephyr=pin, autopts=pin))

    def reject_build_verification(*_args: object) -> None:
        pytest.fail("post-flash attestation must not verify dirty Zephyr/build toolchains")

    source_checks: list[Path] = []

    def verify_protocol_source(actual_pin: object, root: Path) -> None:
        assert actual_pin is pin
        source_checks.append(root)

    monkeypatch.setattr(cli, "verify_upstream", reject_build_verification)
    monkeypatch.setattr(cli, "_validate_autopts_repository", verify_protocol_source)
    monkeypatch.setattr(cli, "load_socat_pin", lambda: None)
    monkeypatch.setattr(cli, "verify_socat", lambda *args: None)
    monkeypatch.setattr(cli, "managed_socat_path", lambda *args: tmp_path / "mock-socat")

    def read_identity():
        case.leases[0].require("jlink", "001050252028")
        case.calls.append("physical-attest")
        return case.installed

    def close():
        case.leases[0].require("jlink", "1050252028")
        case.calls.append("physical-close")

    def open_fixture(environment):
        assert environment.lease is case.leases[0]
        environment.lease.require("jlink", "1050252028")
        assert environment.port_name == "/mock/dk"
        assert environment.device_serial == "0001050252028"
        return SimpleNamespace(
            read_blehub_attestation=read_identity,
            close=close,
            cleanup_errors=[],
            cleanup_classification="expected",
        )

    monkeypatch.setattr(cli.PeripheralFixture, "open", open_fixture)
    monkeypatch.setattr(provision, "run_attestation", cli.run_attestation)
    case.run()
    assert case.calls == ["flash", "physical-attest", "physical-close"]
    assert source_checks == [tmp_path / "autopts"]
    assert not case.leases[0].active
    assert case.report()["outcome"] == "passed"


@pytest.mark.parametrize("image_id", ["nrf-multifunction-rf-v2-a", "nrf-multifunction-rf-v2-b"])
def test_provision_explicit_image_uses_selected_build_not_legacy(
    provision_case: ProvisionCase, monkeypatch: pytest.MonkeyPatch, image_id: str
) -> None:
    case = provision_case
    legacy_manifest = json.loads(case.manifest.read_bytes())
    build_dir = Path(str(case.settings["build_dir"].value))
    images: dict[str, tuple[Path, bytes, dict[str, object]]] = {}
    for name in ("nrf-multifunction-rf-v2-a", "nrf-multifunction-rf-v2-b"):
        root = build_dir / "images" / name
        hex_path = root / "zephyr" / "zephyr.hex"
        hex_path.parent.mkdir(parents=True)
        hex_bytes = f"selected HEX for {name}".encode()
        hex_path.write_bytes(hex_bytes)
        manifest = json.loads(json.dumps(legacy_manifest))
        manifest["artifacts"][0]["sha256"] = hashlib.sha256(hex_bytes).hexdigest()
        manifest["attestation"]["installed_identity"]["image_id"] = name
        manifest["attestation"]["installed_identity"]["profile_id"] = (
            f"blehub-nrf52840-multifunction-v2-{name[-1]}"
        )
        manifest_path = root / "nrftest-build-manifest.json"
        manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
        images[name] = (manifest_path, hex_bytes, manifest)
    selected_path, selected_bytes, selected_manifest = images[image_id]
    case.confirmed_sha256 = hashlib.sha256(selected_bytes).hexdigest()
    selected_attestation = json_object(selected_manifest["attestation"])
    case.installed = json_object(selected_attestation["installed_identity"])
    contract = json.loads(case.contract.read_bytes())
    contract["image_id"] = image_id
    contract["profile_id"] = case.installed["profile_id"]
    case.contract.write_text(json.dumps(contract), encoding="utf-8")
    selected_manifest_hash = hashlib.sha256(selected_path.read_bytes()).hexdigest()
    case.settings["jlink_library"] = ResolvedValue(str(build_dir / "mock-library"), "test")
    held: list[DeviceLease] = []
    acquire = DeviceLease.acquire
    private_paths: list[Path] = []

    def record_acquire(lease: DeviceLease) -> None:
        acquire(lease)
        held.append(lease)

    class Programmer:
        def __init__(self, library_path: Path, debugger_serial: int) -> None:
            assert debugger_serial == 1050252028

        def open(self) -> None:
            assert len(held) == 1
            held[0].require("jlink", "1050252028")
            case.calls.append("open")
            # Neither a selected-image rebuild nor the default output can redirect the attempt.
            (selected_path.parent / "zephyr" / "zephyr.hex").write_bytes(b"rebuilt")
            selected_path.write_text("{}", encoding="utf-8")
            case.manifest.write_text("{}", encoding="utf-8")

        def flash_hex(self, path: Path, address: int) -> int:
            held[0].require("jlink", "1050252028")
            assert path.read_bytes() == selected_bytes
            assert path != selected_path.parent / "zephyr" / "zephyr.hex"
            assert address == NRF52840DK_TARGET.application_start
            private_paths.append(path)
            case.calls.append("flash")
            return len(selected_bytes)

        def close(self) -> None:
            held[0].require("jlink", "1050252028")
            case.calls.append("close")

    monkeypatch.setattr(DeviceLease, "acquire", record_acquire)
    monkeypatch.setattr(flash_module, "PyLinkFirmwareProgrammer", Programmer)
    monkeypatch.setattr(provision, "flash_dk_firmware", flash_module.flash_dk_firmware)
    case.run(manifest_path=selected_path)
    assert case.calls == ["open", "flash", "close", "attest"]
    assert held == case.leases
    assert len(held) == 1
    assert not held[0].active
    assert all(not path.exists() for path in private_paths)
    report = case.report()
    assert report["manifest"] == str(selected_path)
    assert report["hex"] == str(selected_path.parent / "zephyr" / "zephyr.hex")
    assert report["manifest_sha256"] == selected_manifest_hash
    assert report["expected_identity"] == case.installed
    assert report["confirmed_hex_sha256"] == case.confirmed_sha256


def test_provision_missing_selected_manifest_never_falls_back(
    provision_case: ProvisionCase,
) -> None:
    case = provision_case
    selected = (
        Path(str(case.settings["build_dir"].value))
        / "images"
        / "missing"
        / "nrftest-build-manifest.json"
    )
    with pytest.raises(ProvisionError, match="unable to read artifact"):
        case.run(manifest_path=selected)
    assert case.calls == []
    assert case.report()["outcome"] == "failure"
    with DeviceLease("jlink", "1050252028", purpose="after-missing-manifest"):
        pass


def test_provision_cli_requires_and_forwards_explicit_manifest(
    provision_case: ProvisionCase,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    case = provision_case
    arguments = [
        "--confirm-sha256",
        case.confirmed_sha256,
        "--contract",
        str(case.contract),
        "--attestation",
        str(case.attestation),
    ]
    with pytest.raises(SystemExit) as error:
        provision._parser().parse_args(arguments)
    assert error.value.code == 2
    assert "--manifest" in capsys.readouterr().err
    selected = (
        Path(str(case.settings["build_dir"].value))
        / "images"
        / "selected"
        / "nrftest-build-manifest.json"
    )
    calls: list[Path] = []

    def capture(settings, *, confirmed_sha256, contract_path, attestation_path, manifest_path):
        assert settings is case.settings
        assert confirmed_sha256 == case.confirmed_sha256
        assert contract_path == case.contract
        assert attestation_path == case.attestation
        calls.append(manifest_path)
        return Path("mock-report.json")

    monkeypatch.setattr(provision, "provision_dk", capture)
    monkeypatch.setattr(provision, "resolve_current_settings", lambda **kwargs: case.settings)
    monkeypatch.setattr(
        provision.sys, "argv", ["provision", *arguments, "--manifest", str(selected)]
    )
    assert provision.main() == 0
    assert calls == [selected]


@pytest.mark.parametrize(
    "mutation", ["missing", "dirty", "revision", "repository", "lock", "status", "head"]
)
def test_nonlocked_or_dirty_manifest_rejects_before_flash(
    provision_case: ProvisionCase, mutation: str
) -> None:
    case = provision_case
    manifest = json.loads(case.manifest.read_bytes())
    source = manifest["zephyr"]
    if mutation == "missing":
        source["source_audit"] = None
    elif mutation in {"revision", "repository"}:
        source["commit" if mutation == "revision" else "repository"] = "wrong"
    else:
        audit = source["source_audit"]
        key = {
            "dirty": "dirty",
            "lock": "upstream_lock_sha256",
            "status": "git_status_hex",
            "head": "head",
        }[mutation]
        audit[key] = True if mutation == "dirty" else "wrong"
    case.manifest.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ProvisionError, match="provenance"):
        case.run()
    assert case.calls == []


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("image_id", "lab-image"),
        ("image_id", "nrf-multifunction-rf-v1-a"),
        ("image_id", "nrf-multifunction-rf-v2-c"),
        ("image_version", "1"),
        ("profile_id", "blehub-nrf52840-multifunction-v2-b"),
        ("capabilities", [*MULTIFUNCTION_CAPABILITIES, "att-read-hold"]),
        ("capabilities", list(reversed(MULTIFUNCTION_CAPABILITIES))),
        ("image_sha256", "0" * 64),
    ],
)
def test_matching_but_obsolete_or_invalid_identity_is_not_authority(
    tmp_path: Path, field: str, value: object
) -> None:
    contract, attestation = _write_documents(tmp_path)
    for path in (contract, attestation):
        document = json.loads(path.read_bytes())
        document[field] = value
        path.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ProvisionError):
        assert_attestation_matches_contract(contract, attestation)


def test_matching_unknown_family_is_rejected_before_flash(provision_case: ProvisionCase) -> None:
    case = provision_case
    manifest = load_json_object(case.manifest)
    identity = json_object(json_object(manifest["attestation"])["installed_identity"])
    contract = load_json_object(case.contract)
    for document in (identity, contract):
        document.update(
            {
                "image_id": "lab-image",
                "image_version": "7",
                "profile_id": "lab-profile",
                "capabilities": ["lab-observation"],
            }
        )
    _ = case.manifest.write_text(json.dumps(manifest), encoding="utf-8")
    _ = case.contract.write_text(json.dumps(contract), encoding="utf-8")
    with pytest.raises(ProvisionError, match="image_id"):
        _ = case.run()
    assert case.calls == []


@pytest.mark.parametrize("schema", [1, 2])
def test_provision_rejects_tester_only_provenance_before_hardware(
    provision_case: ProvisionCase, schema: int
) -> None:
    case = provision_case
    manifest = json.loads(case.manifest.read_bytes())
    audit = manifest["zephyr"]["source_audit"]
    audit["schema_version"] = schema
    audit["files"] = [
        entry for entry in audit["files"] if entry["path"].startswith("tests/bluetooth/tester/")
    ]
    tree = json.dumps(audit["files"], sort_keys=True, separators=(",", ":")).encode()
    audit["inputs_sha256"] = hashlib.sha256(tree).hexdigest()
    case.manifest.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(ProvisionError, match="provenance|inventory"):
        case.run()
    assert case.calls == []


@pytest.mark.parametrize("mutation", ["role", "schema", "missing", "extra"])
def test_contract_shape_cannot_bypass_identity_policy(tmp_path: Path, mutation: str) -> None:
    contract, attestation = _write_documents(tmp_path)
    document = json.loads(contract.read_bytes())
    if mutation == "role":
        document["fixture_role"] = "diagnostic-watchdog"
    elif mutation == "schema":
        document["schema_version"] = True
    elif mutation == "missing":
        del document["fixture_role"]
    else:
        document["extra"] = "not allowed"
    contract.write_text(json.dumps(document), encoding="utf-8")
    with pytest.raises(ProvisionError):
        assert_attestation_matches_contract(contract, attestation)
