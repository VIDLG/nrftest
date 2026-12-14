"""Tests for the physical installed-image attestation capture boundary."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from host.nrftest_fixture import attestation as attestation_mod
from host.nrftest_fixture.attestation import (
    AttestationCaptureError,
    _atomic_json,
    capture,
)
from host.nrftest_fixture.fixture_attestation import (
    FixtureAttestationError,
    InstalledImageAttestation,
    assert_attestation,
    load_attestation,
)
from host.nrftest_fixture.fixture_attestation_wire import (
    decode_attestation,
    encode_attestation,
)
from host.nrftest_fixture.fixture_contract import (
    MULTIFUNCTION_CAPABILITIES,
    load_contract,
)
from host.nrftest_fixture.resource_lease import ResourceLeaseError

CONTRACTS_ROOT = Path(attestation_mod.__file__).parent / "firmware" / "contracts"


class AttestationCaptureTests(unittest.TestCase):
    def test_capture_writes_wire_attestation_and_provenance_atomically(self) -> None:
        probe = SimpleNamespace(
            pid=0x1061,
            location="1-2",
            ports=("/dev/cu.usbmodemBTP",),
        )
        installed = InstalledImageAttestation(
            image_id="nrf-multifunction-rf-v2-a",
            image_version="2",
            image_sha256="a" * 64,
            board="nrf52840dk/nrf52840",
            profile_id="nrf52840-multifunction-v2-a",
            service_uuid="fd600000-0000-4000-8000-000000000000",
            local_name="RF-Test-A",
            capabilities=MULTIFUNCTION_CAPABILITIES,
        )
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "installed-attestation.json"
            with (
                patch("host.nrftest_fixture.attestation.owned_lease"),
                patch(
                    "host.nrftest_fixture.attestation.detect_btp_port",
                    return_value=(probe.ports[0], probe),
                ),
                patch(
                    "host.nrftest_fixture.attestation.verify_probe",
                    side_effect=[probe, probe],
                ),
                patch("host.nrftest_fixture.attestation.open_btp_session") as open_port,
                patch("host.nrftest_fixture.attestation.VendorCommands") as vendor,
            ):
                open_port.return_value.__enter__.return_value = object()
                vendor.return_value.read_image_attestation.return_value = installed
                document, provenance_path = capture(
                    probe_serial="1000000101",
                    requested_port=probe.ports[0],
                    output=output,
                )

            self.assertEqual(document["image_id"], installed.image_id)
            self.assertEqual(document["capabilities"], list(MULTIFUNCTION_CAPABILITIES))
            self.assertEqual(json.loads(output.read_text()), document)
            provenance = json.loads(provenance_path.read_text())
            self.assertEqual(provenance["probe_serial"], "1000000101")
            self.assertEqual(provenance["port"], probe.ports[0])
            self.assertEqual(provenance["attestation"], document)
            vendor.return_value.read_image_attestation.assert_called_once_with()

    def test_installed_profiles_preserve_wire_order_and_require_exact_capabilities(
        self,
    ) -> None:
        path = Path(self.enterContext(tempfile.TemporaryDirectory())) / "capture.json"
        for slot in ("a", "b"):
            contract_path = CONTRACTS_ROOT / f"multifunction-rf-v2-{slot}.json"
            contract = load_contract(contract_path)
            document = json.loads(contract_path.read_bytes())
            document.pop("fixture_role")
            capabilities = document["capabilities"]
            with self.subTest(slot=slot):
                path.write_text(json.dumps(document), encoding="utf-8")
                installed = load_attestation(path)
                wire = encode_attestation(installed)
                decoded = decode_attestation(wire)
                assert_attestation(contract, decoded)
                self.assertEqual(decoded.as_document(), document)
                self.assertEqual(encode_attestation(decoded), wire)
            for invalid in (
                capabilities[::-1],
                sorted(capabilities),
                [*capabilities, "unexpected"],
                [*capabilities, capabilities[0]],
                capabilities[:-1],
            ):
                with self.subTest(slot=slot, invalid=invalid):
                    path.write_text(
                        json.dumps({**document, "capabilities": invalid}),
                        encoding="utf-8",
                    )
                    with self.assertRaises(FixtureAttestationError):
                        assert_attestation(contract, load_attestation(path))

    def test_capture_rejects_probe_identity_change_and_writes_nothing(self) -> None:
        first = SimpleNamespace(pid=0x1061, location="1-2", ports=("/dev/cu.usbmodemBTP",))
        second = SimpleNamespace(pid=0x1061, location="1-3", ports=first.ports)
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "installed-attestation.json"
            with (
                patch("host.nrftest_fixture.attestation.owned_lease"),
                patch(
                    "host.nrftest_fixture.attestation.detect_btp_port",
                    return_value=(first.ports[0], first),
                ),
                patch(
                    "host.nrftest_fixture.attestation.verify_probe",
                    side_effect=[second],
                ),
                self.assertRaisesRegex(AttestationCaptureError, "changed before attestation read"),
            ):
                capture(probe_serial="1000000101", output=output)
            self.assertFalse(output.exists())
            self.assertFalse(output.with_name(output.name + ".provenance.json").exists())

    def test_conflict_fails_before_probe_or_serial_and_writes_nothing(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary) / "attestation.json"
            with (
                patch("host.nrftest_fixture.attestation.owned_lease") as ownership,
                patch("host.nrftest_fixture.attestation.detect_btp_port") as detect,
                patch("host.nrftest_fixture.attestation.open_btp_session") as open_port,
                self.assertRaisesRegex(ResourceLeaseError, "busy"),
            ):
                ownership.return_value.__enter__.side_effect = ResourceLeaseError("busy")
                capture(probe_serial="123", output=output)
            detect.assert_not_called()
            open_port.assert_not_called()
            self.assertFalse(output.exists())

    def test_existing_proof_or_provenance_blocks_transport_access(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "identity.json"
            for path in (output, output.with_name(output.name + ".provenance.json")):
                path.write_bytes(b"another run")
                with (
                    patch.object(attestation_mod, "owned_lease") as lock,
                    self.assertRaisesRegex(AttestationCaptureError, "already exists"),
                ):
                    capture(probe_serial="123", output=output)
                lock.assert_not_called()
                self.assertEqual(path.read_bytes(), b"another run")
                path.unlink()

    def test_competing_publisher_never_overwrites_the_first_proof(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "identity.json"
            original_link = attestation_mod.os.link

            def compete(src, dest):
                output.write_bytes(b"another run")
                original_link(src, dest)

            with (
                patch.object(attestation_mod.os, "link", side_effect=compete),
                self.assertRaises(AttestationCaptureError),
            ):
                _atomic_json(output, {"schema_version": 1})
            self.assertEqual(output.read_bytes(), b"another run")
            self.assertEqual(list(output.parent.iterdir()), [output])

    def test_capture_refuses_symlink_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            target = root / "target.json"
            target.write_text("keep\n", encoding="utf-8")
            output = root / "installed-attestation.json"
            output.symlink_to(target)
            with self.assertRaisesRegex(AttestationCaptureError, "symlink output"):
                _atomic_json(output, {"schema_version": 1})
            self.assertEqual(target.read_text(encoding="utf-8"), "keep\n")


if __name__ == "__main__":
    unittest.main()
