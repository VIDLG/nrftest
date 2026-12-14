from __future__ import annotations

import json
import os
from pathlib import Path
from typing import cast
from unittest.mock import Mock

import pytest

from host.nrftest_fixture import fixture_session as session
from host.nrftest_fixture.btp_commands import VendorCommands
from host.nrftest_fixture.fixture_attestation import FixtureAttestationError, parse_attestation
from host.nrftest_fixture.profile import load_profile

FIRMWARE = Path(session.__file__).parent / "firmware"
PORT = "test-port"
RESOURCE = "jlink:12345"


@pytest.fixture(params=["a", "b"])
def inputs(request: pytest.FixtureRequest) -> tuple[Path, Path]:
    slot = cast(str, request.param)
    name = f"multifunction-rf-v2-{slot}.json"
    return FIRMWARE / "contracts" / name, FIRMWARE / "profiles" / name


def test_reviewed_contract_prepares_attests_and_verifies_receipt(
    inputs: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contract_path, profile_path = inputs
    profile = load_profile(profile_path)
    document = cast(dict[str, object], json.loads(contract_path.read_bytes()))
    monkeypatch.setattr(session, "identity_for_port", Mock(return_value=RESOURCE))
    plan = session.prepare_session(
        contract_path,
        profile_path,
        tmp_path / "run",
        port=PORT,
        service_uuid=profile.service_uuid,
    )
    del document["fixture_role"]
    read = Mock(return_value=parse_attestation(document))
    monkeypatch.setattr(VendorCommands, "read_image_attestation", read)
    monkeypatch.setattr(os, "getpgid", Mock(return_value=456), raising=False)
    session.attest_session(plan, Mock(), lease=Mock(identity=RESOURCE), port=PORT)
    read.assert_called_once_with()
    receipt = session.verify_receipt(plan, fixture_identity=(os.getpid(), 456))
    assert receipt["installed_identity"] == document

    # Mutating the digest in the identity fails verification.
    mutated = {**receipt, "installed_identity": {**document, "image_sha256": "ab" * 32}}
    with pytest.raises(FixtureAttestationError, match="image_sha256"):
        _ = session.verify_receipt_contents(plan, mutated, fixture_identity=(os.getpid(), 456))


def test_modified_contract_cannot_reuse_a_reviewed_digest(
    inputs: tuple[Path, Path], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    contract_path, profile_path = inputs
    profile = load_profile(profile_path)
    document = cast(dict[str, object], json.loads(contract_path.read_bytes()))
    document["local_name"] = "Other-Name"
    tampered = tmp_path / "tampered.json"
    _ = tampered.write_text(json.dumps(document), encoding="utf-8")
    monkeypatch.setattr(session, "identity_for_port", Mock(return_value=RESOURCE))
    with pytest.raises((session.FixtureSessionError, ValueError)):
        _ = session.prepare_session(
            tampered,
            profile_path,
            tmp_path / "relabel",
            port=PORT,
            service_uuid=profile.service_uuid,
        )
