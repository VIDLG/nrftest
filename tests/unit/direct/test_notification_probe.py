"""Read-only probe over real BTP dispatch with scripted frames and Zephyr C samples."""

from __future__ import annotations

import json
import struct
from dataclasses import asdict, replace
from importlib.resources import files
from pathlib import Path
from unittest.mock import Mock, call

import pytest

from host.nrftest_fixture.btp_protocol import BtpFrame
from host.nrftest_fixture.btp_session import BtpSession, FrameTransport
from host.nrftest_fixture.fixture_attestation import InstalledImageAttestation, parse_attestation
from host.nrftest_fixture.fixture_contract import NOTIFICATION_OBSERVATION_CAPABILITY
from host.nrftest_fixture.notification_probe import NotificationObservationProbe, probe_notification

GET_LIMITS = BtpFrame(0xFF, 0x10, 0xFF, b"\x02")
QUERY = BtpFrame(0xFF, 0x23, 0xFF, b"\x01")
LIMITS_OK = replace(
    GET_LIMITS,
    payload=struct.pack(
        "<BB16sBBBBBHIIII20x", 2, 0, b"\x42" * 16, 7, 0, 1, 1, 244, 0, 10000, 40000, 2000, 5000
    ),
)
CUSTOM = InstalledImageAttestation(
    image_id="custom-image",
    image_version="1",
    image_sha256="ab" * 32,
    board="nrf52840dk/nrf52840",
    profile_id="custom-profile",
    service_uuid="12345678-0000-4000-8000-000000000000",
    local_name="Custom",
    capabilities=("notification", NOTIFICATION_OBSERVATION_CAPABILITY),
)


@pytest.fixture(params=["a", "b"])
def reviewed(request: pytest.FixtureRequest) -> InstalledImageAttestation:
    contracts = files("host.nrftest_fixture") / "firmware" / "contracts"
    document = json.loads((contracts / f"multifunction-rf-v2-{request.param}.json").read_bytes())
    del document["fixture_role"]
    return parse_attestation(document)


def _query(name: str = "default-off") -> BtpFrame:
    fixture = Path(__file__).with_name("notification_observation_c_wire.json")
    samples = json.loads(fixture.read_bytes())["samples"]
    raw = next(s["response_hex"] for s in samples if s["name"] == name)
    return replace(QUERY, payload=bytes.fromhex(raw))


def _probe(
    attestation: InstalledImageAttestation, *responses: BtpFrame | Exception
) -> NotificationObservationProbe:
    transport = Mock(spec=FrameTransport)
    transport.receive.side_effect = responses
    result = probe_notification(BtpSession(transport), attestation)
    # Every outcome, including rejection and timeout, must stop at the scripted command.
    assert transport.send.call_args_list == [call(r) for r in (GET_LIMITS, QUERY)[: len(responses)]]
    return result


def test_reviewed_digest_checks_all_fields_before_skip_or_io(
    reviewed: InstalledImageAttestation,
) -> None:
    for field in ("image_id", "image_version", "board", "profile_id", "service_uuid", "local_name"):
        value = "nrf52840dongle/nrf52840" if field == "board" else getattr(CUSTOM, field)
        result = _probe(replace(reviewed, **{field: value}))
        assert result.status == "noncompliant" and result.detail and field in result.detail
    caps = reviewed.capabilities
    for invalid in (caps[:-1], caps[::-1], caps + ("extra",), caps + (caps[0],), None):
        result = _probe(replace(reviewed, capabilities=invalid))
        assert result.status == "noncompliant"
        assert result.snapshot is None and result.result is None


@pytest.mark.parametrize("capabilities", [CUSTOM.capabilities, ("notification",)])
def test_transport_board_must_match_before_skip_or_query(capabilities: tuple[str, ...]) -> None:
    transport = Mock(spec=FrameTransport)
    probe = probe_notification(
        BtpSession(transport),
        replace(CUSTOM, capabilities=capabilities),
        expected_board="nrf52840dongle/nrf52840",
    )
    assert probe.status == "noncompliant" and probe.detail and "board" in probe.detail
    transport.send.assert_not_called()


def test_only_valid_unreviewed_image_can_skip_without_requests() -> None:
    custom = replace(CUSTOM, capabilities=("notification",))
    result = _probe(custom)
    assert result.status == "unsupported" and result.snapshot is None
    for invalid in (
        replace(custom, image_sha256="0" * 64),
        replace(CUSTOM, image_sha256="0" * 64),
        replace(custom, image_sha256="ab" * 31),
        replace(custom, image_sha256="AB" * 32),
        replace(custom, image_id="../unsafe"),
        replace(custom, service_uuid="invalid"),
        replace(custom, board="unknown"),
        replace(custom, local_name="unsafe\nname"),
        replace(custom, capabilities=()),
        replace(custom, capabilities=("duplicate", "duplicate")),
        replace(custom, capabilities=("a" * 33,)),
    ):
        result = _probe(invalid)
        assert result.status == "noncompliant" and result.detail


@pytest.mark.parametrize("flags", [3, 7, 15])
def test_reviewed_profiles_preserve_peer_bits(
    reviewed: InstalledImageAttestation, flags: int
) -> None:
    query = _query("final-query")
    raw = bytearray(query.payload)
    raw[42] = flags
    result = _probe(reviewed, LIMITS_OK, replace(query, payload=bytes(raw)))
    assert result.status == "supported" and result.snapshot is not None
    assert result.snapshot["batch_flags"] == flags
    assert result.snapshot["owner_generation"] == 2
    assert result.detail is result.result is None


@pytest.mark.parametrize("profile,flags,flush", [(1, 0, 0), (1, 5, 0), (2, 7, 2)])
def test_only_reviewed_images_require_frozen_batch_settings(
    reviewed: InstalledImageAttestation, profile: int, flags: int, flush: int
) -> None:
    raw = bytearray(_query().payload)
    struct.pack_into("<BBH", raw, 41, profile, flags, flush)
    response = replace(QUERY, payload=bytes(raw))
    result = _probe(reviewed, LIMITS_OK, response)
    assert result.status == "noncompliant" and result.snapshot is None
    assert _probe(CUSTOM, LIMITS_OK, response).status == "supported"


@pytest.mark.parametrize("code", range(1, 10))
def test_firmware_rejections_retain_result_even_when_code_matches_btp_status(code: int) -> None:
    limits = _probe(CUSTOM, replace(GET_LIMITS, payload=bytes((2, code))))
    query = _probe(CUSTOM, LIMITS_OK, replace(QUERY, payload=bytes((1, code))))
    for result, expected in ((limits, "limits-rejected"), (query, "query-rejected")):
        assert asdict(result) == {
            "status": expected,
            "snapshot": None,
            "detail": result.detail,
            "result": code,
        }
        assert result.detail and type(result.result) is int


def test_unknown_command_is_specific_to_query_btp_status() -> None:
    unknown = BtpFrame(0xFF, 0, 0xFF, b"\x02")
    result = _probe(CUSTOM, LIMITS_OK, unknown)
    assert result.status == "query-unsupported" and result.snapshot is None
    assert result.detail and "UNKNOWN_CMD" in result.detail
    assert _probe(CUSTOM, unknown).status == "btp-status-error"
    assert _probe(CUSTOM, LIMITS_OK, replace(unknown, payload=b"\x01")).status == "btp-status-error"


def test_limits_protocol_or_transport_failure_stops_before_query() -> None:
    zero_boot = LIMITS_OK.payload[:2] + bytes(16) + LIMITS_OK.payload[18:]
    for raw in (b"\x01\x07", b"\x02\x07\x00", b"\x02\xff", LIMITS_OK.payload[:-1], zero_boot):
        assert _probe(CUSTOM, replace(GET_LIMITS, payload=raw)).status == "protocol-error"
    assert _probe(CUSTOM, TimeoutError()).status == "transport-error"
    assert _probe(CUSTOM, LIMITS_OK, EOFError()).status == "transport-error"


def test_bad_query_and_boot_drift_do_not_publish_a_snapshot(
    reviewed: InstalledImageAttestation,
) -> None:
    raw = _query().payload
    for invalid in (
        raw[:2] + b"\x43" * 16 + raw[18:],
        raw[:39] + b"\0" + raw[40:],
        raw[:41] + b"\xff" + raw[42:],
        b"\x01\x03\x00",
        b"\x02\x03",
    ):
        result = _probe(reviewed, LIMITS_OK, replace(QUERY, payload=invalid))
        assert result.status == "protocol-error" and result.detail
        assert result.result is result.snapshot is None
    for malformed in (BtpFrame(0xFF, 0, 0xFF, b"\x00"), BtpFrame(0xFF, 0x20, 0xFF, raw)):
        assert _probe(reviewed, LIMITS_OK, malformed).status == "protocol-error"
