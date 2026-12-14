"""Read and capture installed nRF52840 image attestation from one physical DK.

This command is deliberately read-only. It does not flash, reset, advertise, or
start a fixture process. The attestation JSON is wire-shaped so it can be fed
straight to ``fixture_attestation assert``; a separate provenance sidecar records
which physical probe and VCOM were used to obtain it.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .btp_commands import VendorCommands
from .fixture_attestation import verify_reviewed_attestation
from .jlink_probe import (
    ProbeDetectionError,
    detect_btp_port,
    open_btp_session,
    verify_probe,
)
from .resource_lease import DeviceLease, ResourceLeaseError, owned_lease

PROVENANCE_SCHEMA_VERSION = 1


class AttestationCaptureError(RuntimeError):
    """Raised when an installed attestation cannot be captured safely."""


def _provenance_document(
    *,
    probe_serial: str,
    selected_port: str,
    probe: Any,
    attestation: dict[str, object],
) -> dict[str, object]:
    return {
        "schema_version": PROVENANCE_SCHEMA_VERSION,
        "captured_at_utc": datetime.now(UTC).isoformat(),
        "method": "btp-vendor-attestation-read-only",
        "probe_serial": probe_serial,
        "port": selected_port,
        "probe": {
            "pid": probe.pid,
            "location": probe.location,
            "ports": list(probe.ports),
        },
        "attestation": attestation,
    }


def _require_fresh(path: Path) -> None:
    if path.is_symlink() or any(parent.is_symlink() for parent in path.absolute().parents):
        raise AttestationCaptureError(f"refusing to replace symlink output: {path}")
    if path.exists():
        raise AttestationCaptureError(f"attestation output already exists: {path}")


def _atomic_json(path: Path, document: dict[str, object]) -> os.stat_result:
    """Publish a complete new file and retain the winning file identity for rollback."""
    _require_fresh(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as stream:
            temporary = Path(stream.name)
            json.dump(document, stream, indent=2, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        identity = temporary.stat()
        os.link(temporary, path)
        return identity
    except OSError as error:
        raise AttestationCaptureError(f"cannot atomically write {path}: {error}") from error
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def capture(
    *,
    probe_serial: str,
    output: Path,
    requested_port: str | None = None,
    lease: DeviceLease | None = None,
) -> tuple[dict[str, object], Path]:
    """Read one physical fixture and publish its proof after the provenance is durable."""
    provenance_path = output.with_name(output.name + ".provenance.json")
    _require_fresh(output)
    _require_fresh(provenance_path)
    try:
        with owned_lease(
            "jlink", probe_serial, purpose="installed image capture", lease=lease
        ) as owner:
            selected_port, probe = detect_btp_port(probe_serial, requested_port, lease=owner)
            if verify_probe(probe_serial) != probe:
                raise AttestationCaptureError("J-Link USB identity changed before attestation read")
            with open_btp_session(selected_port, owner) as session:
                installed = VendorCommands(session).read_image_attestation()
                verify_reviewed_attestation(installed, expected_board="nrf52840dk/nrf52840")
            if verify_probe(probe_serial) != probe:
                raise AttestationCaptureError("J-Link USB identity changed after attestation read")
    except (AttestationCaptureError, ProbeDetectionError, ResourceLeaseError):
        raise
    except Exception as error:
        raise AttestationCaptureError(
            "installed image attestation read failed; no attestation was inferred "
            f"from host files: {error}"
        ) from error

    attestation = installed.as_document()
    provenance = _provenance_document(
        probe_serial=probe_serial,
        selected_port=selected_port,
        probe=probe,
        attestation=attestation,
    )
    published = _atomic_json(provenance_path, provenance)
    try:
        _atomic_json(output, attestation)
    except BaseException as primary:
        try:
            if os.path.samestat(provenance_path.lstat(), published):
                provenance_path.unlink()
        except FileNotFoundError:
            pass
        except OSError as cleanup:
            raise BaseExceptionGroup(
                "proof publication and rollback failed", [primary, cleanup]
            ) from None
        raise
    return attestation, provenance_path


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    _ = parser.add_argument(
        "--probe-serial",
        required=True,
        help="numeric SEGGER J-Link serial of the physical DK",
    )
    _ = parser.add_argument(
        "--port",
        help="optional expected VCOM; the command still requires unique BTP detection",
    )
    _ = parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="wire-shaped installed-attestation JSON output",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        attestation, provenance_path = capture(
            probe_serial=args.probe_serial,
            requested_port=args.port,
            output=args.output,
        )
    except (
        AttestationCaptureError,
        ProbeDetectionError,
        ResourceLeaseError,
        OSError,
        ValueError,
    ) as error:
        print(f"fixture_attestation_capture=failed:{error}", file=sys.stderr)
        return 2
    print("fixture_attestation_capture=passed")
    print(f"fixture_attestation_output={args.output}")
    print(f"fixture_attestation_provenance={provenance_path}")
    print(f"fixture_image_id={attestation['image_id']}")
    print(f"fixture_image_sha256={attestation['image_sha256']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
