from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import cast

from host.nrftest.cli import DEFAULT_PROFILE
from host.nrftest_fixture.profile_schema import (
    PeripheralProfile,
    ProfileError,
    require_basic_gatt_roles,
)
from tools.firmware_image import FirmwareImageError, FirmwareImageRequest, JsonSource
from tools.multifunction_fixture_policy import validate_multifunction_fixture_request


def profile_document(path: Path, declaration: Path | None = None) -> dict[str, object]:
    """Inspect one snapshot. An explicit declaration also checks the v2 family policy."""
    request = None
    if declaration is None:
        source = JsonSource.load(path)
        profile = PeripheralProfile.from_document(source.document())
    else:
        request = FirmwareImageRequest.load(declaration, path)
        validate_multifunction_fixture_request(request)
        source, profile = request.profile_source, request.profile
    require_basic_gatt_roles(profile)
    result: dict[str, object] = {
        "schema_version": profile.schema_version,
        "profile_id": profile.profile_id,
        "source_path": str(path),
        "source_sha256": hashlib.sha256(source.content).hexdigest(),
        "advertising": {
            "local_name": profile.local_name,
            "require_local_name": profile.require_local_name,
            "service_uuids": list(profile.advertised_service_uuids),
        },
        "root_service_uuid": profile.service.uuid,
        "roles": [item.role for item in profile.service.characteristics],
        "semantic_signature": profile.semantic_signature(),
    }
    if request is not None:
        result["image_declaration"] = request.declaration.document()
        result["notification_value_hex"] = profile.notification_value.hex()
    return result


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Validate an nRF GATT profile offline")
    _ = parser.add_argument("--profile", type=Path, default=DEFAULT_PROFILE)
    _ = parser.add_argument(
        "--image-declaration",
        type=Path,
        help="check a multifunction v2 declaration against this profile",
    )
    return parser


def main() -> int:
    arguments = _parser().parse_args()
    profile_path = cast(Path, arguments.profile)
    try:
        document = profile_document(profile_path, arguments.image_declaration)
    except (ProfileError, FirmwareImageError) as error:
        print(f"Profile validation failed: {error}", file=sys.stderr)
        return 1

    print(json.dumps(document, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
