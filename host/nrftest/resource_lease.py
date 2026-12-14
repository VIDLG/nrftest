"""Foreign-process lease broker. Python hosts use nrftest_fixture directly."""

import argparse
import json
import sys

from host.nrftest_fixture.resource_lease import DeviceLease, ResourceLeaseError


def main() -> int:
    """Hold a lease for a foreign host process until its ownership pipe reaches EOF."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kind", choices=("jlink", "nrf-usb"), required=True)
    parser.add_argument("--serial", required=True)
    parser.add_argument("--purpose", required=True)
    arguments = parser.parse_args()
    try:
        with DeviceLease(arguments.kind, arguments.serial, purpose=arguments.purpose) as lease:
            print(json.dumps({"resource_lease": "held", "identity": lease.identity}), flush=True)
            # The pipe is owned by the parent. EOF also releases the lease after
            # parent death; no PID polling or stale-lock deletion is needed.
            while sys.stdin.buffer.read(1):
                raise ResourceLeaseError("lease ownership pipe only accepts EOF")
    except (ResourceLeaseError, OSError) as error:
        print(f"resource lease failed: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
