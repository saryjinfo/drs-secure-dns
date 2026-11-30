"""Read-only certificate security validation."""

import json
import re
import subprocess
from pathlib import Path

from core.certificates import (
    ARCHIVE,
    LIVE,
    OPENSSL,
    read_metadata,
    resolve_certificate,
)


from core.bundle_integrity import verify_bundle

from core.certificate_policy import (
    normalize_hostname,
    validate_lineage,
    resolve_bundle,
)


CAFILE = Path("/etc/ssl/certs/ca-certificates.crt")

MIN_VALIDITY_SECONDS = 604800

ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
}






def run_openssl(*args):
    return subprocess.run(
        [OPENSSL, *map(str, args)],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
        env=ENV,
    )





REQUIRED_CHECKS = frozenset({
    "PUBLIC_FILE_SNAPSHOTS",
    "BUNDLE_INTEGRITY",
    "CA_STORE_SNAPSHOT",
    "SEALED_MEMORY",
    "SEALED_METADATA",
    "HOSTNAME_POLICY",
    "SEALED_VALIDITY",
    "SEALED_TRUST_CHAIN",
    "SOURCE_CONSISTENCY",
})


def validate_certificate(
    lineage,
    hostname,
    *,
    live=LIVE,
    archive=ARCHIVE,
    cafile=CAFILE,
    min_validity_seconds=MIN_VALIDITY_SECONDS,
):
    """Mandatory sealed validation without legacy fallback."""

    from core.sealed_validation import validate_sealed_certificate

    try:
        result = validate_sealed_certificate(
            lineage,
            hostname,
            live=live,
            archive=archive,
            cafile=cafile,
            min_validity_seconds=min_validity_seconds,
        )

        if type(result) is not dict:
            raise ValueError("Invalid engine result")

        if result.get("installation_authorized") is not False:
            raise ValueError("Unexpected authorization")

        if result.get("status") == "BLOCKED":
            return result

        if result.get("status") != "VALIDATED":
            raise ValueError("Invalid validation status")

        checks = result.get("checks")

        if type(checks) is not list:
            raise ValueError("Invalid security checks")

        if not REQUIRED_CHECKS.issubset(checks):
            raise ValueError("Mandatory security checks missing")

        fingerprint = result["certificate_sha256"]
        sequence = result["bundle_sha256_sequence"]

        if (
            type(sequence) is not list
            or len(sequence) < 2
            or sequence[0] != fingerprint
        ):
            raise ValueError("Invalid certificate sequence")

        if not all(
            isinstance(value, str)
            and re.fullmatch(r"[a-f0-9]{64}", value)
            for value in sequence
        ):
            raise ValueError("Invalid fingerprint")

        if result.get("hostname") != normalize_hostname(hostname):
            raise ValueError("Hostname mismatch")

        result = dict(result)
        result["sha256"] = fingerprint
        result["validation_engine"] = "SEALED_ONLY"

        return result

    except Exception as exc:
        return {
            "status": "BLOCKED",
            "installation_authorized": False,
            "hostname": None,
            "checks": [],
            "error": {
                "stage": "MANDATORY_SEALED_ENGINE",
                "type": type(exc).__name__,
            },
        }



def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Read-only TLS certificate validation"
    )

    parser.add_argument("lineage")
    parser.add_argument("hostname")

    args = parser.parse_args()

    result = validate_certificate(
        args.lineage,
        args.hostname,
    )

    print(json.dumps(result, indent=2))

    return 0 if result["status"] == "VALIDATED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
