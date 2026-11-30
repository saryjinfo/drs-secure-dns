"""Debian 13 production installer entry point."""

import os
import sys

from core.detection import detect_os
from core.planner import validate_hostname
from core.certificate_policy import validate_lineage
from core.production_certificate import prepare_certificate
from core.production_config import build_candidates
from core.production_packages import prepare_packages


def install(hostname, lineage=None):
    print("=== DRS SECURE DNS INSTALLER ===")

    if os.geteuid() != 0:
        print("ERROR: Root privileges required", file=sys.stderr)
        return 2

    system = detect_os()

    if (
        system["id"] != "debian"
        or str(system["version"]) != "13"
    ):
        print("ERROR: Debian 13 required")
        return 2

    try:
        hostname = validate_hostname(
            hostname or input("DNS hostname (FQDN): ")
        )

        lineage = validate_lineage(
            lineage or hostname
        )

        source = prepare_certificate(
            lineage, hostname
        )

        candidates = build_candidates(hostname)
        packages = prepare_packages(system)

    except Exception as exc:
        print(
            "INSTALLATION PREFLIGHT FAILED:",
            type(exc).__name__,
        )
        return 1

    print("Platform: Debian 13")
    print("Hostname:", hostname)
    print("Certificate: VALIDATED")
    print("Certificate SHA256:", source.fingerprint)
    print("Access policy:", candidates["access_policy"])
    print("BIND configuration: PREPARED")
    print("Apache configuration: PREPARED")

    print("Package transaction:", packages["status"])

    for pin in packages["pins"]:
        print("Package:", pin)

    if not packages["pins"]:
        print("All required packages already installed")

    print("Production execution: NOT IMPLEMENTED")
    print("NO SYSTEM CHANGES")

    return 3
