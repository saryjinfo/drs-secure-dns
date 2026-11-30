"""Common non-activating interface for DRS DNS runtime tests."""

import argparse
import hashlib
import json
import sys

from dataclasses import asdict

from core.platform_profile import DEBIAN, ALMALINUX
from core.runtime_config import runtime_configuration


MODES = ("native", "proxy", "recursive")

SCHEMA_VERSION = 1


def configuration_digest(content):
    if content is None:
        return None

    return hashlib.sha256(
        content.encode("utf-8")
    ).hexdigest()


def build_runtime_plan(*, profile, mode):
    """Describe a sandbox runtime without executing commands."""

    config = runtime_configuration(
        profile=profile,
        mode=mode,
    )

    recursive = config["recursive"]
    proxy = mode in ("proxy", "recursive")

    stages = [
        "RESOURCE_PREFLIGHT",
        "PRODUCTION_BASELINE",
        "NAMESPACE_SETUP",
        "NAMESPACE_VERIFICATION",
        "FILESYSTEM_SETUP",
        "FILESYSTEM_VERIFICATION",
        "TLS_FIXTURES",
        "CONFIGURATION_GENERATION",
        "CONFIGURATION_VALIDATION",
        "BIND_START",
    ]

    if proxy:
        stages.append("APACHE_START")

    stages.extend([
        "LISTENER_VERIFICATION",
        "TRANSPORT_VERIFICATION",
    ])

    if recursive:
        stages.append("DNSSEC_VERIFICATION")

    stages.extend([
        "SERVICE_CLEANUP",
        "PRODUCTION_INTEGRITY",
        "FINAL_REPORT",
    ])

    ports = asdict(config["ports"])

    if not proxy:
        ports.pop("backend")

    return {
        "schema_version": SCHEMA_VERSION,
        "status": "PLAN_ONLY",
        "mode": mode,
        "family": config["family"],
        "bind_user": config["bind_user"],
        "recursive": recursive,
        "apache_required": proxy,
        "ports": ports,
        "namespaces": {
            "mount": True,
            "pid": True,
            "network": not recursive,
        },
        "shared_network_confirmation_required": recursive,
        "external_dns_required": recursive,
        "loopback_only_listeners": True,
        "tls_directory": config["tls_directory"],
        "state_directory": config["state_directory"],
        "configuration_sha256": {
            "bind": configuration_digest(
                config["bind_config"]
            ),
            "apache": configuration_digest(
                config["apache_config"]
            ),
        },
        "stages": stages,
        "execution_available": False,
        "runtime_authorized": False,
        "installation_authorized": False,
        "production_authorized": False,
        "command_executed": False,
    }


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="DRS Secure DNS sandbox runtime planner",
        allow_abbrev=False,
    )

    parser.add_argument(
        "--mode",
        choices=MODES,
        required=True,
    )

    parser.add_argument(
        "--platform",
        choices=("debian", "almalinux"),
        required=True,
    )

    args = parser.parse_args(argv)

    profile = (
        DEBIAN
        if args.platform == "debian"
        else ALMALINUX
    )

    result = build_runtime_plan(
        profile=profile,
        mode=args.mode,
    )

    json.dump(result, sys.stdout, indent=2)
    sys.stdout.write("\n")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
