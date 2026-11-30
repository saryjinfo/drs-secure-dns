"""Non-executing installation transaction manifests."""

import hashlib
import hmac
import ipaddress
import json

from core.planner import (
    validate_hostname,
    validate_clients,
)

from core.platform_profile import platform_profile


SCHEMA_VERSION = 1
MAX_MANIFEST_SIZE = 256 * 1024

PHASES = (
    "AUDIT",
    "PLAN",
    "BACKUP",
    "VALIDATE",
    "CONFIRM",
    "APPLY",
    "VERIFY",
    "COMMIT_OR_ROLLBACK",
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def canonical_bytes(value):
    """Produce deterministic JSON without non-finite numbers."""

    data = json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")

    require(
        len(data) <= MAX_MANIFEST_SIZE,
        "MANIFEST_SIZE_LIMIT",
    )

    return data


def manifest_digest(payload):
    return hashlib.sha256(
        canonical_bytes(payload)
    ).hexdigest()


def normalize_addresses(addresses):
    require(
        isinstance(addresses, list)
        and 1 <= len(addresses) <= 16,
        "INVALID_LISTEN_ADDRESSES",
    )

    result = set()

    for item in addresses:
        require(
            isinstance(item, dict),
            "INVALID_ADDRESS_ENTRY",
        )

        value = item.get("address")

        require(
            type(value) is str
            and "%" not in value,
            "INVALID_ADDRESS_VALUE",
        )

        address = ipaddress.ip_address(value)

        require(
            not (
                address.is_unspecified
                or address.is_multicast
                or address.is_link_local
            ),
            "UNSAFE_LISTEN_ADDRESS",
        )

        result.add(str(address))

    return sorted(result)


def normalize_clients(clients):
    require(
        isinstance(clients, list)
        and 1 <= len(clients) <= 16,
        "INVALID_CLIENT_COLLECTION",
    )

    require(
        all(
            type(value) is str
            and "," not in value
            and "%" not in value
            for value in clients
        ),
        "INVALID_CLIENT_ENTRY",
    )

    return validate_clients(",".join(clients))


def normalize_blockers(blockers):
    require(
        isinstance(blockers, list),
        "INVALID_BLOCKERS",
    )

    require(
        all(
            type(value) is str
            and 1 <= len(value) <= 1024
            for value in blockers
        ),
        "INVALID_BLOCKER_ENTRY",
    )

    return sorted(set(blockers))


def build_manifest(*, system, plan):
    """Describe installation intent without authorizing it."""

    require(
        isinstance(system, dict),
        "INVALID_SYSTEM",
    )

    require(
        isinstance(plan, dict),
        "INVALID_PLAN",
    )

    require(
        plan.get("mode") == "PLAN_ONLY",
        "PLAN_ONLY_REQUIRED",
    )

    require(
        plan.get("installation_authorized") is False,
        "INSTALLATION_AUTHORIZATION_REJECTED",
    )

    require(
        plan.get("production_authorized", False) is False,
        "PRODUCTION_AUTHORIZATION_REJECTED",
    )

    profile = platform_profile(system)

    hostname = plan.get("hostname")

    require(
        type(hostname) is str,
        "INVALID_HOSTNAME",
    )

    hostname = validate_hostname(hostname)

    addresses = normalize_addresses(
        plan.get("listen_addresses")
    )

    clients = normalize_clients(
        plan.get("trusted_clients")
    )

    protocols = plan.get("protocols")

    require(
        isinstance(protocols, dict)
        and set(protocols) == {
            "DoH", "DoT", "DNSSEC"
        }
        and all(
            protocols[name] is True
            for name in protocols
        ),
        "REQUIRED_PROTOCOLS_MISSING",
    )

    certificate = plan.get("certificate_mode")

    require(
        certificate in ("existing", "acme"),
        "INVALID_CERTIFICATE_MODE",
    )

    strategy = plan.get("https_strategy")

    require(
        strategy in (
            "NATIVE_BIND_CANDIDATE",
            "SNI_INTEGRATION_REVIEW",
            "UNKNOWN",
        ),
        "INVALID_HTTPS_STRATEGY",
    )

    transaction = plan.get("package_transaction")

    require(
        isinstance(transaction, dict),
        "INVALID_PACKAGE_TRANSACTION",
    )

    require(
        transaction.get("installation_authorized", False)
        is False,
        "PACKAGE_AUTHORIZATION_REJECTED",
    )

    require(
        transaction.get("status")
        in ("READY", "BLOCKED"),
        "INVALID_PACKAGE_STATUS",
    )

    blockers = normalize_blockers(
        plan.get("blockers")
    )

    if transaction["status"] != "READY":
        blockers.append(
            "Package transaction requires review"
        )

    if strategy == "UNKNOWN":
        blockers.append(
            "HTTPS strategy unavailable"
        )

    # These are mandatory development safety holds.
    # No production manifest can be applied in A3.

    blockers.extend([
        "Backup and rollback not implemented",
        "Production configuration not validated",
        "Production execution not implemented",
    ])

    payload = {
        "schema_version": SCHEMA_VERSION,
        "state": "PLAN_ONLY",
        "platform": {
            "id": system["id"],
            "version": str(system["version"]),
            "family": profile.family,
            "package_manager": profile.package_manager,
        },
        "dns": {
            "hostname": hostname,
            "listen_addresses": addresses,
            "trusted_clients": clients,
            "protocols": {
                "DoH": True,
                "DoT": True,
                "DNSSEC": True,
            },
            "certificate_mode": certificate,
            "https_strategy": strategy,
        },
        "package_plan": {
            "status": transaction["status"],
            "sha256": manifest_digest(transaction),
        },
        "configuration_targets": {
            "bind": profile.bind_config,
            "apache_directory":
                profile.apache_config_directory,
            "firewall": profile.firewall,
        },
        "phases": list(PHASES),
        "blockers": sorted(set(blockers)),
        "planned_mutations": [],
        "installation_authorized": False,
        "production_authorized": False,
        "rollback_available": False,
    }

    return {
        "payload": payload,
        "sha256": manifest_digest(payload),
    }


def verify_manifest(manifest, *, system, plan):
    """Compare against a fresh manifest from trusted inputs."""

    require(
        isinstance(manifest, dict)
        and set(manifest) == {"payload", "sha256"},
        "INVALID_MANIFEST_ENVELOPE",
    )

    supplied = manifest["sha256"]

    require(
        type(supplied) is str
        and len(supplied) == 64
        and all(
            char in "0123456789abcdef"
            for char in supplied
        ),
        "INVALID_MANIFEST_DIGEST",
    )

    actual = manifest_digest(
        manifest["payload"]
    )

    require(
        hmac.compare_digest(supplied, actual),
        "MANIFEST_DIGEST_MISMATCH",
    )

    expected = build_manifest(
        system=system,
        plan=plan,
    )

    require(
        canonical_bytes(manifest)
        == canonical_bytes(expected),
        "MANIFEST_PLAN_MISMATCH",
    )

    return True
