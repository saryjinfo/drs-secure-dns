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
        environment = preflight_production(hostname)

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

    print("Production preflight: PASS")
    print("Apache target:", environment["apache_target"])
    print("HTTPS strategy:", environment["https_strategy"])

    print("\n=== INSTALLATION SEQUENCE ===")

    phases = (
        "Acquire exclusive transaction lock",
        "Revalidate production environment",
        "Persist original configuration",
        "Mask BIND service before package installation",
        "Install approved package additions",
        "Deploy validated certificate pair",
        "Apply BIND configuration",
        "Validate BIND configuration",
        "Enable Apache proxy modules",
        "Apply Apache DoH integration",
        "Validate Apache configuration",
        "Activate BIND service",
        "Gracefully reload Apache",
        "Verify DNS, DoT, DoH and DNSSEC",
        "Verify access restrictions",
        "Commit installation or recover",
    )

    for number, phase in enumerate(phases, 1):
        print(f"{number:02}. {phase}")

    print("\nACCESS POLICY: LOCAL ONLY")
    print("SYSTEM RESOLVER: PRESERVE")
    print("FIREWALL: PRESERVE")
    print("EXISTING WEBSITES: PRESERVE")

    print("Production execution: NOT IMPLEMENTED")
    print("NO SYSTEM CHANGES")

    return 3


def preflight_production(hostname):
    """Inspect production prerequisites without mutations."""

    import subprocess
    from pathlib import Path

    from core.environment import (
        detect_listeners,
        detect_services,
    )

    from core.production_transaction import snapshot
    from core.production_apache import integrate_apache

    hostname = validate_hostname(hostname)

    listeners = detect_listeners()
    services = detect_services()

    if listeners is None:
        raise RuntimeError("Listener detection unavailable")

    if not isinstance(services, dict):
        raise RuntimeError("Service detection unavailable")

    if any(
        services.get(unit) == "active"
        for unit in ("named.service", "bind9.service")
    ):
        raise RuntimeError(
            "Existing BIND installation; use --verify"
        )

    conflicts = sorted({
        item["port"]
        for item in listeners
        if item["port"] in (53, 853, 18080)
    })

    if conflicts:
        raise RuntimeError(
            "Conflicting DNS listeners: "
            + ", ".join(map(str, conflicts))
        )

    if services.get("apache2.service") != "active":
        raise RuntimeError("Active Apache required")

    if not any(
        item["port"] == 443
        and item["protocol"] == "tcp"
        for item in listeners
    ):
        raise RuntimeError("HTTPS listener unavailable")

    result = subprocess.run(
        ["/usr/sbin/apache2ctl", "-t"],
        capture_output=True,
        text=True,
        timeout=15,
    )

    if result.returncode != 0:
        raise RuntimeError("Apache syntax validation failed")

    enabled = Path("/etc/apache2/sites-enabled")
    available = Path("/etc/apache2/sites-available")

    matches = {}

    for entry in sorted(enabled.glob("*.conf")):
        target = entry.resolve(strict=True)

        if target.parent != available:
            continue

        original = snapshot(target)

        if not original.exists:
            continue

        try:
            candidate = integrate_apache(
                original.data.decode("utf-8"),
                hostname,
            )
        except (ValueError, RuntimeError):
            continue

        matches[target] = (
            original,
            candidate.encode("utf-8"),
        )

    if len(matches) != 1:
        raise RuntimeError(
            "Unique compatible HTTPS VirtualHost required"
        )

    target, (original, candidate) = next(
        iter(matches.items())
    )

    if original.data == candidate:
        raise RuntimeError(
            "Existing DRS configuration requires review"
        )

    if os.path.lexists("/etc/bind/drs-tls"):
        raise RuntimeError(
            "Existing TLS directory requires review"
        )

    return {
        "hostname": hostname,
        "apache_target": target,
        "apache_original": original,
        "apache_candidate": candidate,
        "https_strategy": "APACHE_SNI",
        "access_policy": "LOCAL_ONLY",
    }


def confirm_installation():
    """Require explicit administrator approval."""

    if not sys.stdin.isatty():
        print("Interactive terminal required")
        return False

    print()
    print("WARNING: Production installation")
    print("BIND and Apache configuration will be modified.")
    print("Existing system resolver must remain unchanged.")
    print("DNS access will be restricted to localhost.")

    try:
        answer = input(
            "Type INSTALL to authorize installation: "
        )
    except (EOFError, KeyboardInterrupt):
        return False

    return answer.strip() == "INSTALL"


def execute_installation(
    system,
    hostname,
    source,
    candidates,
    packages,
    environment,
    journal,
):
    """Integrated installation sequence under development."""

    from pathlib import Path

    from core.production_lock import transaction_lock
    from core.production_transaction import snapshot
    from core.production_packages import execute_packages
    from core.production_certificate import deploy_certificate
    from core.production_services import (
        mask_bind,
        enable_proxy,
    )
    from core.production_execution import execute_and_activate

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    # Mandatory hold until complete system recovery exists.
    raise RuntimeError(
        "Production execution requires integrated system rollback"
    )

    journal = Path(journal)

    with transaction_lock(journal):
        if preflight_production(hostname) != environment:
            raise RuntimeError("Production environment changed")

        if prepare_packages(system) != packages:
            raise RuntimeError("Package transaction changed")

        mask_bind()

        execute_packages(system, packages)

        deploy_certificate(source)

        bind_target = Path(
            "/etc/bind/named.conf.options"
        )

        apache_target = environment["apache_target"]

        changes = [
            (
                snapshot(bind_target),
                candidates["bind"].encode("utf-8"),
            ),
            (
                environment["apache_original"],
                environment["apache_candidate"],
            ),
        ]

        enable_proxy()

        config_journal = journal / "configuration"
        config_journal.mkdir(mode=0o700)

        execute_and_activate(
            config_journal,
            changes,
            {bind_target, apache_target},
            hostname,
        )

    return 0
