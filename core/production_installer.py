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
        from core.production_services import capture_unit_state

        bind_state = capture_unit_state("named.service")

        if bind_state["ActiveState"] == "active":
            from core.installation_verify import verify_installation

            print("BIND: ALREADY INSTALLED")
            print("Existing DNS deployment detected")
            print("Checking existing DNS functionality")

            result = verify_installation(hostname)

            if result == 0:
                print("DNSSEC: VERIFIED")
                print("DoT: VERIFIED")
                print("DoH: VERIFIED")
                print("INSTALLATION ALREADY COMPLETE")
                print("NO SYSTEM CHANGES")
                return 0

            print("Existing configuration requires adjustment")
            return 1

        environment = preflight_production(hostname)

    except Exception as exc:
        print(
            "INSTALLATION PREFLIGHT FAILED:",
            str(exc),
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

    if not confirm_installation():
        print("Installation cancelled")
        return 2

    try:
        result = run_production_installation(
            system,
            hostname,
            source,
            candidates,
            packages,
            environment,
        )

    except Exception as exc:
        print(
            "INSTALLATION BLOCKED OR FAILED:",
            str(exc),
            file=sys.stderr,
        )
        return 1

    if result != "TRANSACTION_COMMITTED":
        print("Installation not committed", file=sys.stderr)
        return 1

    print("INSTALLATION COMMITTED")
    return 0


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


def run_installation_transaction(
    system,
    hostname,
    source,
    candidates,
    packages,
    environment,
    journal,
):
    """Run the integrated transaction under an exclusive lock."""

    if os.geteuid() == 0:
        raise RuntimeError(
            "Production transaction blocked pending recovery validation"
        )

    from pathlib import Path
    from core.production_lock import transaction_lock
    from core.production_manifest import validate_journal

    journal = validate_journal(Path(journal))

    with transaction_lock(journal):
        operations = build_installation_operations(
            system,
            hostname,
            source,
            candidates,
            packages,
            environment,
            journal,
        )

        return execute_with_recovery(
            journal,
            operations,
        )


def execute_transaction_phases(journal, operations):
    """Execute installation phases with persistent state tracking."""

    from core.production_manifest import (
        EXECUTION_PHASES,
        load_execution_state,
        record_execution_state,
    )

    phases = EXECUTION_PHASES[:-1]

    if set(operations) != set(phases):
        raise RuntimeError("Incomplete installation operations")

    if not all(callable(operations[p]) for p in phases):
        raise RuntimeError("Invalid installation operation")

    if load_execution_state(journal) is not None:
        raise RuntimeError(
            "Existing transaction requires recovery"
        )

    for phase in phases:
        record_execution_state(
            journal, phase, "STARTED"
        )

        operations[phase]()

        record_execution_state(
            journal, phase, "COMPLETED"
        )

        print(f"PHASE {phase}: COMPLETED")

    record_execution_state(
        journal, "COMMITTED", "STARTED"
    )

    record_execution_state(
        journal, "COMMITTED", "COMPLETED"
    )

    return "TRANSACTION_COMMITTED"


def build_installation_operations(
    system,
    hostname,
    source,
    candidates,
    packages,
    environment,
    journal,
):
    """Connect production operations to the transaction engine."""

    from pathlib import Path

    from core.production_transaction import snapshot

    from core.production_manifest import (
        certificate_manifest,
        build_system_manifest,
        persist_system_manifest,
    )

    from core.production_services import (
        capture_service_state,
        mask_bind,
        enable_proxy,
        validate_bind,
        validate_apache,
        start_bind,
        reload_apache,
    )

    from core.production_packages import execute_packages
    from core.production_certificate import deploy_certificate
    from core.production_execution import execute_configuration
    from core.installation_verify import verify_installation

    journal = Path(journal)

    bind_target = Path("/etc/bind/named.conf.options")
    apache_target = environment["apache_target"]

    targets = {bind_target, apache_target}

    def prepare():
        if preflight_production(hostname) != environment:
            raise RuntimeError("Production environment changed")

        if prepare_packages(system) != packages:
            raise RuntimeError("Package transaction changed")

        service_state = capture_service_state()

        from core.production_manifest import validate_recovery_targets
        from core.production_services import run, validate_inactive_unit
        from pathlib import Path
        for unit in ("named.service", "named-resolvconf.service"):
            validate_inactive_unit(service_state["services"][unit])
            path = Path("/etc/systemd/system") / unit
            if os.path.lexists(path) and not (
                path.is_symlink() and os.readlink(path) == "/dev/null"
            ):
                raise RuntimeError("Existing DNS override requires review")
        # Never replace a custom pre-existing options file automatically.
        if "bind9" in packages["before"]:
            from hashlib import md5
            conffiles = run("/usr/bin/dpkg-query", "-W", "-f=${Conffiles}", "bind9")
            hashes = {parts[0]: parts[1] for line in conffiles.splitlines()
                      if len(parts := line.split()) >= 2}
            original = snapshot(bind_target)
            if not original.exists or hashes.get(str(bind_target)) != md5(original.data, usedforsecurity=False).hexdigest():
                raise RuntimeError("Custom existing BIND options require review")
        if os.path.lexists("/usr/sbin/policy-rc.d"):
            raise RuntimeError("Existing policy-rc.d preserved")
        if run("/usr/bin/dpkg", "--audit").strip():
            raise RuntimeError("DPKG maintenance required")
        manifest = build_system_manifest(
            service_state,
            certificate_manifest(source),
            targets,
        )

        validate_recovery_targets(manifest["payload"])
        persist_system_manifest(journal, manifest)

    def install_packages():
        execute_packages(system, packages)

    def install_certificates():
        deploy_certificate(source)

    def configure():
        config_journal = journal / "configuration"
        config_journal.mkdir(mode=0o700)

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

        def validate():
            validate_bind()
            validate_apache()

        execute_configuration(
            config_journal,
            changes,
            targets,
            validate,
        )

    def activate():
        start_bind()
        reload_apache()

    def verify():
        from core.production_services import run
        from core.environment import detect_listeners
        listeners = detect_listeners()
        if listeners is None:
            raise RuntimeError("Listener inspection unavailable")
        for item in listeners:
            if item["port"] in (53, 853, 18080):
                address = item["endpoint"].rsplit(":", 1)[0].strip("[]")
                if address not in {"127.0.0.1", "::1"}:
                    raise RuntimeError("Non-loopback DNS listener detected")
        if verify_installation(hostname) != 0:
            raise RuntimeError(
                "Installation verification failed"
            )
        run("/usr/bin/systemctl", "enable", "named.service")

    return {
        "PREPARED": prepare,
        "BIND_MASK": mask_bind,
        "PACKAGES": install_packages,
        "CERTIFICATES": install_certificates,
        "APACHE_MODULES": enable_proxy,
        "CONFIGURATION": configure,
        "ACTIVATION": activate,
        "VERIFICATION": verify,
    }


def execute_with_recovery(journal, operations):
    """Coordinate installation and recovery under the caller's lock."""

    from core.production_manifest import (
        load_execution_state,
        load_recovery_state,
        record_recovery_state,
    )

    from core.production_rollback import (
        load_recovery_context,
        build_recovery_operations,
        execute_recovery_plan,
    )

    if load_execution_state(journal) is not None:
        raise RuntimeError(
            "Existing transaction requires inspection"
        )

    try:
        return execute_transaction_phases(
            journal,
            operations,
        )

    except BaseException as installation_error:
        print(
            "INSTALLATION FAILED:",
            type(installation_error).__name__,
        )

        try:
            state = load_execution_state(journal)

            if state is None:
                print("NO RECORDED INSTALLATION PHASE")

            else:
                record_recovery_state(journal, "STARTED")

                context = load_recovery_context(journal)

                recovery = build_recovery_operations(
                    context
                )

                execute_recovery_plan(
                    context["state"],
                    recovery,
                )

                record_recovery_state(journal, "COMPLETED")

                print("RECOVERY OPERATIONS COMPLETED")
                print("TRANSACTION JOURNAL RETAINED")

        except BaseException as recovery_error:
            try:
                current = load_recovery_state(journal)

                if current == {"status": "STARTED"}:
                    record_recovery_state(journal, "BLOCKED")

            except Exception:
                print("RECOVERY JOURNAL UPDATE FAILED")

            print("AUTOMATIC RECOVERY: BLOCKED")
            print("MANUAL RECOVERY REQUIRED")

            raise RuntimeError(
                "Installation failed and recovery is incomplete"
            ) from recovery_error

        raise


def run_production_installation(
    system,
    hostname,
    source,
    candidates,
    packages,
    environment,
):
    """Fixed production transaction entry point."""

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    from core.production_lock import production_transaction

    with production_transaction(create=True) as journal:
        operations = build_installation_operations(
            system,
            hostname,
            source,
            candidates,
            packages,
            environment,
            journal,
        )

        return execute_with_recovery(
            journal,
            operations,
        )
