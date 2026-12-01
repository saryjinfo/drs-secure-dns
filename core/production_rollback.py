"""Coordinated production recovery operations."""

from pathlib import Path

from core.production_services import (
    recover_bind_service,
    restore_apache_modules,
    reload_apache,
)

from core.production_execution import rollback_configuration
from core.production_certificate import recover_certificate
from core.production_lock import transaction_lock


def rollback_system(
    journal,
    original_service_state,
    expected_modules,
    certificate_manifest,
    targets,
    allowed_targets,
):
    """Recover a fresh installation in dependency order."""

    journal = Path(journal)

    with transaction_lock(journal):
        result = recover_bind_service(
            original_service_state["services"]["named.service"]
        )

        print(result)

        result = rollback_configuration(
            journal / "configuration",
            targets,
            allowed_targets,
        )

        print(result)

        result = restore_apache_modules(
            original_service_state["apache_modules"],
            expected_modules,
        )

        print(result)

        reload_apache()

        result = recover_certificate(
            certificate_manifest
        )

        print(result)

        print("NEW PACKAGES RETAINED")
        print("BIND QUARANTINED")

        return "SYSTEM_RECOVERY_COMPLETE"


def phase_recovery_plan(state):
    """Determine recovery requirements from persistent execution state."""

    from core.production_manifest import EXECUTION_PHASES

    if state is None:
        return []

    phase = state["phase"]
    status = state["status"]

    if phase not in EXECUTION_PHASES:
        raise RuntimeError("Unknown transaction phase")

    if status not in {"STARTED", "COMPLETED"}:
        raise RuntimeError("Unknown transaction status")

    index = EXECUTION_PHASES.index(phase)

    def reached(name):
        return index >= EXECUTION_PHASES.index(name)

    operations = []

    if reached("BIND_MASK"):
        operations.append("inspect_bind_state")

    if reached("BIND_MASK"):
        operations.append("quarantine_bind")

    if reached("PACKAGES"):
        operations.append("inspect_package_state")

    if reached("CONFIGURATION"):
        operations.append("restore_configuration")

    if reached("APACHE_MODULES"):
        operations.append("restore_apache_modules")

    if reached("ACTIVATION"):
        operations.append("reload_apache")

    if reached("CERTIFICATES"):
        operations.append("recover_certificates")

    if reached("BIND_MASK"):
        operations.append("verify_bind_quarantine")

    return operations


def execute_recovery_plan(state, operations):
    """Execute only the recovery operations required by the journal."""

    plan = phase_recovery_plan(state)

    missing = [
        name for name in plan
        if not callable(operations.get(name))
    ]

    if missing:
        raise RuntimeError(
            "Missing recovery operations: "
            + ", ".join(missing)
        )

    completed = []

    for name in plan:
        print(f"RECOVERY {name}: STARTED")

        try:
            operations[name]()
        except Exception as exc:
            raise RuntimeError(
                f"Recovery blocked at {name}"
            ) from exc

        completed.append(name)

        print(f"RECOVERY {name}: COMPLETED")

    return completed


def load_recovery_context(journal):
    """Load and validate persistent transaction metadata."""

    from core.production_manifest import (
        validate_journal,
        load_system_manifest,
        load_execution_state,
        validate_recovery_targets,
    )

    journal = validate_journal(Path(journal))
    state = load_execution_state(journal)

    if state is None:
        raise RuntimeError("Transaction state missing")

    plan = phase_recovery_plan(state)

    if not plan:
        return {
            "journal": journal,
            "state": state,
            "plan": [],
            "manifest": None,
            "targets": (),
        }

    payload = load_system_manifest(journal)
    targets = validate_recovery_targets(payload)

    original = payload["original_service_state"]
    services = original["services"]

    required = {
        "named.service",
        "named-resolvconf.service",
        "apache2.service",
    }

    if set(services) != required:
        raise RuntimeError("Incomplete original service state")

    for unit in required:
        if not {
            "LoadState",
            "ActiveState",
            "UnitFileState",
            "MainPID",
        }.issubset(services[unit]):
            raise RuntimeError("Incomplete unit metadata")

    for unit in (
        "named.service",
        "named-resolvconf.service",
    ):
        from core.production_services import validate_inactive_unit
        validate_inactive_unit(services[unit])

    if services["apache2.service"]["ActiveState"] != "active":
        raise RuntimeError("Unexpected original Apache state")

    return {
        "journal": journal,
        "state": state,
        "plan": plan,
        "manifest": payload,
        "targets": targets,
    }


def build_recovery_operations(context):
    """Connect validated journal metadata to recovery operations."""

    from core.production_services import (
        capture_unit_state,
        bind_recovery_plan,
        recover_bind_units,
        run,
    )

    from core.production_manifest import (
        validate_recovery_targets,
    )

    if not context["plan"]:
        return {}

    journal = context["journal"]
    payload = context["manifest"]
    targets = validate_recovery_targets(payload)

    original = payload["original_service_state"]
    original_bind = original["services"]["named.service"]

    def inspect_bind():
        current = capture_unit_state("named.service")
        bind_recovery_plan(original_bind, current)

    def inspect_packages():
        policy = Path("/usr/sbin/policy-rc.d")

        import os

        if os.path.lexists(policy):
            raise RuntimeError(
                "Service policy requires manual inspection"
            )

        output = run("/usr/bin/dpkg", "--audit")

        if output.strip():
            raise RuntimeError(
                "Incomplete package transaction"
            )

    def quarantine_bind():
        recover_bind_units(original["services"])

    def restore_configuration():
        directory = journal / "configuration"

        from core.production_transaction import snapshot
        from core.production_manifest import validate_journal

        import os

        state = context["state"]

        interrupted = state == {
            "phase": "CONFIGURATION",
            "status": "STARTED",
        }

        if not os.path.lexists(directory):
            if interrupted:
                print("CONFIGURATION NOT STARTED")
                return

            raise RuntimeError("Configuration journal missing")

        validate_journal(directory)

        marker = snapshot(
            directory / "configuration-ready"
        )

        if not marker.exists:
            if interrupted:
                print("CONFIGURATION BACKUP INCOMPLETE")
                print("NO CONFIGURATION WRITES EXPECTED")
                return

            raise RuntimeError("Configuration marker missing")

        if marker.mode != 0o600 or marker.data != b"READY\n":
            raise RuntimeError("Invalid configuration marker")

        rollback_configuration(
            directory,
            targets,
            set(targets),
        )

    def restore_modules():
        restore_apache_modules(
            original["apache_modules"],
            payload["expected_modules"],
        )

    def restore_certificates():
        recover_certificate(
            payload["certificate_manifest"]
        )

    def verify_quarantine():
        import os

        for unit in (
            "named.service",
            "named-resolvconf.service",
        ):
            current = capture_unit_state(unit)

            if current["ActiveState"] != "inactive":
                raise RuntimeError(
                    "DNS service is not inactive"
                )

            mask = Path("/etc/systemd/system") / unit

            if (
                not mask.is_symlink()
                or os.readlink(mask) != "/dev/null"
            ):
                raise RuntimeError(
                    "DNS safety mask missing"
                )

        for unit in ("named.service", "named-resolvconf.service"):
            previous = original["services"][unit]
            if previous["UnitFileState"] == "disabled":
                run("/usr/bin/systemctl", "unmask", unit)
                current = capture_unit_state(unit)
                if current != previous:
                    raise RuntimeError("Original DNS unit state not restored")


    return {
        "inspect_bind_state": inspect_bind,
        "inspect_package_state": inspect_packages,
        "quarantine_bind": quarantine_bind,
        "restore_configuration": restore_configuration,
        "restore_apache_modules": restore_modules,
        "reload_apache": reload_apache,
        "recover_certificates": restore_certificates,
        "verify_bind_quarantine": verify_quarantine,
    }


def rollback():
    """Production rollback command."""

    import os
    import sys

    if os.geteuid() != 0:
        print(
            "ERROR: Root privileges required",
            file=sys.stderr,
        )
        return 2

    if not confirm_recovery():
        print("Rollback cancelled")
        return 2

    try:
        result = run_production_recovery()
    except Exception as exc:
        print(
            "ROLLBACK BLOCKED OR FAILED:",
            str(exc),
            file=sys.stderr,
        )
        return 1

    if result not in {
        "RECOVERY_COMPLETED",
        "ALREADY_RECOVERED",
    }:
        return 1

    print(result)
    return 0


def recover_transaction(journal):
    """Recover a recorded transaction under the caller's lock."""

    from core.production_manifest import (
        load_recovery_state,
        record_recovery_state,
    )

    previous = load_recovery_state(journal)

    if previous == {"status": "COMPLETED"}:
        return "ALREADY_RECOVERED"

    if previous is not None:
        raise RuntimeError(
            "Interrupted or blocked recovery requires manual review"
        )

    context = load_recovery_context(journal)
    operations = build_recovery_operations(context)

    record_recovery_state(journal, "STARTED")

    try:
        execute_recovery_plan(
            context["state"],
            operations,
        )

        record_recovery_state(journal, "COMPLETED")

    except BaseException:
        current = load_recovery_state(journal)

        if current == {"status": "STARTED"}:
            record_recovery_state(journal, "BLOCKED")

        raise

    return "RECOVERY_COMPLETED"


def run_production_recovery():
    """Recover a transaction under the global production lock."""

    import os

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    from core.production_lock import production_transaction

    with production_transaction(create=False) as journal:
        return recover_transaction(journal)


def confirm_recovery():
    """Require explicit administrator authorization."""

    import sys

    if not sys.stdin.isatty():
        return False

    print("WARNING: Production rollback")
    print("Managed configuration will be restored.")
    print("Newly installed packages will be retained.")
    print("BIND will be quarantined.")

    try:
        answer = input(
            "Type ROLLBACK to authorize recovery: "
        )
    except (EOFError, KeyboardInterrupt):
        return False

    return answer.strip() == "ROLLBACK"
