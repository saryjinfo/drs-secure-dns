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

    if reached("PACKAGES"):
        operations.append("inspect_package_state")

    if reached("ACTIVATION"):
        operations.append("quarantine_bind")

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
