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
