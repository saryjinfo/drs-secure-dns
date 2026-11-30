"""Integrated configuration transaction execution."""

from pathlib import Path

from core.production_transaction import (
    Snapshot,
    snapshot,
    apply,
    restore,
    sync_directory,
)

from core.production_lock import transaction_lock
from core.production_journal import save_backup
from core.production_recovery import load_backup


def execute_configuration(
    directory,
    changes,
    allowed_targets,
    validator,
):
    directory = Path(directory)

    allowed = {
        Path(path) for path in allowed_targets
    }

    with transaction_lock(directory):
        original_dir = directory / "original"
        expected_dir = directory / "expected"

        original_dir.mkdir(mode=0o700)
        expected_dir.mkdir(mode=0o700)

        sync_directory(directory)

        prepared = []

        for original, candidate in changes:
            if original.path not in allowed:
                raise RuntimeError("Unauthorized target")

            if snapshot(original.path) != original:
                raise RuntimeError("Original state changed")

            if original.path in {
                item[0].path for item in prepared
            }:
                raise RuntimeError("Duplicate target")

            mode = original.mode if original.exists else 0o644

            if mode not in (0o600, 0o640, 0o644):
                raise RuntimeError("Unsupported file mode")

            if type(candidate) is not bytes:
                raise TypeError("Bytes required")

            if not candidate or b"\x00" in candidate:
                raise ValueError("Invalid candidate")

            expected = Snapshot(
                path=original.path,
                exists=True,
                data=candidate,
                mode=mode,
                uid=original.uid,
                gid=original.gid,
            )

            save_backup(original_dir, original)
            save_backup(expected_dir, expected)

            prepared.append((original, expected))

        sync_directory(directory)

        from core.production_transaction import atomic_write
        import os

        atomic_write(
            directory / "configuration-ready",
            b"READY\n",
            0o600,
            os.geteuid(),
            os.getegid(),
        )

        try:
            for original, expected in prepared:
                result = apply(
                    original,
                    expected.data,
                    expected.mode,
                )

                if result != expected:
                    raise RuntimeError("Applied state mismatch")

            validator()

        except BaseException:
            errors = []

            for original, expected in reversed(prepared):
                try:
                    current = snapshot(original.path)

                    if current == original:
                        continue

                    if current != expected:
                        raise RuntimeError(
                            "Unexpected configuration state"
                        )

                    restore(original, expected)

                except Exception:
                    errors.append(str(original.path))

            if errors:
                raise RuntimeError(
                    "Manual recovery required: "
                    + ", ".join(errors)
                )

            raise

        return "CONFIGURATION_APPLIED"


def rollback_configuration(
    directory,
    targets,
    allowed_targets,
):
    directory = Path(directory)

    with transaction_lock(directory):
        prepared = []

        for target in targets:
            original = load_backup(
                directory / "original",
                target,
                allowed_targets,
            )

            expected = load_backup(
                directory / "expected",
                target,
                allowed_targets,
            )

            current = snapshot(target)

            if current not in (original, expected):
                raise RuntimeError(
                    "External modification; rollback blocked"
                )

            prepared.append((original, expected))

        for original, expected in reversed(prepared):
            if snapshot(original.path) != original:
                restore(original, expected)

        return "CONFIGURATION_RESTORED"


def activate_and_verify(hostname):
    """Activate services and verify the installed DNS endpoints."""

    from core.production_services import (
        validate_bind,
        validate_apache,
        start_bind,
        reload_apache,
        run,
    )

    from core.installation_verify import verify_installation

    validate_bind()
    validate_apache()

    try:
        start_bind()
        reload_apache()

        if verify_installation(hostname) != 0:
            raise RuntimeError(
                "DNS functional verification failed"
            )

    except BaseException:
        run(
            "/usr/bin/systemctl",
            "stop",
            "named.service",
        )

        raise

    return "SERVICES_VERIFIED"


def execute_and_activate(
    directory,
    changes,
    allowed_targets,
    hostname,
):
    """Apply configurations and activate services."""

    from core.production_services import reload_apache

    def validator():
        activate_and_verify(hostname)

    try:
        execute_configuration(
            directory,
            changes,
            allowed_targets,
            validator,
        )

    except BaseException:
        reload_apache()
        raise

    return "CONFIGURATION_AND_SERVICES_VERIFIED"
