"""Persistent configuration recovery primitives."""

import hashlib
import json
import os

from pathlib import Path

from core.production_journal import (
    SCHEMA_VERSION,
    decode_snapshot,
)

from core.production_transaction import (
    snapshot,
    restore,
)

from core.production_lock import transaction_lock


def load_backup(directory, target, allowed_targets):
    directory = Path(directory)
    target = Path(target)

    allowed = {
        Path(item) for item in allowed_targets
    }

    if target not in allowed:
        raise RuntimeError("Recovery target not authorized")

    name = hashlib.sha256(
        os.fsencode(target)
    ).hexdigest() + ".json"

    record = snapshot(directory / name)

    if not record.exists:
        raise RuntimeError("Backup not found")

    if record.mode != 0o600:
        raise RuntimeError("Unsafe backup permissions")

    payload = json.loads(record.data)

    if type(payload) is not dict:
        raise RuntimeError("Invalid backup record")

    if set(payload) != {"schema_version", "snapshot"}:
        raise RuntimeError("Invalid backup structure")

    if payload["schema_version"] != SCHEMA_VERSION:
        raise RuntimeError("Unsupported backup schema")

    original = decode_snapshot(payload["snapshot"])

    if original.path != target:
        raise RuntimeError("Backup target mismatch")

    if original.uid != os.geteuid():
        raise RuntimeError("Unexpected original owner")

    return original


def recover_configuration(
    directory,
    target,
    expected_applied,
    allowed_targets,
):
    with transaction_lock(directory):
        original = load_backup(
            directory,
            target,
            allowed_targets,
        )

        current = snapshot(original.path)

        if current == original:
            return "ALREADY_RESTORED"

        if current != expected_applied:
            raise RuntimeError(
                "Configuration changed; recovery blocked"
            )

        restore(original, expected_applied)

        return "RESTORED"
