"""Persistent expected configuration state."""

from pathlib import Path

from core.production_transaction import (
    Snapshot,
    snapshot,
    apply,
)

from core.production_journal import save_backup
from core.production_recovery import load_backup
from core.production_lock import transaction_lock


def prepare_and_apply(directory, target, candidate, allowed_targets):
    directory = Path(directory)
    target = Path(target)

    if target not in {Path(p) for p in allowed_targets}:
        raise RuntimeError("Configuration target not authorized")

    if type(candidate) is not bytes:
        raise TypeError("Bytes required")

    if not candidate or b"\x00" in candidate:
        raise ValueError("Invalid candidate")

    with transaction_lock(directory):
        original = snapshot(target)

        mode = original.mode if original.exists else 0o644

        if mode not in (0o600, 0o640, 0o644):
            raise RuntimeError("Unsupported original mode")

        expected = Snapshot(
            path=target,
            exists=True,
            data=candidate,
            mode=mode,
            uid=original.uid,
            gid=original.gid,
        )

        original_dir = directory / "original"
        expected_dir = directory / "expected"

        original_dir.mkdir(mode=0o700, exist_ok=True)
        expected_dir.mkdir(mode=0o700, exist_ok=True)

        save_backup(original_dir, original)
        save_backup(expected_dir, expected)

        applied = apply(original, candidate, mode)

        if applied != expected:
            raise RuntimeError("Applied state mismatch")

        return applied


def load_transaction(directory, target, allowed_targets):
    directory = Path(directory)

    with transaction_lock(directory):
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

        return original, expected
