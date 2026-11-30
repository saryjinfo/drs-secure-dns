"""Persistent production transaction manifest."""

import hashlib
import hmac
import json
import os
import stat

from pathlib import Path

from core.production_transaction import (
    atomic_write,
    snapshot,
)

from core.production_certificate import (
    read_verified_source,
    verify_source_identity,
)


SCHEMA_VERSION = 1

PROXY_MODULES = {
    "proxy_module",
    "http2_module",
    "proxy_http2_module",
}


def canonical(data):
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def certificate_manifest(source):
    verify_source_identity(source)

    result = {
        "fullchain.pem": hashlib.sha256(
            read_verified_source(
                source.certificate,
                source.certificate_identity,
            )
        ).hexdigest(),
        "privkey.pem": hashlib.sha256(
            read_verified_source(
                source.private_key,
                source.private_key_identity,
            )
        ).hexdigest(),
    }

    verify_source_identity(source)

    return result


def build_system_manifest(
    service_state,
    certificates,
    targets,
):
    original_modules = set(
        service_state["apache_modules"]
    )

    payload = {
        "schema_version": SCHEMA_VERSION,
        "original_service_state": service_state,
        "expected_modules": sorted(
            original_modules | PROXY_MODULES
        ),
        "certificate_manifest": certificates,
        "configuration_targets": sorted({
            str(Path(target)) for target in targets
        }),
        "access_policy": "LOCAL_ONLY",
        "package_recovery": "RETAIN_AND_QUARANTINE",
    }

    return {
        "payload": payload,
        "sha256": hashlib.sha256(
            canonical(payload)
        ).hexdigest(),
    }


def verify_system_manifest(manifest):
    if set(manifest) != {"payload", "sha256"}:
        raise RuntimeError("Invalid manifest structure")

    payload = manifest["payload"]

    if payload["schema_version"] != SCHEMA_VERSION:
        raise RuntimeError("Unsupported manifest schema")

    expected = hashlib.sha256(
        canonical(payload)
    ).hexdigest()

    if not hmac.compare_digest(
        expected, manifest["sha256"]
    ):
        raise RuntimeError("Manifest checksum mismatch")

    return payload


def validate_journal(directory):
    directory = Path(directory)

    if not directory.is_absolute():
        raise RuntimeError("Absolute journal path required")

    if ".." in directory.parts:
        raise RuntimeError("Parent traversal rejected")

    info = directory.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.geteuid()
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise RuntimeError("Unsafe journal directory")

    return directory


def persist_system_manifest(directory, manifest):
    directory = validate_journal(directory)

    verify_system_manifest(manifest)

    target = directory / "system-manifest.json"

    if os.path.lexists(target):
        raise RuntimeError("Manifest already exists")

    atomic_write(
        target,
        canonical(manifest),
        0o600,
        os.geteuid(),
        os.getegid(),
    )

    return target


def load_system_manifest(directory):
    directory = validate_journal(directory)

    record = snapshot(
        directory / "system-manifest.json"
    )

    if not record.exists or record.mode != 0o600:
        raise RuntimeError("Invalid manifest file")

    manifest = json.loads(record.data)

    return verify_system_manifest(manifest)


EXECUTION_PHASES = (
    "PREPARED",
    "BIND_MASK",
    "PACKAGES",
    "CERTIFICATES",
    "APACHE_MODULES",
    "CONFIGURATION",
    "ACTIVATION",
    "VERIFICATION",
    "COMMITTED",
)


def load_execution_state(directory):
    directory = validate_journal(directory)

    record = snapshot(
        directory / "execution-state.json"
    )

    if not record.exists:
        return None

    if record.mode != 0o600:
        raise RuntimeError("Unsafe execution journal")

    state = json.loads(record.data)

    if set(state) != {"phase", "status"}:
        raise RuntimeError("Invalid execution state")

    if state["phase"] not in EXECUTION_PHASES:
        raise RuntimeError("Unknown execution phase")

    if state["status"] not in (
        "STARTED", "COMPLETED"
    ):
        raise RuntimeError("Invalid execution status")

    return state


def record_execution_state(directory, phase, status):
    directory = validate_journal(directory)

    if phase not in EXECUTION_PHASES:
        raise RuntimeError("Unknown execution phase")

    if status not in ("STARTED", "COMPLETED"):
        raise RuntimeError("Invalid execution status")

    previous = load_execution_state(directory)

    current = {
        "phase": phase,
        "status": status,
    }

    if previous is None:
        if current != {
            "phase": "PREPARED",
            "status": "STARTED",
        }:
            raise RuntimeError("Invalid initial state")

    elif previous == current:
        return current

    elif previous["status"] == "STARTED":
        if (
            phase != previous["phase"]
            or status != "COMPLETED"
        ):
            raise RuntimeError("Incomplete execution phase")

    else:
        index = EXECUTION_PHASES.index(previous["phase"])

        if index + 1 >= len(EXECUTION_PHASES):
            raise RuntimeError("Transaction already committed")

        if (
            phase != EXECUTION_PHASES[index + 1]
            or status != "STARTED"
        ):
            raise RuntimeError("Invalid phase transition")

    atomic_write(
        directory / "execution-state.json",
        canonical(current),
        0o600,
        os.geteuid(),
        os.getegid(),
    )

    return current
