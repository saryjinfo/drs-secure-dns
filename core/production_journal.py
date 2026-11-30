"""Persistent configuration backup records."""

import base64
import hashlib
import json
import os
import stat

from pathlib import Path

from core.production_transaction import (
    Snapshot,
    atomic_write,
)


SCHEMA_VERSION = 1

MAX_SNAPSHOT_SIZE = 512 * 1024


def encode_snapshot(original):
    if len(original.data) > MAX_SNAPSHOT_SIZE:
        raise ValueError("Snapshot size limit exceeded")

    return {
        "path": str(original.path),
        "exists": original.exists,
        "mode": original.mode,
        "uid": original.uid,
        "gid": original.gid,
        "sha256": hashlib.sha256(
            original.data
        ).hexdigest(),
        "data": base64.b64encode(
            original.data
        ).decode("ascii"),
    }


def decode_snapshot(record):
    data = base64.b64decode(
        record["data"], validate=True
    )

    if len(data) > MAX_SNAPSHOT_SIZE:
        raise ValueError("Snapshot size limit exceeded")

    if hashlib.sha256(data).hexdigest() != record["sha256"]:
        raise ValueError("Snapshot checksum mismatch")

    path = Path(record["path"])

    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("Invalid snapshot path")

    if type(record["exists"]) is not bool:
        raise ValueError("Invalid existence state")

    if record["mode"] not in (0o600, 0o640, 0o644):
        raise ValueError("Unsupported file mode")

    if not record["exists"] and data:
        raise ValueError("Invalid absent-file snapshot")

    for key in ("uid", "gid"):
        if type(record[key]) is not int or record[key] < 0:
            raise ValueError("Invalid file ownership")

    return Snapshot(
        path=path,
        exists=record["exists"],
        data=data,
        mode=record["mode"],
        uid=record["uid"],
        gid=record["gid"],
    )


def save_backup(directory, original):
    directory = Path(directory)

    if not directory.is_absolute():
        raise ValueError("Absolute journal directory required")

    info = directory.lstat()

    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("Invalid journal directory")

    if info.st_uid != os.geteuid():
        raise RuntimeError("Unexpected journal owner")

    if stat.S_IMODE(info.st_mode) != 0o700:
        raise RuntimeError("Unsafe journal permissions")

    name = hashlib.sha256(
        os.fsencode(original.path)
    ).hexdigest() + ".json"

    target = directory / name

    if os.path.lexists(target):
        raise RuntimeError("Backup already exists")

    payload = {
        "schema_version": SCHEMA_VERSION,
        "snapshot": encode_snapshot(original),
    }

    data = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
    ).encode("ascii")

    atomic_write(
        target,
        data,
        0o600,
        os.geteuid(),
        os.getegid(),
    )

    return target
