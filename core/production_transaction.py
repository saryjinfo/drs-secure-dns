"""Configuration transaction primitives."""

import hashlib
import os
import stat
import tempfile

from dataclasses import dataclass
from pathlib import Path


MAX_SIZE = 1024 * 1024


def digest(data):
    return hashlib.sha256(data).hexdigest()


@dataclass(frozen=True)
class Snapshot:
    path: Path
    exists: bool
    data: bytes
    mode: int
    uid: int
    gid: int


def snapshot(path):
    path = Path(path)

    if not path.is_absolute():
        raise ValueError("Absolute path required")

    if ".." in path.parts:
        raise ValueError("Parent traversal rejected")

    try:
        fd = os.open(
            path,
            os.O_RDONLY
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_CLOEXEC,
        )
    except FileNotFoundError:
        return Snapshot(
            path, False, b"", 0o600,
            os.geteuid(), os.getegid(),
        )

    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())

        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("Not a regular file")

        if info.st_nlink != 1:
            raise RuntimeError("Hard link rejected")

        if info.st_uid != os.geteuid():
            raise RuntimeError("Unexpected owner")

        if info.st_mode & 0o022:
            raise RuntimeError("Unsafe permissions")

        if info.st_size > MAX_SIZE:
            raise RuntimeError("File too large")

        data = stream.read(MAX_SIZE + 1)

        after = os.fstat(stream.fileno())

        if (
            len(data) != info.st_size
            or info.st_mtime_ns != after.st_mtime_ns
            or info.st_ctime_ns != after.st_ctime_ns
        ):
            raise RuntimeError("File changed during read")

    return Snapshot(
        path,
        True,
        data,
        stat.S_IMODE(info.st_mode),
        info.st_uid,
        info.st_gid,
    )


def sync_directory(path):
    fd = os.open(
        path,
        os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
    )

    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def atomic_write(path, data, mode, uid, gid):
    path = Path(path)

    if type(data) is not bytes:
        raise TypeError("Bytes required")

    if len(data) > MAX_SIZE:
        raise ValueError("Size limit exceeded")

    if mode not in (0o600, 0o640, 0o644):
        raise ValueError("Unsupported mode")

    fd, temporary = tempfile.mkstemp(
        prefix=".drs-transaction-",
        dir=path.parent,
    )

    try:
        with os.fdopen(fd, "wb") as stream:
            os.fchown(stream.fileno(), uid, gid)
            os.fchmod(stream.fileno(), mode)

            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())

        os.replace(temporary, path)
        sync_directory(path.parent)

    finally:
        if os.path.lexists(temporary):
            os.unlink(temporary)


def apply(original, candidate, mode=0o644):
    if snapshot(original.path) != original:
        raise RuntimeError("Original configuration changed")

    if not candidate or b"\x00" in candidate:
        raise ValueError("Invalid configuration")

    atomic_write(
        original.path,
        candidate,
        mode,
        original.uid,
        original.gid,
    )

    return snapshot(original.path)


def restore(original, applied):
    if original.path != applied.path:
        raise RuntimeError("Transaction path mismatch")

    if snapshot(original.path) != applied:
        raise RuntimeError("Applied configuration changed")

    if original.exists:
        atomic_write(
            original.path,
            original.data,
            original.mode,
            original.uid,
            original.gid,
        )
    else:
        original.path.unlink()
        sync_directory(original.path.parent)

    if snapshot(original.path) != original:
        raise RuntimeError("Rollback verification failed")
