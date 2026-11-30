"""Exclusive installation transaction lock."""

import fcntl
import os
import stat

from contextlib import contextmanager
from pathlib import Path


@contextmanager
def transaction_lock(directory):
    directory = Path(directory)

    if not directory.is_absolute():
        raise ValueError("Absolute directory required")

    if ".." in directory.parts:
        raise ValueError("Parent traversal rejected")

    directory_fd = os.open(
        directory,
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC,
    )

    fd = None

    try:
        info = os.fstat(directory_fd)

        if info.st_uid != os.geteuid():
            raise RuntimeError("Unexpected directory owner")

        if stat.S_IMODE(info.st_mode) != 0o700:
            raise RuntimeError("Unsafe directory permissions")

        fd = os.open(
            "transaction.lock",
            os.O_RDWR
            | os.O_CREAT
            | os.O_NOFOLLOW
            | os.O_NONBLOCK
            | os.O_CLOEXEC,
            0o600,
            dir_fd=directory_fd,
        )

        info = os.fstat(fd)

        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("Invalid lock file")

        if info.st_uid != os.geteuid():
            raise RuntimeError("Unexpected lock owner")

        if info.st_nlink != 1:
            raise RuntimeError("Invalid lock link count")

        if stat.S_IMODE(info.st_mode) != 0o600:
            raise RuntimeError("Unsafe lock permissions")

        try:
            fcntl.flock(
                fd,
                fcntl.LOCK_EX | fcntl.LOCK_NB,
            )
        except BlockingIOError as exc:
            raise RuntimeError(
                "Another transaction is active"
            ) from exc

        yield

    finally:
        if fd is not None:
            os.close(fd)

        os.close(directory_fd)
