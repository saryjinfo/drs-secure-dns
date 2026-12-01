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


PRODUCTION_STATE = "/var/lib/drs-secure-dns"


def production_lock():
    """Global lock shared by installation and recovery."""

    import os
    import stat
    from pathlib import Path

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    directory = Path(PRODUCTION_STATE)

    for parent in reversed(directory.parent.parents):
        info = parent.lstat()

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0
            or info.st_mode & 0o022
        ):
            raise RuntimeError("Unsafe production parent")

    info = directory.parent.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or info.st_mode & 0o022
    ):
        raise RuntimeError("Unsafe state parent")

    try:
        directory.mkdir(mode=0o700)
    except FileExistsError:
        pass

    info = directory.lstat()

    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != 0
        or stat.S_IMODE(info.st_mode) != 0o700
    ):
        raise RuntimeError("Unsafe production state directory")

    return transaction_lock(directory)


@__import__("contextlib").contextmanager
def production_transaction(create=False):
    """Provide a fixed journal under the global production lock."""

    import os
    import stat
    from pathlib import Path

    from core.production_transaction import sync_directory

    if type(create) is not bool:
        raise TypeError("Boolean create flag required")

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    with production_lock():
        base = Path(PRODUCTION_STATE)
        journal = base / "transaction"

        if create:
            if os.path.lexists(journal):
                old = journal.lstat()
                if (not stat.S_ISDIR(old.st_mode) or old.st_uid != 0
                        or old.st_gid != 0 or stat.S_IMODE(old.st_mode) != 0o700):
                    raise RuntimeError("Unsafe existing transaction directory")
                from core.production_manifest import load_recovery_state
                from uuid import uuid4
                if load_recovery_state(journal) != {"status": "COMPLETED"}:
                    raise RuntimeError("Existing transaction requires recovery")
                journal.rename(base / ("recovered-" + uuid4().hex))
                sync_directory(base)
            journal.mkdir(mode=0o700)
            sync_directory(base)

        info = journal.lstat()

        if (
            not stat.S_ISDIR(info.st_mode)
            or info.st_uid != 0
            or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o700
        ):
            raise RuntimeError("Unsafe transaction directory")

        yield journal
