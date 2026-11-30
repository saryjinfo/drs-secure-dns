"""Descriptor-based public certificate file snapshots."""

import hashlib
import os
import re
import stat

from dataclasses import dataclass
from pathlib import Path


MAX_FILE_SIZE = 1024 * 1024

PUBLIC_FILENAME = re.compile(
    r"(?:cert|chain|fullchain)[1-9][0-9]*\.pem"
)

DIRECTORY_FLAGS = (
    os.O_RDONLY
    | os.O_DIRECTORY
    | os.O_NOFOLLOW
    | os.O_CLOEXEC
)

FILE_FLAGS = (
    os.O_RDONLY
    | os.O_NOFOLLOW
    | os.O_NONBLOCK
    | os.O_CLOEXEC
)


@dataclass(frozen=True)
class PublicSnapshot:
    data: bytes
    sha256: str
    identity: tuple


def identity(info):
    return (
        info.st_dev,
        info.st_ino,
        info.st_uid,
        info.st_gid,
        info.st_mode,
        info.st_nlink,
        info.st_size,
        info.st_mtime_ns,
        info.st_ctime_ns,
    )


def validate_directory(info):
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("Not a directory")

    if info.st_uid != 0:
        raise ValueError("Directory must be root-owned")

    if info.st_mode & 0o022:
        raise ValueError("Unsafe directory permissions")


def validate_public_file(info):
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Not a regular certificate file")

    if info.st_uid != 0:
        raise ValueError("Certificate must be root-owned")

    if info.st_mode & 0o022:
        raise ValueError("Unsafe certificate permissions")

    if info.st_nlink != 1:
        raise ValueError("Unexpected hard link count")

    if not 1 <= info.st_size <= MAX_FILE_SIZE:
        raise ValueError("Invalid certificate file size")


def validate_path(path):
    path = Path(path)

    if not path.is_absolute():
        raise ValueError("Absolute path required")

    if ".." in path.parts:
        raise ValueError("Parent traversal prohibited")

    if not PUBLIC_FILENAME.fullmatch(path.name):
        raise ValueError("Not an approved public filename")

    return path


def read_public_snapshot(path):
    """Read public data through a validated descriptor.

    The caller must supply an approved resolved archive path.
    This function is not a certificate trust validator.
    """

    path = validate_path(path)

    directories = []
    file_fd = None

    try:
        current = os.open("/", DIRECTORY_FLAGS)
        directories.append(current)

        validate_directory(os.fstat(current))

        for component in path.parts[1:-1]:
            current = os.open(
                component,
                DIRECTORY_FLAGS,
                dir_fd=current,
            )

            directories.append(current)

            validate_directory(os.fstat(current))

        file_fd = os.open(
            path.name,
            FILE_FLAGS,
            dir_fd=current,
        )

        before = os.fstat(file_fd)
        validate_public_file(before)

        chunks = []
        total = 0

        while True:
            chunk = os.read(file_fd, 65536)

            if not chunk:
                break

            total += len(chunk)

            if total > MAX_FILE_SIZE:
                raise ValueError("File size limit exceeded")

            chunks.append(chunk)

        after = os.fstat(file_fd)
        validate_public_file(after)

        if identity(before) != identity(after):
            raise ValueError("File changed during read")

        if total != before.st_size:
            raise ValueError("Incomplete file snapshot")

        entry = os.stat(
            path.name,
            dir_fd=current,
            follow_symlinks=False,
        )

        if identity(entry) != identity(after):
            raise ValueError("Directory entry changed")

        # Recheck directory ownership and permissions.
        for descriptor in directories:
            validate_directory(os.fstat(descriptor))

        data = b"".join(chunks)

        return PublicSnapshot(
            data=data,
            sha256=hashlib.sha256(data).hexdigest(),
            identity=identity(after),
        )

    finally:
        if file_fd is not None:
            os.close(file_fd)

        for descriptor in reversed(directories):
            os.close(descriptor)
