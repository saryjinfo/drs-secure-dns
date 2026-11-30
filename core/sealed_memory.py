"""Immutable memory files for public certificate validation."""

import fcntl
import os

from contextlib import contextmanager


MAX_MEMORY_SIZE = 1024 * 1024

REQUIRED_SEALS = (
    fcntl.F_SEAL_WRITE
    | fcntl.F_SEAL_GROW
    | fcntl.F_SEAL_SHRINK
    | fcntl.F_SEAL_SEAL
)


@contextmanager
def sealed_public_memory(data):
    """Expose immutable public data through a Linux memfd.

    Intended for public certificate data only.
    Does not authorize installation.
    """

    if type(data) is not bytes:
        raise ValueError("Invalid memory input type")

    if not 1 <= len(data) <= MAX_MEMORY_SIZE:
        raise ValueError("Invalid memory input size")

    fd = os.memfd_create(
        "drs-public-certificate",
        os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
    )

    try:
        os.fchmod(fd, 0o400)

        remaining = memoryview(data)

        while remaining:
            written = os.write(fd, remaining)

            if written <= 0:
                raise RuntimeError("Incomplete memory write")

            remaining = remaining[written:]

        if os.fstat(fd).st_size != len(data):
            raise RuntimeError("Memory size mismatch")

        fcntl.fcntl(
            fd,
            fcntl.F_ADD_SEALS,
            REQUIRED_SEALS,
        )

        actual = fcntl.fcntl(
            fd,
            fcntl.F_GET_SEALS,
        )

        if actual & REQUIRED_SEALS != REQUIRED_SEALS:
            raise RuntimeError("Required memory seals missing")

        observed = os.pread(fd, len(data), 0)

        if observed != data:
            raise RuntimeError("Memory content mismatch")

        os.lseek(fd, 0, os.SEEK_SET)

        yield fd

    finally:
        os.close(fd)


def descriptor_path(fd):
    """Return a subprocess-compatible path to a sealed descriptor."""

    if type(fd) is not int or fd < 0:
        raise ValueError("Invalid file descriptor")

    seals = fcntl.fcntl(
        fd,
        fcntl.F_GET_SEALS,
    )

    if seals & REQUIRED_SEALS != REQUIRED_SEALS:
        raise ValueError("Descriptor is not fully sealed")

    return f"/proc/self/fd/{fd}"
