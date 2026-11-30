"""Read-only certificate validation using sealed snapshots."""

import hashlib
import os
import subprocess

from contextlib import ExitStack
from pathlib import Path

from core.certificates import (
    LIVE,
    ARCHIVE,
    OPENSSL,
    parse_metadata,
)

from core.certificate_policy import (
    normalize_hostname,
    validate_lineage,
    resolve_bundle,
)

from core.bundle_integrity import parse_pem_certificates

from core.file_snapshot import (
    DIRECTORY_FLAGS,
    FILE_FLAGS,
    PublicSnapshot,
    identity,
    validate_directory,
    validate_public_file,
    read_public_snapshot,
)

from core.sealed_memory import (
    descriptor_path,
    sealed_public_memory,
    MAX_MEMORY_SIZE,
)


CAFILE = Path("/etc/ssl/certs/ca-certificates.crt")

ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
}


def read_ca_snapshot(cafile=CAFILE):
    """Read the selected trust store securely."""

    cafile = Path(cafile)

    if not cafile.is_absolute() or ".." in cafile.parts:
        raise ValueError("Invalid CA path")

    directories = []
    fd = None

    try:
        current = os.open("/", DIRECTORY_FLAGS)
        directories.append(current)

        validate_directory(os.fstat(current))

        for component in cafile.parts[1:-1]:
            current = os.open(
                component,
                DIRECTORY_FLAGS,
                dir_fd=current,
            )

            directories.append(current)
            validate_directory(os.fstat(current))

        fd = os.open(
            cafile.name,
            FILE_FLAGS,
            dir_fd=current,
        )

        before = os.fstat(fd)
        validate_public_file(before)

        chunks = []
        total = 0

        while True:
            chunk = os.read(fd, 65536)

            if not chunk:
                break

            total += len(chunk)

            if total > MAX_MEMORY_SIZE:
                raise ValueError("CA snapshot too large")

            chunks.append(chunk)

        after = os.fstat(fd)
        validate_public_file(after)

        if identity(before) != identity(after):
            raise ValueError("CA store changed")

        entry = os.stat(
            cafile.name,
            dir_fd=current,
            follow_symlinks=False,
        )

        if identity(entry) != identity(after):
            raise ValueError("CA directory entry changed")

        if total != before.st_size:
            raise ValueError("Incomplete CA snapshot")

        # Verify the directory hierarchy still points
        # to the opened directory descriptors.

        for index, component in enumerate(
            cafile.parts[1:-1]
        ):
            parent = directories[index]
            child = directories[index + 1]

            observed = os.stat(
                component,
                dir_fd=parent,
                follow_symlinks=False,
            )

            opened = os.fstat(child)

            validate_directory(observed)
            validate_directory(opened)

            if (
                observed.st_dev,
                observed.st_ino,
            ) != (
                opened.st_dev,
                opened.st_ino,
            ):
                raise ValueError("CA directory replaced")

        data = b"".join(chunks)

        return PublicSnapshot(
            data=data,
            sha256=hashlib.sha256(data).hexdigest(),
            identity=identity(after),
        )

    finally:
        if fd is not None:
            os.close(fd)

        for descriptor in reversed(directories):
            os.close(descriptor)


def run_openssl(*args, fds=()):
    """Execute OpenSSL with explicitly inherited descriptors."""

    try:
        result = subprocess.run(
            [OPENSSL, *map(str, args)],
            pass_fds=tuple(fds),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            timeout=15,
            env=ENV,
        )

    except subprocess.SubprocessError:
        raise ValueError(
            "OpenSSL validation failed"
        ) from None

    return result.stdout


def validate_snapshot_bundle(snapshots):
    """Require the exact leaf and CA certificate sequence."""

    leaf = parse_pem_certificates(
        snapshots["cert"].data
    )

    chain = parse_pem_certificates(
        snapshots["chain"].data
    )

    fullchain = parse_pem_certificates(
        snapshots["fullchain"].data
    )

    if len(leaf) != 1:
        raise ValueError("Invalid leaf count")

    if fullchain != leaf + chain:
        raise ValueError("Invalid bundle sequence")

    if len(set(fullchain)) != len(fullchain):
        raise ValueError("Duplicate certificate")

    return tuple(
        hashlib.sha256(cert).hexdigest()
        for cert in fullchain
    )


def validate_sealed_certificate(
    lineage,
    hostname,
    *,
    live=LIVE,
    archive=ARCHIVE,
    cafile=CAFILE,
    min_validity_seconds=604800,
):
    """Validate public certificate snapshots.

    Never authorizes certificate deployment.
    """

    result = {
        "status": "BLOCKED",
        "installation_authorized": False,
        "hostname": None,
        "checks": [],
        "error": None,
    }

    stage = "INPUT_VALIDATION"

    try:
        lineage = validate_lineage(lineage)
        hostname = normalize_hostname(hostname)

        result["hostname"] = hostname

        if (
            type(min_validity_seconds) is not int
            or not 1 <= min_validity_seconds <= 31536000
        ):
            raise ValueError("Invalid validity threshold")

        stage = "PUBLIC_FILE_SNAPSHOTS"

        paths = resolve_bundle(
            lineage,
            live,
            archive,
        )

        snapshots = {
            role: read_public_snapshot(path)
            for role, path in paths.items()
        }

        result["checks"].append(stage)

        stage = "BUNDLE_INTEGRITY"

        sequence = validate_snapshot_bundle(snapshots)

        result["checks"].append(stage)

        stage = "CA_STORE_SNAPSHOT"

        ca = read_ca_snapshot(cafile)

        result["checks"].append(stage)

        stage = "SEALED_MEMORY"

        with ExitStack() as stack:

            cert_fd = stack.enter_context(
                sealed_public_memory(
                    snapshots["cert"].data
                )
            )

            chain_fd = stack.enter_context(
                sealed_public_memory(
                    snapshots["chain"].data
                )
            )

            ca_fd = stack.enter_context(
                sealed_public_memory(ca.data)
            )

            cert_path = descriptor_path(cert_fd)
            chain_path = descriptor_path(chain_fd)
            ca_path = descriptor_path(ca_fd)

            result["checks"].append(stage)

            stage = "SEALED_METADATA"

            metadata = parse_metadata(
                run_openssl(
                    "x509",
                    "-in", cert_path,
                    "-noout",
                    "-subject",
                    "-issuer",
                    "-dates",
                    "-fingerprint",
                    "-sha256",
                    "-ext", "subjectAltName",
                    fds=(cert_fd,),
                ).decode("utf-8")
            )

            if metadata["sha256"] != sequence[0]:
                raise ValueError(
                    "Certificate fingerprint mismatch"
                )

            result["checks"].append(stage)

            stage = "HOSTNAME_POLICY"

            if hostname not in metadata["dns_names"]:
                raise ValueError("Explicit DNS SAN required")

            result["checks"].append(stage)

            stage = "SEALED_VALIDITY"

            run_openssl(
                "x509",
                "-in", cert_path,
                "-noout",
                "-checkend", min_validity_seconds,
                fds=(cert_fd,),
            )

            result["checks"].append(stage)

            stage = "SEALED_TRUST_CHAIN"

            run_openssl(
                "verify",
                "-CAfile", ca_path,
                "-no-CApath",
                "-no-CAstore",
                "-untrusted", chain_path,
                "-purpose", "sslserver",
                "-verify_hostname", hostname,
                cert_path,
                fds=(cert_fd, chain_fd, ca_fd),
            )

            result["checks"].append(stage)

        stage = "SOURCE_CONSISTENCY"

        if resolve_bundle(
            lineage,
            live,
            archive,
        ) != paths:
            raise ValueError(
                "Certificate generation changed"
            )

        for role, path in paths.items():
            if read_public_snapshot(path) != snapshots[role]:
                raise ValueError(
                    "Certificate snapshot changed"
                )

        if read_ca_snapshot(cafile) != ca:
            raise ValueError("CA snapshot changed")

        result["checks"].append(stage)

        result["certificate_sha256"] = sequence[0]

        result["bundle_sha256_sequence"] = list(sequence)

        result["ca_sha256"] = ca.sha256

        result["status"] = "VALIDATED"

    except (
        OSError,
        ValueError,
        RuntimeError,
        subprocess.SubprocessError,
    ) as exc:

        result["error"] = {
            "stage": stage,
            "type": type(exc).__name__,
        }

    return result
