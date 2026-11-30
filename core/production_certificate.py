"""Production certificate preparation."""

from dataclasses import dataclass
from pathlib import Path

from core.certificates import LIVE, ARCHIVE
from core.certificate_policy import (
    resolve_bundle,
    normalize_hostname,
    validate_lineage,
)

from core.key_validation import (
    validate_keypair,
    resolve_private_key,
    public_keys_match,
    snapshot,
)

from core.certificates import read_metadata


REQUIRED_CHECKS = {
    "BUNDLE_RESOLUTION",
    "CERTIFICATE_VALIDATION",
    "CRYPTOGRAPHIC_KEY_MATCH",
    "CONSISTENCY_RECHECK",
}


@dataclass(frozen=True)
class CertificateSource:
    hostname: str
    lineage: str
    certificate: Path
    private_key: Path
    fingerprint: str
    certificate_identity: tuple
    private_key_identity: tuple


def prepare_certificate(lineage, hostname):
    hostname = normalize_hostname(hostname)
    lineage = validate_lineage(lineage)

    paths = resolve_bundle(lineage, LIVE, ARCHIVE)

    key = resolve_private_key(
        lineage, paths["cert"], LIVE, ARCHIVE
    )

    observed = [*paths.values(), key]

    before = {
        path: snapshot(path)
        for path in observed
    }

    result = validate_keypair(lineage, hostname)

    if result.get("status") != "VALIDATED":
        raise RuntimeError("Certificate validation blocked")

    if result.get("installation_authorized") is not False:
        raise RuntimeError("Unexpected authorization state")

    if result.get("hostname") != hostname:
        raise RuntimeError("Certificate hostname mismatch")

    if not REQUIRED_CHECKS.issubset(result.get("checks", [])):
        raise RuntimeError("Mandatory certificate checks missing")

    if resolve_bundle(lineage, LIVE, ARCHIVE) != paths:
        raise RuntimeError("Certificate generation changed")

    if resolve_private_key(
        lineage, paths["cert"], LIVE, ARCHIVE
    ) != key:
        raise RuntimeError("Private key generation changed")

    fingerprint = read_metadata(
        paths["fullchain"]
    )["sha256"]

    if fingerprint != result.get("certificate_sha256"):
        raise RuntimeError("Certificate fingerprint mismatch")

    if not public_keys_match(paths["fullchain"], key):
        raise RuntimeError("Certificate key mismatch")

    after = {
        path: snapshot(path)
        for path in observed
    }

    if before != after:
        raise RuntimeError("Certificate source changed")

    return CertificateSource(
        hostname=hostname,
        lineage=lineage,
        certificate=paths["fullchain"],
        private_key=key,
        fingerprint=fingerprint,
        certificate_identity=after[paths["fullchain"]],
        private_key_identity=after[key],
    )


def verify_source_identity(source):
    if snapshot(source.certificate) != source.certificate_identity:
        raise RuntimeError("Certificate source changed")

    if snapshot(source.private_key) != source.private_key_identity:
        raise RuntimeError("Private key source changed")

    return True


def read_verified_source(path, expected_identity):
    """Read an approved source through a file descriptor."""

    import os
    import stat

    fd = os.open(
        path,
        os.O_RDONLY
        | os.O_NOFOLLOW
        | os.O_NONBLOCK
        | os.O_CLOEXEC,
    )

    def identity(info):
        return (
            info.st_dev,
            info.st_ino,
            info.st_uid,
            info.st_gid,
            info.st_mode,
            info.st_size,
            info.st_mtime_ns,
            info.st_ctime_ns,
        )

    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())

        if not stat.S_ISREG(info.st_mode):
            raise RuntimeError("Invalid source file")

        if info.st_uid != 0:
            raise RuntimeError("Unexpected source owner")

        if info.st_nlink != 1:
            raise RuntimeError("Unexpected source links")

        if info.st_mode & 0o022:
            raise RuntimeError("Unsafe source permissions")

        if identity(info) != expected_identity:
            raise RuntimeError("Source identity mismatch")

        if not 1 <= info.st_size <= 1024 * 1024:
            raise RuntimeError("Invalid source size")

        data = stream.read(1024 * 1024 + 1)

        if len(data) != info.st_size:
            raise RuntimeError("Incomplete source read")

        if identity(os.fstat(stream.fileno())) != expected_identity:
            raise RuntimeError("Source changed during read")

    return data


def deploy_certificate(source):
    """Deploy an initial certificate pair for Debian BIND."""

    import grp
    import os
    import stat

    from core.production_transaction import (
        atomic_write,
        sync_directory,
    )

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    destination = Path("/etc/bind/drs-tls")
    parent = destination.parent

    for directory in (Path("/etc"), parent):
        info = directory.lstat()

        if not stat.S_ISDIR(info.st_mode):
            raise RuntimeError("Invalid destination parent")

        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("Unsafe destination parent")

    if os.path.lexists(destination):
        raise RuntimeError(
            "Existing TLS directory requires review"
        )

    gid = grp.getgrnam("bind").gr_gid

    verify_source_identity(source)

    certificate = read_verified_source(
        source.certificate,
        source.certificate_identity,
    )

    private_key = read_verified_source(
        source.private_key,
        source.private_key_identity,
    )

    verify_source_identity(source)

    destination.mkdir(mode=0o700)

    cert_path = destination / "fullchain.pem"
    key_path = destination / "privkey.pem"

    try:
        atomic_write(
            cert_path,
            certificate,
            0o640,
            0,
            gid,
        )

        atomic_write(
            key_path,
            private_key,
            0o640,
            0,
            gid,
        )

        if read_metadata(cert_path)["sha256"] != source.fingerprint:
            raise RuntimeError("Deployed fingerprint mismatch")

        if not public_keys_match(cert_path, key_path):
            raise RuntimeError("Deployed key mismatch")

        os.chown(destination, 0, gid)
        os.chmod(destination, 0o750)

        sync_directory(destination)
        sync_directory(parent)

    except BaseException:
        for path in (cert_path, key_path):
            path.unlink(missing_ok=True)

        destination.rmdir()
        sync_directory(parent)
        raise

    return "CERTIFICATE_DEPLOYED"


def certificate_recovery_plan(expected, current):
    """Reject removal of externally modified certificate files."""

    permitted = {"fullchain.pem", "privkey.pem"}

    if set(expected) != permitted:
        raise RuntimeError("Incomplete certificate manifest")

    if not set(current).issubset(permitted):
        raise RuntimeError("Unexpected TLS directory contents")

    for name, fingerprint in current.items():
        if fingerprint != expected[name]:
            raise RuntimeError(
                "Certificate changed externally"
            )

    return sorted(current)


def recover_certificate(expected):
    """Remove only verified copies from the managed TLS directory."""

    import grp
    import hashlib
    import os
    import stat

    from core.production_transaction import (
        snapshot,
        sync_directory,
    )

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    destination = Path("/etc/bind/drs-tls")

    for parent in (Path("/etc"), destination.parent):
        info = parent.lstat()

        if not stat.S_ISDIR(info.st_mode):
            raise RuntimeError("Invalid parent directory")

        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("Unsafe parent directory")

    if not os.path.lexists(destination):
        return "ALREADY_REMOVED"

    info = destination.lstat()
    gid = grp.getgrnam("bind").gr_gid

    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("Invalid TLS directory")

    if (
        info.st_uid != 0
        or info.st_gid != gid
        or stat.S_IMODE(info.st_mode) != 0o750
    ):
        raise RuntimeError("Unexpected TLS directory permissions")

    current = {}
    observed = {}

    for path in destination.iterdir():
        record = snapshot(path)

        if (
            not record.exists
            or record.mode != 0o640
            or record.gid != gid
        ):
            raise RuntimeError("Unexpected TLS file state")

        observed[path.name] = record

        current[path.name] = hashlib.sha256(
            record.data
        ).hexdigest()

    operations = certificate_recovery_plan(
        expected, current
    )

    for name in operations:
        if snapshot(destination / name) != observed[name]:
            raise RuntimeError("TLS file changed during recovery")

    for name in operations:
        (destination / name).unlink()

    sync_directory(destination)
    destination.rmdir()
    sync_directory(destination.parent)

    return "CERTIFICATE_COPIES_REMOVED"


def certificate_recovery_plan(expected, current):
    """Reject removal of externally modified certificate files."""

    permitted = {"fullchain.pem", "privkey.pem"}

    if set(expected) != permitted:
        raise RuntimeError("Incomplete certificate manifest")

    if not set(current).issubset(permitted):
        raise RuntimeError("Unexpected TLS directory contents")

    for name, fingerprint in current.items():
        if fingerprint != expected[name]:
            raise RuntimeError(
                "Certificate changed externally"
            )

    return sorted(current)


def recover_certificate(expected):
    """Remove only verified copies from the managed TLS directory."""

    import grp
    import hashlib
    import os
    import stat

    from core.production_transaction import (
        snapshot,
        sync_directory,
    )

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    destination = Path("/etc/bind/drs-tls")

    for parent in (Path("/etc"), destination.parent):
        info = parent.lstat()

        if not stat.S_ISDIR(info.st_mode):
            raise RuntimeError("Invalid parent directory")

        if info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError("Unsafe parent directory")

    if not os.path.lexists(destination):
        return "ALREADY_REMOVED"

    info = destination.lstat()
    gid = grp.getgrnam("bind").gr_gid

    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("Invalid TLS directory")

    if (
        info.st_uid != 0
        or info.st_gid != gid
        or stat.S_IMODE(info.st_mode) != 0o750
    ):
        raise RuntimeError("Unexpected TLS directory permissions")

    current = {}
    observed = {}

    for path in destination.iterdir():
        record = snapshot(path)

        if (
            not record.exists
            or record.mode != 0o640
            or record.gid != gid
        ):
            raise RuntimeError("Unexpected TLS file state")

        observed[path.name] = record

        current[path.name] = hashlib.sha256(
            record.data
        ).hexdigest()

    operations = certificate_recovery_plan(
        expected, current
    )

    for name in operations:
        if snapshot(destination / name) != observed[name]:
            raise RuntimeError("TLS file changed during recovery")

    for name in operations:
        (destination / name).unlink()

    sync_directory(destination)
    destination.rmdir()
    sync_directory(destination.parent)

    return "CERTIFICATE_COPIES_REMOVED"
