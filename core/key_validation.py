"""Read-only cryptographic certificate/key validation."""

import hashlib
import hmac
import json
import re
import stat
import subprocess
from pathlib import Path

from core.certificates import (
    LIVE,
    ARCHIVE,
    OPENSSL,
    read_metadata,
    resolve_certificate,
)

from core.certificate_validation import (
    CAFILE,
    resolve_bundle,
    validate_certificate,
    validate_lineage,
    normalize_hostname,
)


ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
}


def run_openssl(*args, data=b""):
    """Never expose OpenSSL stderr or private key content."""

    try:
        result = subprocess.run(
            [OPENSSL, *map(str, args)],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            timeout=15,
            env=ENV,
        )
    except subprocess.SubprocessError:
        raise RuntimeError(
            "OpenSSL operation failed"
        ) from None

    if not result.stdout:
        raise ValueError("Empty OpenSSL output")

    return result.stdout


def snapshot(path):
    info = Path(path).stat()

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


def validate_key_permissions(info):
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Private key not a regular file")

    if info.st_uid != 0:
        raise ValueError("Private key must be root-owned")

    if stat.S_IMODE(info.st_mode) != 0o600:
        raise ValueError("Private key must have mode 0600")


def resolve_private_key(lineage, certificate, live, archive):
    lineage = validate_lineage(lineage)

    key = resolve_certificate(
        Path(live) / lineage / "privkey.pem",
        archive,
    )

    approved = Path(archive).resolve(strict=True) / lineage

    if key.parent != approved:
        raise ValueError("Private key lineage mismatch")

    match = re.fullmatch(
        r"cert([1-9][0-9]*)\.pem",
        Path(certificate).name,
    )

    if match is None:
        raise ValueError("Invalid certificate generation")

    if key.name != f"privkey{match.group(1)}.pem":
        raise ValueError("Private key generation mismatch")

    validate_key_permissions(key.stat())

    return key


def certificate_public_digest(path):
    public_pem = run_openssl(
        "x509",
        "-in", path,
        "-noout",
        "-pubkey",
    )

    public_der = run_openssl(
        "pkey",
        "-pubin",
        "-outform", "DER",
        data=public_pem,
    )

    return hashlib.sha256(public_der).digest()


def private_key_public_digest(path):
    public_der = run_openssl(
        "pkey",
        "-in", path,
        "-passin", "pass:",
        "-pubout",
        "-outform", "DER",
    )

    return hashlib.sha256(public_der).digest()


def public_keys_match(certificate, key):
    return hmac.compare_digest(
        certificate_public_digest(certificate),
        private_key_public_digest(key),
    )


def validate_keypair(
    lineage,
    hostname,
    *,
    live=LIVE,
    archive=ARCHIVE,
    cafile=CAFILE,
):
    """Validate a keypair without authorizing deployment."""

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

        stage = "BUNDLE_RESOLUTION"

        paths = resolve_bundle(lineage, live, archive)

        key = resolve_private_key(
            lineage,
            paths["cert"],
            live,
            archive,
        )

        observed = [*paths.values(), key]

        before = {
            path: snapshot(path)
            for path in observed
        }

        result["checks"].append(stage)

        stage = "CERTIFICATE_VALIDATION"

        validation = validate_certificate(
            lineage,
            hostname,
            live=live,
            archive=archive,
            cafile=cafile,
        )

        if validation["status"] != "VALIDATED":
            raise ValueError("Certificate validation failed")

        if validation["installation_authorized"] is not False:
            raise ValueError("Unexpected authorization")

        fingerprint = read_metadata(paths["cert"])["sha256"]

        if fingerprint != validation["sha256"]:
            raise ValueError("Certificate fingerprint changed")

        result["checks"].append(stage)

        stage = "CRYPTOGRAPHIC_KEY_MATCH"

        if not public_keys_match(paths["cert"], key):
            raise ValueError("Certificate/private key mismatch")

        result["checks"].append(stage)

        stage = "CONSISTENCY_RECHECK"

        if resolve_bundle(lineage, live, archive) != paths:
            raise ValueError("Certificate generation changed")

        if resolve_private_key(
            lineage,
            paths["cert"],
            live,
            archive,
        ) != key:
            raise ValueError("Private key generation changed")

        after = {
            path: snapshot(path)
            for path in observed
        }

        if before != after:
            raise ValueError("Certificate bundle changed")

        result["checks"].append(stage)
        result["certificate_sha256"] = fingerprint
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


def main():
    import argparse

    parser = argparse.ArgumentParser(
        description="Read-only certificate/key validation"
    )

    parser.add_argument("lineage")
    parser.add_argument("hostname")

    args = parser.parse_args()

    result = validate_keypair(
        args.lineage,
        args.hostname,
    )

    print(json.dumps(result, indent=2))

    return 0 if result["status"] == "VALIDATED" else 1


if __name__ == "__main__":
    raise SystemExit(main())
