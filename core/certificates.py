"""Read-only certificate discovery and metadata inventory."""

import json
import re
import stat
import subprocess
from pathlib import Path


OPENSSL = "/usr/bin/openssl"

LIVE = Path("/etc/letsencrypt/live")
ARCHIVE = Path("/etc/letsencrypt/archive")


def resolve_certificate(path, archive):
    """Require a regular certificate inside the approved archive."""

    archive = Path(archive).resolve(strict=True)
    resolved = Path(path).resolve(strict=True)

    if not resolved.is_relative_to(archive):
        raise ValueError("Certificate outside approved archive")

    info = resolved.stat()

    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Certificate is not a regular file")

    if info.st_mode & 0o022:
        raise ValueError("Unsafe certificate permissions")

    if info.st_uid != 0:
        raise ValueError("Certificate must be root-owned")

    return resolved


def read_metadata(path):
    """Read public certificate metadata only."""

    result = subprocess.run(
        [
            OPENSSL,
            "x509",
            "-in", str(path),
            "-noout",
            "-subject",
            "-issuer",
            "-dates",
            "-fingerprint",
            "-sha256",
            "-ext", "subjectAltName",
        ],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
        env={
            "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
            "LC_ALL": "C",
        },
    )

    return parse_metadata(result.stdout)


def parse_metadata(output):
    """Convert OpenSSL metadata into structured information."""

    metadata = {}

    fields = {
        "subject=": "subject",
        "issuer=": "issuer",
        "notBefore=": "not_before",
        "notAfter=": "not_after",
    }

    san_lines = []
    in_san = False

    for raw in output.splitlines():
        line = raw.strip()

        for prefix, field in fields.items():
            if line.startswith(prefix):
                metadata[field] = line[len(prefix):].strip()
                break

        if line.lower().startswith("sha256 fingerprint="):
            fingerprint = line.split("=", 1)[1]
            fingerprint = fingerprint.replace(":", "").lower()

            if not re.fullmatch(r"[a-f0-9]{64}", fingerprint):
                raise ValueError("Invalid certificate fingerprint")

            metadata["sha256"] = fingerprint

        if line.startswith("X509v3 Subject Alternative Name:"):
            in_san = True
            continue

        if in_san:
            if not raw.startswith((" ", "\t")):
                in_san = False
            else:
                san_lines.append(line)

    names = re.findall(
        r"(?:^|,\s*)DNS:([^,\s]+)",
        ", ".join(san_lines),
    )

    metadata["dns_names"] = sorted({
        name.lower() for name in names
    })

    required = {
        "subject",
        "issuer",
        "not_before",
        "not_after",
        "sha256",
    }

    if not required.issubset(metadata):
        raise ValueError("Incomplete certificate metadata")

    return metadata


def discover_certificates(live=LIVE, archive=ARCHIVE):
    """Inventory Let's Encrypt certificate chains."""

    live = Path(live)

    if not live.is_dir():
        return {
            "status": "NOT_FOUND",
            "certificates": [],
            "errors": [],
        }

    certificates = []
    errors = []

    for directory in sorted(live.iterdir()):

        if directory.is_symlink() or not directory.is_dir():
            continue

        path = directory / "fullchain.pem"

        try:
            resolved = resolve_certificate(path, archive)

            if resolved.parent != (
                Path(archive).resolve(strict=True) / directory.name
            ):
                raise ValueError("Certificate lineage mismatch")

            metadata = read_metadata(resolved)

            certificates.append({
                "provider": "letsencrypt",
                "lineage": directory.name,
                "certificate_path": str(path),
                "resolved_path": str(resolved),
                **metadata,
            })

        except (
            OSError,
            ValueError,
            RuntimeError,
            subprocess.SubprocessError,
        ) as exc:
            errors.append({
                "lineage": directory.name,
                "error_type": type(exc).__name__,
            })

    return {
        "status": (
            "REVIEW_REQUIRED" if errors
            else "READY" if certificates
            else "NOT_FOUND"
        ),
        "certificates": certificates,
        "errors": errors,
    }


def main():
    inventory = discover_certificates()

    print(json.dumps(inventory, indent=2))

    return 0 if inventory["status"] == "READY" else 1


if __name__ == "__main__":
    raise SystemExit(main())
