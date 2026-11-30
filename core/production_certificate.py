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
