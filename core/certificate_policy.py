"""Shared certificate input and path policy."""

import re
from pathlib import Path

from core.certificates import resolve_certificate


def normalize_hostname(hostname):
    """Accept explicit ASCII DNS hostnames only."""

    if not isinstance(hostname, str):
        raise ValueError("Invalid hostname type")

    hostname = hostname.lower()

    if len(hostname) > 253:
        raise ValueError("Hostname too long")

    labels = hostname.split(".")

    if len(labels) < 2:
        raise ValueError("Fully qualified hostname required")

    for label in labels:
        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label,
        ):
            raise ValueError("Invalid DNS label")

    return hostname


def validate_lineage(lineage):
    if not isinstance(lineage, str):
        raise ValueError("Invalid lineage type")

    if not re.fullmatch(
        r"[A-Za-z0-9][A-Za-z0-9._-]{0,252}",
        lineage,
    ):
        raise ValueError("Invalid certificate lineage")

    return lineage


def resolve_bundle(lineage, live, archive):
    """Require one consistent public certificate generation."""

    lineage = validate_lineage(lineage)

    base = Path(live) / lineage

    if base.is_symlink() or not base.is_dir():
        raise ValueError("Invalid lineage directory")

    approved = Path(archive).resolve(strict=True) / lineage

    paths = {}
    generations = set()

    for role in ("cert", "chain", "fullchain"):

        path = resolve_certificate(
            base / f"{role}.pem",
            archive,
        )

        if path.parent != approved:
            raise ValueError("Certificate lineage mismatch")

        match = re.fullmatch(
            rf"{role}([1-9][0-9]*)\.pem",
            path.name,
        )

        if match is None:
            raise ValueError("Unexpected certificate filename")

        generations.add(match.group(1))
        paths[role] = path

    if len(generations) != 1:
        raise ValueError("Mixed certificate generations")

    return paths
