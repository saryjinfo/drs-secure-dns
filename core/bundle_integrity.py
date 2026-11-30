"""Strict public certificate bundle integrity checks."""

import base64
import binascii
import hashlib
import re
import subprocess

from core.certificates import OPENSSL


MAX_FILE_SIZE = 1024 * 1024
MAX_CERTIFICATES = 16

PEM_PATTERN = re.compile(
    rb"-----BEGIN CERTIFICATE-----"
    rb"[ \t\r\n]+"
    rb"([A-Za-z0-9+/=\r\n\t ]+)"
    rb"-----END CERTIFICATE-----"
)

ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
}


def validate_der(data):
    """Require a parseable, complete DER X.509 object."""

    try:
        result = subprocess.run(
            [
                OPENSSL,
                "x509",
                "-inform", "DER",
                "-outform", "DER",
            ],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=True,
            timeout=10,
            env=ENV,
        )
    except subprocess.SubprocessError:
        raise ValueError(
            "Invalid DER certificate"
        ) from None

    if result.stdout != data:
        raise ValueError(
            "Noncanonical or trailing DER content"
        )


def parse_pem_certificates(data):
    """Reject unexpected PEM objects and non-PEM content."""

    if type(data) is not bytes:
        raise ValueError("Invalid PEM input type")

    if not data or len(data) > MAX_FILE_SIZE:
        raise ValueError("Invalid PEM input size")

    certificates = []
    position = 0

    for match in PEM_PATTERN.finditer(data):

        if data[position:match.start()].strip():
            raise ValueError("Unexpected PEM content")

        encoded = re.sub(
            rb"[ \t\r\n]+",
            b"",
            match.group(1),
        )

        try:
            der = base64.b64decode(
                encoded,
                validate=True,
            )
        except binascii.Error:
            raise ValueError(
                "Invalid certificate encoding"
            ) from None

        if not der:
            raise ValueError("Empty certificate")

        validate_der(der)

        certificates.append(der)

        if len(certificates) > MAX_CERTIFICATES:
            raise ValueError("Too many certificates")

        position = match.end()

    if data[position:].strip():
        raise ValueError("Unexpected trailing content")

    if not certificates:
        raise ValueError("No certificates found")

    return tuple(certificates)


def read_certificate_file(path):
    """Read bounded public certificate data."""

    with open(path, "rb") as stream:
        data = stream.read(MAX_FILE_SIZE + 1)

    return parse_pem_certificates(data)


def verify_bundle(paths):
    """Require fullchain = leaf + ordered CA certificates."""

    leaf = read_certificate_file(paths["cert"])
    chain = read_certificate_file(paths["chain"])
    fullchain = read_certificate_file(paths["fullchain"])

    if len(leaf) != 1:
        raise ValueError(
            "Leaf file must contain one certificate"
        )

    expected = leaf + chain

    if fullchain != expected:
        raise ValueError(
            "Fullchain certificate sequence mismatch"
        )

    if len(set(fullchain)) != len(fullchain):
        raise ValueError(
            "Duplicate certificate in fullchain"
        )

    return {
        "status": "CONSISTENT",
        "installation_authorized": False,
        "certificate_count": len(fullchain),
        "chain_count": len(chain),
        "sha256_sequence": [
            hashlib.sha256(cert).hexdigest()
            for cert in fullchain
        ],
    }
