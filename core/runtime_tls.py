"""Ephemeral TLS fixtures for DRS sandbox verification.

Never installs trust anchors or production certificates.
"""

import hashlib
import os
import secrets
import ssl
import stat
import subprocess
import tempfile

from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path


OPENSSL = "/usr/bin/openssl"

DNS_HOSTNAME = "dns.sandbox.test"
WEB_HOSTNAME = "web.sandbox.test"

ENVIRONMENT = {
    "PATH": "/usr/bin:/usr/sbin",
    "LC_ALL": "C",
}


@dataclass(frozen=True)
class TLSCertificate:
    hostname: str
    certificate: Path
    private_key: Path
    sha256: str


@dataclass(frozen=True)
class TLSFixtures:
    directory: Path
    ca_certificate: Path
    dns: TLSCertificate
    web: TLSCertificate | None


def require(condition, message):
    if not condition:
        raise ValueError(message)


def openssl(*args, input_data=None):
    completed = subprocess.run(
        [OPENSSL, *map(str, args)],
        input=input_data,
        capture_output=True,
        check=True,
        timeout=30,
        env=ENVIRONMENT,
    )

    return completed.stdout


def certificate_digest(path):
    der = ssl.PEM_cert_to_DER_cert(
        Path(path).read_text(encoding="ascii")
    )

    return hashlib.sha256(der).hexdigest()


def verify_certificate(ca, certificate, hostname):
    openssl(
        "verify",
        "-CAfile", ca,
        "-no-CApath",
        "-no-CAstore",
        "-purpose", "sslserver",
        "-verify_hostname", hostname,
        certificate,
    )

    return True


def verify_keypair(certificate, key):
    public_pem = openssl(
        "x509",
        "-in", certificate,
        "-pubkey",
        "-noout",
    )

    certificate_public = openssl(
        "pkey",
        "-pubin",
        "-outform", "DER",
        input_data=public_pem,
    )

    key_public = openssl(
        "pkey",
        "-in", key,
        "-pubout",
        "-outform", "DER",
    )

    require(
        certificate_public == key_public,
        "Certificate and private key mismatch",
    )

    return True


def verify_private_file(path):
    info = Path(path).lstat()

    require(
        stat.S_ISREG(info.st_mode),
        "Private key must be a regular file",
    )

    require(
        info.st_uid == os.geteuid(),
        "Private key owner mismatch",
    )

    require(
        stat.S_IMODE(info.st_mode) == 0o600,
        "Unsafe private key permissions",
    )

    require(
        info.st_nlink == 1,
        "Unexpected private key hardlink",
    )


def create_ca(directory):
    certificate = directory / "ca.crt"
    key = directory / "ca.key"

    openssl(
        "req",
        "-x509",
        "-newkey", "rsa:2048",
        "-nodes",
        "-sha256",
        "-days", "1",
        "-subj", "/CN=DRS Sandbox CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE,pathlen:0",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
        "-keyout", key,
        "-out", certificate,
    )

    key.chmod(0o600)
    certificate.chmod(0o644)

    verify_private_file(key)

    return certificate, key


def create_leaf(directory, ca, ca_key, hostname):
    require(
        hostname in (DNS_HOSTNAME, WEB_HOSTNAME),
        "Unsupported sandbox hostname",
    )

    prefix = "dns" if hostname == DNS_HOSTNAME else "web"

    certificate = directory / f"{prefix}.crt"
    key = directory / f"{prefix}.key"
    csr = directory / f"{prefix}.csr"
    extensions = directory / f"{prefix}.ext"

    openssl(
        "req",
        "-newkey", "rsa:2048",
        "-nodes",
        "-subj", f"/CN={hostname}",
        "-keyout", key,
        "-out", csr,
    )

    key.chmod(0o600)

    extensions.write_text(
        "basicConstraints=critical,CA:FALSE\n"
        "keyUsage=critical,"
        "digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:{hostname}\n",
        encoding="ascii",
    )

    serial = secrets.randbits(127) + 1

    openssl(
        "x509",
        "-req",
        "-in", csr,
        "-CA", ca,
        "-CAkey", ca_key,
        "-set_serial", str(serial),
        "-days", "1",
        "-sha256",
        "-extfile", extensions,
        "-out", certificate,
    )

    certificate.chmod(0o644)

    verify_private_file(key)

    verify_certificate(
        ca, certificate, hostname
    )

    verify_keypair(certificate, key)

    csr.unlink()
    extensions.unlink()

    return TLSCertificate(
        hostname=hostname,
        certificate=certificate,
        private_key=key,
        sha256=certificate_digest(certificate),
    )


@contextmanager
def temporary_tls_fixtures(*, include_web=False):
    """Create and remove a private temporary TLS fixture set."""

    require(
        type(include_web) is bool,
        "Invalid web certificate flag",
    )

    with tempfile.TemporaryDirectory(
        prefix="drs-runtime-tls-",
        dir="/tmp",
    ) as temporary:

        directory = Path(temporary)

        directory.chmod(0o700)

        require(
            stat.S_IMODE(directory.stat().st_mode)
            == 0o700,
            "Unsafe fixture directory permissions",
        )

        ca, ca_key = create_ca(directory)

        try:
            dns = create_leaf(
                directory,
                ca,
                ca_key,
                DNS_HOSTNAME,
            )

            web = None

            if include_web:
                web = create_leaf(
                    directory,
                    ca,
                    ca_key,
                    WEB_HOSTNAME,
                )

                require(
                    dns.sha256 != web.sha256,
                    "Duplicate server certificates",
                )

        finally:
            ca_key.unlink(missing_ok=True)

        yield TLSFixtures(
            directory=directory,
            ca_certificate=ca,
            dns=dns,
            web=web,
        )
