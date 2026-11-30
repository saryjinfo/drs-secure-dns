"""Certificate discovery regression tests."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.certificates import (
    discover_certificates,
    parse_metadata,
    resolve_certificate,
)


SAMPLE = (
    "subject=CN=dns.example.test\n"
    "issuer=CN=Test CA\n"
    "notBefore=Nov 29 00:00:00 2026 GMT\n"
    "notAfter=Feb 27 00:00:00 2027 GMT\n"
    "sha256 Fingerprint=" + ":".join(["AB"] * 32) + "\n"
    "X509v3 Subject Alternative Name:\n"
    "    DNS:dns.example.test, DNS:DNS2.example.test\n"
)


class CertificateTests(unittest.TestCase):

    def test_metadata_subject(self):
        self.assertEqual(
            parse_metadata(SAMPLE)["subject"],
            "CN=dns.example.test",
        )

    def test_metadata_issuer(self):
        self.assertEqual(
            parse_metadata(SAMPLE)["issuer"],
            "CN=Test CA",
        )

    def test_fingerprint(self):
        self.assertEqual(
            parse_metadata(SAMPLE)["sha256"],
            "ab" * 32,
        )

    def test_dns_names(self):
        self.assertEqual(
            parse_metadata(SAMPLE)["dns_names"],
            ["dns.example.test", "dns2.example.test"],
        )

    def test_incomplete_metadata(self):
        with self.assertRaises(ValueError):
            parse_metadata("subject=CN=test")

    def test_invalid_fingerprint(self):
        with self.assertRaises(ValueError):
            parse_metadata(
                SAMPLE.replace(":".join(["AB"] * 32), "BAD")
            )

    def test_missing_san(self):
        output = SAMPLE.split(
            "X509v3 Subject Alternative Name:"
        )[0]

        self.assertEqual(
            parse_metadata(output)["dns_names"],
            [],
        )

    def test_missing_live_directory(self):
        with tempfile.TemporaryDirectory() as work:
            result = discover_certificates(
                Path(work) / "missing",
                Path(work) / "archive",
            )

            self.assertEqual(result["status"], "NOT_FOUND")

    def test_archive_escape_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            archive = base / "archive"
            archive.mkdir()

            outside = base / "outside.pem"
            outside.write_text("test")

            link = archive / "escape.pem"
            link.symlink_to(outside)

            with self.assertRaises(ValueError):
                resolve_certificate(link, archive)

    def test_unsafe_permissions_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "certificate.pem"
            path.write_text("test")
            path.chmod(0o666)

            with self.assertRaises(ValueError):
                resolve_certificate(path, work)

    def test_discovery_error_requires_review(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            live = base / "live"
            live.mkdir()

            (live / "broken").mkdir()

            with patch(
                "core.certificates.resolve_certificate",
                side_effect=ValueError("Invalid certificate"),
            ):
                result = discover_certificates(
                    live,
                    base / "archive",
                )

            self.assertEqual(
                result["status"],
                "REVIEW_REQUIRED",
            )

            self.assertEqual(len(result["errors"]), 1)


if __name__ == "__main__":
    unittest.main()
