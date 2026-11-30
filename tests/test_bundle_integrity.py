"""Strict certificate bundle regression tests."""

import base64
import unittest
from unittest.mock import patch

from core.bundle_integrity import (
    parse_pem_certificates,
    verify_bundle,
    MAX_FILE_SIZE,
)


def pem(data):
    return (
        b"-----BEGIN CERTIFICATE-----\n"
        + base64.b64encode(data)
        + b"\n-----END CERTIFICATE-----\n"
    )


PATHS = {
    "cert": "cert.pem",
    "chain": "chain.pem",
    "fullchain": "fullchain.pem",
}


class BundleIntegrityTests(unittest.TestCase):

    @patch("core.bundle_integrity.validate_der")
    def test_multiple_certificates(self, validate):
        result = parse_pem_certificates(
            pem(b"leaf") + pem(b"ca")
        )

        self.assertEqual(result, (b"leaf", b"ca"))
        self.assertEqual(validate.call_count, 2)

    @patch("core.bundle_integrity.validate_der")
    def test_unexpected_content_rejected(self, validate):
        with self.assertRaises(ValueError):
            parse_pem_certificates(
                pem(b"leaf") + b"unexpected"
            )

    @patch("core.bundle_integrity.validate_der")
    def test_private_key_object_rejected(self, validate):
        data = (
            pem(b"leaf")
            + b"-----BEGIN PRIVATE KEY-----\n"
            + b"TEST\n"
            + b"-----END PRIVATE KEY-----\n"
        )

        with self.assertRaises(ValueError):
            parse_pem_certificates(data)

    def test_invalid_base64_rejected(self):
        data = (
            b"-----BEGIN CERTIFICATE-----\n"
            b"A===\n"
            b"-----END CERTIFICATE-----\n"
        )

        with self.assertRaises(ValueError):
            parse_pem_certificates(data)

    def test_invalid_der_rejected(self):
        with self.assertRaises(ValueError):
            parse_pem_certificates(
                pem(b"not an X509 certificate")
            )

    def test_empty_input_rejected(self):
        with self.assertRaises(ValueError):
            parse_pem_certificates(b"")

    def test_oversized_input_rejected(self):
        with self.assertRaises(ValueError):
            parse_pem_certificates(
                b"x" * (MAX_FILE_SIZE + 1)
            )

    @patch("core.bundle_integrity.read_certificate_file")
    def test_valid_bundle(self, read):
        read.side_effect = [
            (b"leaf",),
            (b"ca1", b"ca2"),
            (b"leaf", b"ca1", b"ca2"),
        ]

        result = verify_bundle(PATHS)

        self.assertEqual(
            result["status"],
            "CONSISTENT",
        )

        self.assertEqual(
            result["certificate_count"],
            3,
        )

        self.assertIs(
            result["installation_authorized"],
            False,
        )

    @patch("core.bundle_integrity.read_certificate_file")
    def test_wrong_order_rejected(self, read):
        read.side_effect = [
            (b"leaf",),
            (b"ca1", b"ca2"),
            (b"leaf", b"ca2", b"ca1"),
        ]

        with self.assertRaises(ValueError):
            verify_bundle(PATHS)

    @patch("core.bundle_integrity.read_certificate_file")
    def test_missing_intermediate_rejected(self, read):
        read.side_effect = [
            (b"leaf",),
            (b"ca1", b"ca2"),
            (b"leaf", b"ca1"),
        ]

        with self.assertRaises(ValueError):
            verify_bundle(PATHS)

    @patch("core.bundle_integrity.read_certificate_file")
    def test_extra_certificate_rejected(self, read):
        read.side_effect = [
            (b"leaf",),
            (b"ca1",),
            (b"leaf", b"ca1", b"extra"),
        ]

        with self.assertRaises(ValueError):
            verify_bundle(PATHS)

    @patch("core.bundle_integrity.read_certificate_file")
    def test_duplicate_certificate_rejected(self, read):
        read.side_effect = [
            (b"leaf",),
            (b"ca1", b"ca1"),
            (b"leaf", b"ca1", b"ca1"),
        ]

        with self.assertRaises(ValueError):
            verify_bundle(PATHS)

    @patch("core.bundle_integrity.read_certificate_file")
    def test_multiple_leaf_certificates_rejected(self, read):
        read.side_effect = [
            (b"leaf", b"extra"),
            (b"ca1",),
            (b"leaf", b"extra", b"ca1"),
        ]

        with self.assertRaises(ValueError):
            verify_bundle(PATHS)


if __name__ == "__main__":
    unittest.main()
