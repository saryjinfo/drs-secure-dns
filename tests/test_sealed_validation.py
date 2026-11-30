"""Regression tests for sealed certificate validation."""

import hashlib
import subprocess
import unittest

from unittest.mock import patch

from core.file_snapshot import PublicSnapshot

from core.sealed_validation import (
    validate_sealed_certificate,
    validate_snapshot_bundle,
    run_openssl,
)


def snapshot(data):
    return PublicSnapshot(
        data=data,
        sha256=hashlib.sha256(data).hexdigest(),
        identity=(),
    )


class SealedValidationTests(unittest.TestCase):

    def test_invalid_hostname_blocked(self):
        result = validate_sealed_certificate(
            "example",
            "*.example.test",
        )

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIs(
            result["installation_authorized"],
            False,
        )

    def test_invalid_lineage_blocked(self):
        result = validate_sealed_certificate(
            "../outside",
            "dns.example.test",
        )

        self.assertEqual(result["status"], "BLOCKED")

    def test_invalid_validity_blocked(self):
        for value in (True, False, 0, -1, "604800"):
            result = validate_sealed_certificate(
                "example",
                "dns.example.test",
                min_validity_seconds=value,
            )

            self.assertEqual(result["status"], "BLOCKED")

            self.assertEqual(
                result["error"]["stage"],
                "INPUT_VALIDATION",
            )

    @patch(
        "core.sealed_validation.resolve_bundle",
        side_effect=ValueError("Invalid paths"),
    )
    def test_invalid_paths_blocked(self, resolve):
        result = validate_sealed_certificate(
            "example",
            "dns.example.test",
        )

        self.assertEqual(result["status"], "BLOCKED")

        self.assertEqual(
            result["error"]["stage"],
            "PUBLIC_FILE_SNAPSHOTS",
        )

    @patch(
        "core.sealed_validation.parse_pem_certificates"
    )
    def test_bundle_sequence(self, parse):
        parse.side_effect = [
            (b"leaf",),
            (b"ca",),
            (b"leaf", b"ca"),
        ]

        snapshots = {
            role: snapshot(b"fixture")
            for role in (
                "cert",
                "chain",
                "fullchain",
            )
        }

        sequence = validate_snapshot_bundle(snapshots)

        self.assertEqual(
            sequence,
            (
                hashlib.sha256(b"leaf").hexdigest(),
                hashlib.sha256(b"ca").hexdigest(),
            ),
        )

    @patch(
        "core.sealed_validation.parse_pem_certificates"
    )
    def test_bundle_mismatch_rejected(self, parse):
        parse.side_effect = [
            (b"leaf",),
            (b"ca",),
            (b"leaf", b"wrong"),
        ]

        snapshots = {
            role: snapshot(b"fixture")
            for role in (
                "cert",
                "chain",
                "fullchain",
            )
        }

        with self.assertRaises(ValueError):
            validate_snapshot_bundle(snapshots)

    @patch(
        "core.sealed_validation.parse_pem_certificates"
    )
    def test_duplicate_certificate_rejected(self, parse):
        parse.side_effect = [
            (b"leaf",),
            (b"ca", b"ca"),
            (b"leaf", b"ca", b"ca"),
        ]

        snapshots = {
            role: snapshot(b"fixture")
            for role in (
                "cert",
                "chain",
                "fullchain",
            )
        }

        with self.assertRaises(ValueError):
            validate_snapshot_bundle(snapshots)

    @patch(
        "core.sealed_validation.subprocess.run",
        side_effect=subprocess.CalledProcessError(
            1,
            ["openssl"],
            stderr=b"synthetic error",
        ),
    )
    def test_openssl_error_sanitized(self, run):
        with self.assertRaisesRegex(
            ValueError,
            "^OpenSSL validation failed$",
        ):
            run_openssl("verify")

    @patch(
        "core.sealed_validation.resolve_bundle",
        return_value={
            "cert": "/test/cert1.pem",
            "chain": "/test/chain1.pem",
            "fullchain": "/test/fullchain1.pem",
        },
    )
    @patch(
        "core.sealed_validation.read_public_snapshot",
        return_value=snapshot(b"fixture"),
    )
    @patch(
        "core.sealed_validation.validate_snapshot_bundle",
        return_value=("ab" * 32,),
    )
    @patch(
        "core.sealed_validation.read_ca_snapshot",
        side_effect=ValueError("Unsafe CA"),
    )
    def test_ca_failure_blocked(
        self,
        ca,
        bundle,
        read,
        resolve,
    ):
        result = validate_sealed_certificate(
            "example",
            "dns.example.test",
        )

        self.assertEqual(result["status"], "BLOCKED")

        self.assertEqual(
            result["error"]["stage"],
            "CA_STORE_SNAPSHOT",
        )

        self.assertIs(
            result["installation_authorized"],
            False,
        )


if __name__ == "__main__":
    unittest.main()
