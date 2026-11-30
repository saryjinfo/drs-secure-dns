"""Private key policy and cryptographic regression tests."""

import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.key_validation import (
    public_keys_match,
    validate_key_permissions,
    validate_keypair,
    resolve_private_key,
    run_openssl,
)


class KeyValidationTests(unittest.TestCase):

    def test_strict_permissions_accepted(self):
        info = SimpleNamespace(
            st_uid=0,
            st_mode=stat.S_IFREG | 0o600,
        )

        validate_key_permissions(info)

    def test_unsafe_permissions_rejected(self):
        for mode in (
            0o644,
            0o640,
            0o666,
            0o777,
            0o400,
        ):
            with self.subTest(mode=mode):
                info = SimpleNamespace(
                    st_uid=0,
                    st_mode=stat.S_IFREG | mode,
                )

                with self.assertRaises(ValueError):
                    validate_key_permissions(info)

    def test_nonroot_owner_rejected(self):
        info = SimpleNamespace(
            st_uid=1000,
            st_mode=stat.S_IFREG | 0o600,
        )

        with self.assertRaises(ValueError):
            validate_key_permissions(info)

    def test_nonregular_key_rejected(self):
        info = SimpleNamespace(
            st_uid=0,
            st_mode=stat.S_IFIFO | 0o600,
        )

        with self.assertRaises(ValueError):
            validate_key_permissions(info)

    def test_invalid_hostname_blocked(self):
        result = validate_keypair(
            "example",
            "*.example.test",
        )

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIs(
            result["installation_authorized"],
            False,
        )

    def test_invalid_lineage_blocked(self):
        result = validate_keypair(
            "../outside",
            "dns.example.test",
        )

        self.assertEqual(result["status"], "BLOCKED")

    def test_key_generation_mismatch(self):
        with tempfile.TemporaryDirectory() as work:
            archive = Path(work)

            key = archive / "example" / "privkey2.pem"

            with patch(
                "core.key_validation.resolve_certificate",
                return_value=key,
            ):
                with self.assertRaises(ValueError):
                    resolve_private_key(
                        "example",
                        Path("/test/cert1.pem"),
                        archive,
                        archive,
                    )

    def test_openssl_failure_is_sanitized(self):
        with patch(
            "core.key_validation.subprocess.run",
            side_effect=subprocess.CalledProcessError(
                1,
                ["openssl"],
                stderr=b"synthetic error",
            ),
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "^OpenSSL operation failed$",
            ):
                run_openssl("pkey")

    def test_matching_digests(self):
        with patch(
            "core.key_validation.certificate_public_digest",
            return_value=b"a" * 32,
        ), patch(
            "core.key_validation.private_key_public_digest",
            return_value=b"a" * 32,
        ):
            self.assertTrue(
                public_keys_match("cert", "key")
            )

    def test_mismatching_digests(self):
        with patch(
            "core.key_validation.certificate_public_digest",
            return_value=b"a" * 32,
        ), patch(
            "core.key_validation.private_key_public_digest",
            return_value=b"b" * 32,
        ):
            self.assertFalse(
                public_keys_match("cert", "key")
            )

    def test_missing_bundle_blocked(self):
        with tempfile.TemporaryDirectory() as work:
            result = validate_keypair(
                "missing",
                "dns.example.test",
                live=Path(work),
                archive=Path(work),
            )

            self.assertEqual(result["status"], "BLOCKED")
            self.assertIs(
                result["installation_authorized"],
                False,
            )


if __name__ == "__main__":
    unittest.main()
