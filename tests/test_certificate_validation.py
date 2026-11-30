"""Fail-closed certificate validation tests."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.certificate_validation import (
    normalize_hostname,
    validate_lineage,
    validate_certificate,
    resolve_bundle,
)


class CertificateValidationTests(unittest.TestCase):

    def test_valid_hostname(self):
        self.assertEqual(
            normalize_hostname("DNS.Example.TEST"),
            "dns.example.test",
        )

    def test_invalid_hostnames(self):
        for value in (
            None,
            "",
            "localhost",
            "*.example.test",
            "dns.example.test;",
            "dns..example.test",
            "-dns.example.test",
            "dns-.example.test",
            "dns.example.test\n",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    normalize_hostname(value)

    def test_invalid_lineage(self):
        for value in (
            None,
            "",
            "..",
            "../outside",
            "/etc/ssl",
            "name\n",
        ):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    validate_lineage(value)

    def test_invalid_input_blocked(self):
        result = validate_certificate(
            "example.test",
            "*.example.test",
        )

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIs(
            result["installation_authorized"],
            False,
        )

    def test_invalid_validity_threshold(self):
        for value in (True, False, 0, -1, "604800"):
            result = validate_certificate(
                "example.test",
                "dns.example.test",
                min_validity_seconds=value,
            )

            self.assertEqual(result["status"], "BLOCKED")
            self.assertEqual(
                result["error"]["stage"],
                "INPUT_VALIDATION",
            )

    def test_missing_lineage_blocked(self):
        with tempfile.TemporaryDirectory() as work:
            result = validate_certificate(
                "missing",
                "dns.example.test",
                live=Path(work),
                archive=Path(work),
            )

            self.assertEqual(result["status"], "BLOCKED")

    def test_mixed_generations_rejected(self):
        with tempfile.TemporaryDirectory() as work:
            base = Path(work)
            live = base / "live"
            archive = base / "archive"

            (live / "example").mkdir(parents=True)
            (archive / "example").mkdir(parents=True)

            paths = [
                archive / "example" / "cert1.pem",
                archive / "example" / "chain2.pem",
                archive / "example" / "fullchain1.pem",
            ]

            with patch(
                "core.certificate_policy.resolve_certificate",
                side_effect=paths,
            ):
                with self.assertRaises(ValueError):
                    resolve_bundle(
                        "example",
                        live,
                        archive,
                    )













class MandatorySealedTests(unittest.TestCase):

    def candidate(self):
        from core.certificate_validation import REQUIRED_CHECKS

        return {
            "status": "VALIDATED",
            "installation_authorized": False,
            "hostname": "dns.example.test",
            "checks": sorted(REQUIRED_CHECKS),
            "certificate_sha256": "ab" * 32,
            "bundle_sha256_sequence": [
                "ab" * 32, "cd" * 32
            ],
            "ca_sha256": "ef" * 32,
            "error": None,
        }

    def invoke(self, candidate):
        with patch(
            "core.sealed_validation.validate_sealed_certificate",
            return_value=candidate,
        ) as engine:
            result = validate_certificate(
                "example", "dns.example.test"
            )
            engine.assert_called_once()
            return result

    def test_sealed_success(self):
        result = self.invoke(self.candidate())
        self.assertEqual(result["status"], "VALIDATED")
        self.assertEqual(result["validation_engine"], "SEALED_ONLY")
        self.assertIs(result["installation_authorized"], False)

    def test_authorization_rejected(self):
        candidate = self.candidate()
        candidate["installation_authorized"] = True
        self.assertEqual(self.invoke(candidate)["status"], "BLOCKED")

    def test_missing_check_rejected(self):
        candidate = self.candidate()
        candidate["checks"].remove("SEALED_TRUST_CHAIN")
        self.assertEqual(self.invoke(candidate)["status"], "BLOCKED")

    def test_fingerprint_mismatch_rejected(self):
        candidate = self.candidate()
        candidate["certificate_sha256"] = "ff" * 32
        self.assertEqual(self.invoke(candidate)["status"], "BLOCKED")

    def test_invalid_fingerprint_rejected(self):
        candidate = self.candidate()
        candidate["bundle_sha256_sequence"][1] = "invalid"
        self.assertEqual(self.invoke(candidate)["status"], "BLOCKED")

    def test_wrong_hostname_rejected(self):
        candidate = self.candidate()
        candidate["hostname"] = "wrong.example.test"
        self.assertEqual(self.invoke(candidate)["status"], "BLOCKED")

    def test_no_fallback(self):
        candidate = self.candidate()
        candidate["status"] = "BLOCKED"
        self.assertEqual(self.invoke(candidate), candidate)

    def test_invalid_result_rejected(self):
        self.assertEqual(self.invoke(None)["status"], "BLOCKED")

    def test_engine_exception_blocked(self):
        with patch(
            "core.sealed_validation.validate_sealed_certificate",
            side_effect=RuntimeError("Synthetic failure"),
        ):
            result = validate_certificate(
                "example", "dns.example.test"
            )
        self.assertEqual(result["status"], "BLOCKED")
        self.assertIs(result["installation_authorized"], False)

if __name__ == "__main__":
    unittest.main()
