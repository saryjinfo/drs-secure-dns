import os
import stat
import subprocess
import unittest

from unittest.mock import patch

from core.runtime_tls import (
    temporary_tls_fixtures,
    certificate_digest,
    verify_certificate,
    verify_keypair,
    verify_private_file,
    DNS_HOSTNAME,
    WEB_HOSTNAME,
)


class RuntimeTLSTests(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        manager = temporary_tls_fixtures(
            include_web=True
        )

        cls.fixtures = manager.__enter__()

        cls.addClassCleanup(
            manager.__exit__,
            None, None, None,
        )

    def test_dns_certificate(self):
        item = self.fixtures.dns

        self.assertEqual(
            item.hostname, DNS_HOSTNAME
        )

        self.assertTrue(
            verify_certificate(
                self.fixtures.ca_certificate,
                item.certificate,
                DNS_HOSTNAME,
            )
        )

    def test_web_certificate(self):
        item = self.fixtures.web

        self.assertEqual(
            item.hostname, WEB_HOSTNAME
        )

        self.assertTrue(
            verify_certificate(
                self.fixtures.ca_certificate,
                item.certificate,
                WEB_HOSTNAME,
            )
        )

    def test_distinct_certificates(self):
        self.assertNotEqual(
            self.fixtures.dns.sha256,
            self.fixtures.web.sha256,
        )

    def test_certificate_digests(self):
        for item in (
            self.fixtures.dns,
            self.fixtures.web,
        ):
            self.assertEqual(
                certificate_digest(item.certificate),
                item.sha256,
            )

            self.assertEqual(
                len(item.sha256), 64
            )

    def test_private_directory(self):
        info = self.fixtures.directory.stat()

        self.assertEqual(
            stat.S_IMODE(info.st_mode),
            0o700,
        )

        self.assertEqual(
            info.st_uid, os.geteuid()
        )

    def test_private_key_permissions(self):
        for item in (
            self.fixtures.dns,
            self.fixtures.web,
        ):
            verify_private_file(
                item.private_key
            )

            self.assertEqual(
                stat.S_IMODE(
                    item.private_key.stat().st_mode
                ),
                0o600,
            )

    def test_ca_key_removed(self):
        self.assertFalse(
            (self.fixtures.directory / "ca.key")
            .exists()
        )

    def test_wrong_hostname_rejected(self):
        with self.assertRaises(
            subprocess.CalledProcessError
        ):
            verify_certificate(
                self.fixtures.ca_certificate,
                self.fixtures.dns.certificate,
                "wrong.sandbox.test",
            )

    def test_cross_hostname_rejected(self):
        with self.assertRaises(
            subprocess.CalledProcessError
        ):
            verify_certificate(
                self.fixtures.ca_certificate,
                self.fixtures.web.certificate,
                DNS_HOSTNAME,
            )

    def test_keypair_matches(self):
        for item in (
            self.fixtures.dns,
            self.fixtures.web,
        ):
            self.assertTrue(
                verify_keypair(
                    item.certificate,
                    item.private_key,
                )
            )

    def test_mismatched_key_rejected(self):
        with self.assertRaises(ValueError):
            verify_keypair(
                self.fixtures.dns.certificate,
                self.fixtures.web.private_key,
            )

    def test_no_intermediate_files(self):
        self.assertEqual(
            {
                path.name
                for path in
                self.fixtures.directory.iterdir()
            },
            {
                "ca.crt",
                "dns.crt",
                "dns.key",
                "web.crt",
                "web.key",
            },
        )

    def test_native_fixtures_and_cleanup(self):
        with temporary_tls_fixtures() as fixtures:
            directory = fixtures.directory

            self.assertTrue(directory.is_dir())
            self.assertIsNone(fixtures.web)

        self.assertFalse(directory.exists())

    def test_exception_cleanup(self):
        with self.assertRaisesRegex(
            RuntimeError, "test failure"
        ):
            with temporary_tls_fixtures() as fixtures:
                directory = fixtures.directory

                raise RuntimeError("test failure")

        self.assertFalse(directory.exists())

    def test_invalid_flag(self):
        with self.assertRaises(ValueError):
            with temporary_tls_fixtures(
                include_web=1
            ):
                self.fail("Invalid flag accepted")

    def test_generation_failure_cleanup(self):
        directories = []

        def fail(directory, *args):
            directories.append(directory)
            raise RuntimeError("generation failure")

        with patch(
            "core.runtime_tls.create_leaf",
            side_effect=fail,
        ):
            with self.assertRaisesRegex(
                RuntimeError,
                "generation failure",
            ):
                with temporary_tls_fixtures():
                    self.fail("Generation should fail")

        self.assertEqual(len(directories), 1)
        self.assertFalse(directories[0].exists())


if __name__ == "__main__":
    unittest.main()
