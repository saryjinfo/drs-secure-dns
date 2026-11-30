import unittest

from dataclasses import replace

from core.platform_profile import (
    ALMALINUX,
    DEBIAN,
    platform_profile,
)

from core.bind_config import render_config

from core.tls_config import (
    render_tls_candidate,
    render_tls_config,
)


class PlatformProfileTests(unittest.TestCase):

    def select(self, distro, version, manager):
        return platform_profile({
            "id": distro,
            "version": version,
            "package_manager": manager,
        })

    def test_debian_12(self):
        self.assertEqual(
            self.select("debian", "12", "apt-get"),
            DEBIAN,
        )

    def test_debian_13(self):
        self.assertEqual(
            self.select("debian", "13", "apt-get"),
            DEBIAN,
        )

    def test_kali(self):
        self.assertEqual(
            self.select("kali", "2026.3", "apt-get"),
            DEBIAN,
        )

    def test_almalinux_9(self):
        self.assertEqual(
            self.select("almalinux", "9.7", "dnf"),
            ALMALINUX,
        )

    def test_almalinux_10(self):
        self.assertEqual(
            self.select("almalinux", "10.2", "dnf"),
            ALMALINUX,
        )

    def test_unsupported_distribution(self):
        with self.assertRaises(ValueError):
            self.select("unknown", "10", "dnf")

    def test_unsupported_version(self):
        with self.assertRaises(ValueError):
            self.select("almalinux", "8", "dnf")

    def test_package_manager_mismatch(self):
        with self.assertRaises(ValueError):
            self.select("almalinux", "10", "apt-get")

    def test_invalid_system(self):
        with self.assertRaises(ValueError):
            platform_profile(None)

    def test_invalid_version(self):
        with self.assertRaises(ValueError):
            self.select("debian", None, "apt-get")

    def test_default_configuration(self):
        self.assertEqual(
            render_config(),
            render_config(profile=DEBIAN),
        )

    def test_almalinux_bind_directory(self):
        config = render_config(profile=ALMALINUX)

        self.assertIn(
            'directory "/var/named";',
            config,
        )

        self.assertNotIn(
            'directory "/var/cache/bind";',
            config,
        )

    def test_almalinux_tls_candidate(self):
        config = render_tls_candidate(
            strategy="proxy",
            profile=ALMALINUX,
        )

        self.assertIn(
            'directory "/var/named";',
            config,
        )

        self.assertIn("port 853", config)
        self.assertIn("port 18080", config)

    def test_almalinux_explicit_tls(self):
        config = render_tls_config(
            cert_file="/etc/named/drs.crt",
            key_file="/etc/named/drs.key",
            profile=ALMALINUX,
        )

        self.assertIn(
            'directory "/var/named";',
            config,
        )

        self.assertIn("dnssec-validation auto;", config)

    def test_invalid_profile(self):
        with self.assertRaises(ValueError):
            render_config(profile={})

    def test_unsafe_directory(self):
        profile = replace(
            ALMALINUX,
            bind_directory='/tmp/"; invalid;',
        )

        with self.assertRaises(ValueError):
            render_config(profile=profile)

    def test_almalinux_loopback_preserved(self):
        config = render_config(profile=ALMALINUX)

        self.assertIn(
            "listen-on port 53 { 127.0.0.1; };",
            config,
        )

        self.assertIn(
            "listen-on-v6 port 53 { ::1; };",
            config,
        )

        self.assertIn(
            "allow-recursion { drs_trusted; };",
            config,
        )


if __name__ == "__main__":
    unittest.main()
