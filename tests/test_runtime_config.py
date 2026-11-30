import unittest

from core.platform_profile import DEBIAN, ALMALINUX
from core.runtime_config import runtime_configuration


class RuntimeConfigurationTests(unittest.TestCase):

    def configs(self, mode):
        for profile in (DEBIAN, ALMALINUX):
            yield runtime_configuration(
                profile=profile,
                mode=mode,
            )

    def test_native(self):
        for result in self.configs("native"):
            bind = result["bind_config"]

            self.assertIn(
                "port 443 tls drs_tls http drs_doh",
                bind,
            )
            self.assertIsNone(result["apache_config"])

    def test_proxy(self):
        for result in self.configs("proxy"):
            bind = result["bind_config"]

            self.assertIn(
                "port 18080 tls none http drs_doh",
                bind,
            )
            self.assertNotIn("port 443 ", bind)
            self.assertIn(
                "<VirtualHost *:443>",
                result["apache_config"],
            )

    def test_recursive_ports(self):
        for result in self.configs("recursive"):
            bind = result["bind_config"]

            self.assertIn("port 15353 ", bind)
            self.assertIn("port 15853 ", bind)
            self.assertIn("port 18081 ", bind)

            for port in (53, 853, 443, 18080):
                self.assertNotIn(
                    f"port {port} ", bind
                )

    def test_recursive_proxy_target(self):
        for result in self.configs("recursive"):
            apache = result["apache_config"]

            self.assertIn(
                "<VirtualHost 127.0.0.1:15443>",
                apache,
            )
            self.assertIn(
                "h2c://127.0.0.1:18081/dns-query",
                apache,
            )
            self.assertNotIn(
                "<VirtualHost *:", apache
            )

    def test_recursive_dnssec(self):
        for result in self.configs("recursive"):
            bind = result["bind_config"]

            self.assertIn("recursion yes;", bind)
            self.assertIn(
                "dnssec-validation auto;", bind
            )
            self.assertNotIn("forwarders", bind)
            self.assertNotIn(
                'zone "sandbox.test"', bind
            )

    def test_authoritative_fixture(self):
        for mode in ("native", "proxy"):
            for result in self.configs(mode):
                bind = result["bind_config"]

                self.assertIn("recursion no;", bind)
                self.assertIn(
                    "dnssec-validation no;", bind
                )
                self.assertIn(
                    'zone "sandbox.test"', bind
                )

    def test_namespace_requirements(self):
        for mode in ("native", "proxy", "recursive"):
            for result in self.configs(mode):
                self.assertTrue(
                    result["mount_namespace_required"]
                )
                self.assertTrue(
                    result["pid_namespace_required"]
                )
                self.assertEqual(
                    result["network_namespace_required"],
                    mode != "recursive",
                )

    def test_debian_paths(self):
        result = runtime_configuration(
            profile=DEBIAN,
            mode="native",
        )

        self.assertEqual(
            result["bind_user"], "bind"
        )
        self.assertEqual(
            result["tls_directory"],
            "/etc/bind/drs-sandbox",
        )

    def test_almalinux_paths(self):
        result = runtime_configuration(
            profile=ALMALINUX,
            mode="native",
        )

        self.assertEqual(
            result["bind_user"], "named"
        )
        self.assertEqual(
            result["state_directory"],
            "/run/drs-dns-sandbox/state",
        )

    def test_loopback_only(self):
        for mode in ("native", "proxy", "recursive"):
            for result in self.configs(mode):
                bind = result["bind_config"]

                listeners = [
                    line.strip()
                    for line in bind.splitlines()
                    if line.strip().startswith(
                        "listen-on"
                    )
                ]

                self.assertTrue(listeners)

                for line in listeners:
                    self.assertTrue(
                        line.endswith(
                            "{ 127.0.0.1; };"
                        )
                        or line.endswith("{ ::1; };")
                    )

    def test_control_channel_disabled(self):
        for mode in ("native", "proxy", "recursive"):
            for result in self.configs(mode):
                self.assertIn(
                    "controls { };",
                    result["bind_config"],
                )

    def test_no_authorization(self):
        for mode in ("native", "proxy", "recursive"):
            for result in self.configs(mode):
                for key in (
                    "runtime_authorized",
                    "installation_authorized",
                    "production_authorized",
                ):
                    self.assertIs(
                        result[key], False
                    )

    def test_invalid_mode(self):
        for mode in (
            None, True, "", "production",
            "install", "../native",
        ):
            with self.assertRaises(ValueError):
                runtime_configuration(
                    profile=DEBIAN,
                    mode=mode,
                )

    def test_invalid_profile(self):
        for profile in (
            None, {}, "debian", "almalinux",
        ):
            with self.assertRaises(ValueError):
                runtime_configuration(
                    profile=profile,
                    mode="native",
                )


if __name__ == "__main__":
    unittest.main()
