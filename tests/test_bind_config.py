import unittest

from core.bind_config import render_config


class BindConfigTests(unittest.TestCase):

    def test_ipv4_loopback(self):
        self.assertIn(
            "listen-on port 53 { 127.0.0.1; };",
            render_config(),
        )

    def test_ipv6_loopback(self):
        self.assertIn(
            "listen-on-v6 port 53 { ::1; };",
            render_config(),
        )

    def test_ipv6_disabled(self):
        self.assertIn(
            "listen-on-v6 port 53 { none; };",
            render_config(ipv6=False),
        )

    def test_recursion_acl(self):
        self.assertIn(
            "allow-recursion { drs_trusted; };",
            render_config(),
        )

    def test_query_acl(self):
        self.assertIn(
            "allow-query { drs_trusted; };",
            render_config(),
        )

    def test_cache_acl(self):
        self.assertIn(
            "allow-query-cache { drs_trusted; };",
            render_config(),
        )

    def test_zone_transfer_disabled(self):
        self.assertIn(
            "allow-transfer { none; };",
            render_config(),
        )

    def test_dnssec(self):
        self.assertIn(
            "dnssec-validation auto;",
            render_config(),
        )

    def test_controls_disabled(self):
        self.assertIn(
            "controls { };",
            render_config(),
        )

    def test_no_wildcard(self):
        self.assertNotIn(
            "{ any; }",
            render_config(),
        )


if __name__ == "__main__":
    unittest.main()
