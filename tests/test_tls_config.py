import unittest

from core.tls_config import render_tls_candidate


class TLSConfigTests(unittest.TestCase):

    def test_native_dot(self):
        self.assertIn(
            "port 853 tls ephemeral { 127.0.0.1; }",
            render_tls_candidate(),
        )

    def test_native_doh(self):
        self.assertIn(
            "port 443 tls ephemeral http default",
            render_tls_candidate(),
        )

    def test_native_ipv6(self):
        self.assertIn(
            "listen-on-v6 port 443",
            render_tls_candidate(),
        )

    def test_proxy_backend(self):
        self.assertIn(
            "port 18080 tls none http default { 127.0.0.1; }",
            render_tls_candidate(strategy="proxy"),
        )

    def test_proxy_no_https_listener(self):
        self.assertNotIn(
            "port 443",
            render_tls_candidate(strategy="proxy"),
        )

    def test_proxy_dot(self):
        self.assertIn(
            "port 853 tls ephemeral",
            render_tls_candidate(strategy="proxy"),
        )

    def test_no_wildcard(self):
        for strategy in ("native", "proxy"):
            self.assertNotIn(
                "{ any; }",
                render_tls_candidate(strategy=strategy),
            )

    def test_dnssec_preserved(self):
        self.assertIn(
            "dnssec-validation auto;",
            render_tls_candidate(),
        )

    def test_acl_preserved(self):
        self.assertIn(
            "allow-recursion { drs_trusted; };",
            render_tls_candidate(),
        )

    def test_ipv6_disabled(self):
        config = render_tls_candidate(ipv6=False)
        self.assertNotIn("listen-on-v6 port 853", config)
        self.assertNotIn("listen-on-v6 port 443", config)

    def test_invalid_strategy(self):
        with self.assertRaises(ValueError):
            render_tls_candidate(strategy="unknown")

    def test_invalid_ipv6(self):
        with self.assertRaises(ValueError):
            render_tls_candidate(ipv6="yes")

    def test_no_production_certificates(self):
        self.assertNotIn(
            "/etc/letsencrypt",
            render_tls_candidate(),
        )

    def test_activation_warning(self):
        self.assertIn(
            "NOT AUTHORIZED FOR PRODUCTION",
            render_tls_candidate(),
        )


if __name__ == "__main__":
    unittest.main()
