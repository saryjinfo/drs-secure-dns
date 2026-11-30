import unittest

from core.tls_config import (
    render_tls_config,
    render_apache_config,
)


CERT = "/etc/bind/drs-tls/fullchain.pem"
KEY = "/etc/bind/drs-tls/privkey.pem"


class TLSIntegrationConfigTests(unittest.TestCase):

    def bind(self, **kwargs):
        options = {
            "cert_file": CERT,
            "key_file": KEY,
        }
        options.update(kwargs)
        return render_tls_config(**options)

    def apache(self, **kwargs):
        options = {
            "hostname": "dns.example.test",
            "cert_file": CERT,
            "key_file": KEY,
        }
        options.update(kwargs)
        return render_apache_config(**options)

    def test_explicit_certificate(self):
        config = self.bind()
        self.assertIn(f'cert-file "{CERT}";', config)
        self.assertIn(f'key-file "{KEY}";', config)
        self.assertNotIn("tls ephemeral", config)

    def test_dot_ipv4(self):
        self.assertIn(
            "port 853 tls drs_tls { 127.0.0.1; }",
            self.bind(),
        )

    def test_dot_ipv6(self):
        self.assertIn(
            "listen-on-v6 port 853 tls drs_tls",
            self.bind(),
        )

    def test_proxy_endpoint(self):
        config = self.bind()
        self.assertIn('endpoints { "/dns-query"; };', config)
        self.assertIn(
            "port 18080 tls none http drs_doh",
            config,
        )
        self.assertNotIn("port 443", config)

    def test_native_doh(self):
        self.assertIn(
            "port 443 tls drs_tls http drs_doh",
            self.bind(strategy="native"),
        )

    def test_dnssec(self):
        self.assertIn(
            "dnssec-validation auto;",
            self.bind(),
        )

    def test_ipv6_disabled(self):
        self.assertNotIn(
            "listen-on-v6 port 853",
            self.bind(ipv6=False),
        )

    def test_apache_sni(self):
        self.assertIn(
            "ServerName dns.example.test",
            self.apache(),
        )

    def test_apache_proxy(self):
        config = self.apache()
        self.assertIn("ProxyRequests Off", config)
        self.assertIn(
            "h2c://127.0.0.1:18080/dns-query",
            config,
        )

    def test_apache_default_acl(self):
        config = self.apache()
        self.assertIn(
            "Require ip 127.0.0.1/32 ::1/128",
            config,
        )
        self.assertIn("Require all denied", config)

    def test_custom_acl(self):
        self.assertIn(
            "Require ip 192.0.2.0/24 2001:db8::/32",
            self.apache(
                clients=(
                    "192.0.2.0/24",
                    "2001:db8::/32",
                )
            ),
        )

    def test_unrestricted_acl_rejected(self):
        for clients in (
            (),
            ("0.0.0.0/0",),
            ("::/0",),
            ("all granted",),
        ):
            with self.subTest(clients=clients):
                with self.assertRaises(ValueError):
                    self.apache(clients=clients)

    def test_invalid_hostname(self):
        for name in (
            "*.example.test",
            "127.0.0.1",
            "dns.example.test\nRequire all granted",
            "dns..example.test",
            "dns.example.test.",
        ):
            with self.subTest(name=name):
                with self.assertRaises(ValueError):
                    self.apache(hostname=name)

    def test_unsafe_path(self):
        for path in (
            "relative.pem",
            "/etc/../private.pem",
            '/etc/bind/key.pem"\n',
            "/etc/bind/key file.pem",
        ):
            with self.subTest(path=path):
                with self.assertRaises(ValueError):
                    self.bind(key_file=path)
                with self.assertRaises(ValueError):
                    self.apache(key_file=path)

    def test_same_certificate_and_key(self):
        with self.assertRaises(ValueError):
            self.bind(key_file=CERT)
        with self.assertRaises(ValueError):
            self.apache(key_file=CERT)

    def test_activation_warning(self):
        for config in (self.bind(), self.apache()):
            self.assertIn(
                "NOT AUTHORIZED FOR PRODUCTION",
                config,
            )


if __name__ == "__main__":
    unittest.main()
