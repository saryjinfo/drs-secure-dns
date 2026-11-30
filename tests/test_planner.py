import unittest

from core.planner import (
    validate_hostname,
    validate_clients,
    conflict_report,
)


class PlannerTests(unittest.TestCase):

    def test_hostname(self):
        self.assertEqual(
            validate_hostname("DNS.Example.com"),
            "dns.example.com",
        )

    def test_invalid_hostname(self):
        with self.assertRaises(ValueError):
            validate_hostname("bad/name")

    def test_trusted_networks(self):
        self.assertEqual(
            len(validate_clients(
                "192.168.1.0/24,fd00::10/128"
            )),
            2,
        )

    def test_open_ipv4_rejected(self):
        with self.assertRaises(ValueError):
            validate_clients("0.0.0.0/0")

    def test_open_ipv6_rejected(self):
        with self.assertRaises(ValueError):
            validate_clients("::/0")

    def test_https_conflict(self):
        self.assertTrue(conflict_report([
            {"port": 443, "protocol": "tcp"}
        ]))

    def test_unknown_listeners(self):
        self.assertTrue(conflict_report(None))


if __name__ == "__main__":
    unittest.main()
