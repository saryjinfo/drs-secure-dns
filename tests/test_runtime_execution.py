import unittest

from collections import Counter

from core.platform_profile import ALMALINUX, DEBIAN
from core.runtime_execution import (
    verification_cases,
    verification_plan,
)


class RuntimeExecutionTests(unittest.TestCase):

    def cases(self, mode, profile=ALMALINUX):
        return verification_cases(
            profile=profile,
            mode=mode,
        )

    def test_native_count(self):
        self.assertEqual(len(self.cases("native")), 12)

    def test_proxy_count(self):
        self.assertEqual(len(self.cases("proxy")), 10)

    def test_recursive_count(self):
        self.assertEqual(len(self.cases("recursive")), 8)

    def test_native_transport_distribution(self):
        self.assertEqual(
            Counter(
                case.transport
                for case in self.cases("native")
            ),
            {"dot": 4, "doh": 8},
        )

    def test_proxy_transport_distribution(self):
        self.assertEqual(
            Counter(
                case.transport
                for case in self.cases("proxy")
            ),
            {"dot": 4, "doh": 4, "h2c": 2},
        )

    def test_recursive_transport_distribution(self):
        self.assertEqual(
            Counter(
                case.transport
                for case in self.cases("recursive")
            ),
            {"dot": 4, "doh": 4},
        )

    def test_recursive_expectations(self):
        self.assertEqual(
            Counter(
                case.expected
                for case in self.cases("recursive")
            ),
            {"SECURE": 4, "BOGUS": 2, "CD": 2},
        )

    def test_recursive_ports(self):
        for case in self.cases("recursive"):
            self.assertEqual(
                case.port,
                15853 if case.transport == "dot"
                else 15443,
            )

    def test_native_ports(self):
        for case in self.cases("native"):
            self.assertEqual(
                case.port,
                853 if case.transport == "dot"
                else 443,
            )

    def test_proxy_backend(self):
        for case in self.cases("proxy"):
            if case.transport == "h2c":
                self.assertEqual(case.port, 18080)
                self.assertEqual(
                    case.address, "127.0.0.1"
                )

    def test_loopback_only(self):
        for mode in ("native", "proxy", "recursive"):
            for case in self.cases(mode):
                self.assertIn(
                    case.address,
                    ("127.0.0.1", "::1"),
                )

    def test_local_query_flags(self):
        for mode in ("native", "proxy"):
            for case in self.cases(mode):
                self.assertFalse(case.recursive)
                self.assertFalse(case.dnssec)
                self.assertFalse(case.checking_disabled)

    def test_recursive_query_flags(self):
        for case in self.cases("recursive"):
            self.assertTrue(case.recursive)
            self.assertTrue(case.dnssec)
            self.assertEqual(
                case.checking_disabled,
                case.expected == "CD",
            )

    def test_unique_labels(self):
        for mode in ("native", "proxy", "recursive"):
            cases = self.cases(mode)

            self.assertEqual(
                len(cases),
                len({case.label for case in cases}),
            )

    def test_platform_consistency(self):
        for mode in ("native", "proxy", "recursive"):
            self.assertEqual(
                self.cases(mode, DEBIAN),
                self.cases(mode, ALMALINUX),
            )

    def test_invalid_mode(self):
        with self.assertRaises(ValueError):
            self.cases("production")

    def test_invalid_profile(self):
        with self.assertRaises(ValueError):
            self.cases("native", None)

    def test_deterministic_cases(self):
        self.assertEqual(
            self.cases("recursive"),
            self.cases("recursive"),
        )

    def test_plan_only(self):
        for profile in (DEBIAN, ALMALINUX):
            for mode in ("native", "proxy", "recursive"):
                plan = verification_plan(
                    profile=profile,
                    mode=mode,
                )

                self.assertEqual(
                    plan["status"], "PLAN_ONLY"
                )

                self.assertEqual(
                    plan["expected_tests"],
                    len(plan["tests"]),
                )

                for key in (
                    "execution_available",
                    "network_connections",
                    "runtime_authorized",
                    "installation_authorized",
                    "production_authorized",
                ):
                    self.assertIs(plan[key], False)


if __name__ == "__main__":
    unittest.main()
