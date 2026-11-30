"""DRS Secure DNS security regression tests."""

import unittest
from copy import deepcopy

from core.bind_config import render_config
from core.config_candidate import candidate_from_plan
from core.tls_config import render_tls_candidate


class SecurityTests(unittest.TestCase):

    def test_bind_invalid_ipv6_types(self):
        for value in (None, 0, 1, "true", [], {}):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    render_config(ipv6=value)

    def test_ipv6_acl_enabled(self):
        self.assertIn(
            "::1/128;",
            render_config(ipv6=True),
        )

    def test_ipv6_acl_disabled(self):
        self.assertNotIn(
            "::1/128;",
            render_config(ipv6=False),
        )

    def test_tls_ipv6_acl_disabled(self):
        for strategy in ("native", "proxy"):
            with self.subTest(strategy=strategy):
                config = render_tls_candidate(
                    strategy=strategy,
                    ipv6=False,
                )
                self.assertNotIn("::1/128;", config)

    def test_false_authorization_must_be_boolean(self):
        for value in (None, 0, "", "False", [], {}):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    candidate_from_plan({
                        "mode": "PLAN_ONLY",
                        "installation_authorized": value,
                    })

    def test_configuration_injection_rejected(self):
        for strategy in (
            'native; include "/etc/bind/named.conf";',
            "proxy\noptions",
            "",
            None,
        ):
            with self.subTest(strategy=strategy):
                with self.assertRaises(ValueError):
                    render_tls_candidate(
                        strategy=strategy,
                    )

    def test_untrusted_plan_fields_not_rendered(self):
        marker = "UNTRUSTED_TEST_INPUT"

        plan = {
            "mode": "PLAN_ONLY",
            "installation_authorized": False,
            "hostname": marker,
            "trusted_clients": [marker],
            "listen_addresses": [marker],
            "certificate_mode": marker,
        }

        self.assertNotIn(
            marker,
            candidate_from_plan(plan),
        )

    def test_plan_deep_integrity(self):
        plan = {
            "mode": "PLAN_ONLY",
            "installation_authorized": False,
            "blockers": ["Port 443 occupied"],
            "trusted_clients": ["192.0.2.10/32"],
        }

        original = deepcopy(plan)

        candidate_from_plan(plan)

        self.assertEqual(plan, original)


if __name__ == "__main__":
    unittest.main()
