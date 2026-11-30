import unittest

from core.config_candidate import candidate_from_plan


class ConfigCandidateTests(unittest.TestCase):

    def setUp(self):
        self.plan = {
            "mode": "PLAN_ONLY",
            "installation_authorized": False,
        }

    def test_valid_plan(self):
        config = candidate_from_plan(self.plan)
        self.assertIn("recursion yes;", config)

    def test_invalid_mode(self):
        self.plan["mode"] = "INSTALL"
        with self.assertRaises(ValueError):
            candidate_from_plan(self.plan)

    def test_install_authorized_rejected(self):
        self.plan["installation_authorized"] = True
        with self.assertRaises(ValueError):
            candidate_from_plan(self.plan)

    def test_missing_authorization_rejected(self):
        del self.plan["installation_authorized"]
        with self.assertRaises(ValueError):
            candidate_from_plan(self.plan)

    def test_missing_mode_rejected(self):
        del self.plan["mode"]
        with self.assertRaises(ValueError):
            candidate_from_plan(self.plan)

    def test_invalid_plan_type(self):
        with self.assertRaises(ValueError):
            candidate_from_plan(None)

    def test_external_clients_not_activated(self):
        self.plan["trusted_clients"] = [
            "192.168.10.0/24",
            "2001:db8::10/128",
        ]

        config = candidate_from_plan(self.plan)

        self.assertNotIn("192.168.10.0/24", config)
        self.assertNotIn("2001:db8::10/128", config)

    def test_https_conflict_remains_isolated(self):
        self.plan["blockers"] = [
            "Port 443 already occupied"
        ]

        config = candidate_from_plan(self.plan)

        self.assertNotIn("port 443", config)
        self.assertNotIn("port 853", config)

    def test_authorization_not_modified(self):
        original = self.plan.copy()
        candidate_from_plan(self.plan)
        self.assertEqual(self.plan, original)


if __name__ == "__main__":
    unittest.main()
