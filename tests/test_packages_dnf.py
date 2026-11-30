import unittest
from unittest.mock import patch

from core.packages_dnf import plan_dnf
from core.packages import simulate_packages


SYSTEM = {
    "id": "almalinux",
    "version": "10.2",
    "package_manager": "dnf",
}

REQUIRED = [
    "bind",
    "bind-utils",
    "iproute",
    "openssl",
    "ca-certificates",
]

INSTALLED = {
    "bind": "9.18.33-15.el10_2.14",
    "bind-utils": "9.18.33-15.el10_2.14",
    "iproute": "6.14.0",
    "openssl": "3.5.8",
    "ca-certificates": "2026",
}


class DNFPlanningTests(unittest.TestCase):

    def test_existing_installation(self):
        plan = plan_dnf(SYSTEM, REQUIRED, INSTALLED)
        self.assertEqual(plan["status"], "READY")
        self.assertEqual(plan["action"], "NONE")
        self.assertTrue(plan["existing_bind"])

    def test_missing_package(self):
        plan = plan_dnf(
            SYSTEM,
            REQUIRED + ["certbot"],
            INSTALLED,
        )
        self.assertEqual(plan["status"], "BLOCKED")
        self.assertEqual(plan["missing"], ["certbot"])

    def test_safe_command_preview(self):
        plan = plan_dnf(
            SYSTEM,
            REQUIRED + ["certbot"],
            INSTALLED,
        )
        self.assertEqual(
            plan["command"],
            [
                "dnf",
                "--cacheonly",
                "--assumeno",
                "install",
                "certbot",
            ],
        )

    def test_no_installation_authorization(self):
        for inventory in (None, {}, INSTALLED):
            plan = plan_dnf(
                SYSTEM, REQUIRED, inventory
            )
            self.assertIs(
                plan["installation_authorized"], False
            )
            self.assertIs(
                plan["command_executed"], False
            )

    def test_inventory_failure(self):
        plan = plan_dnf(SYSTEM, REQUIRED, None)
        self.assertEqual(plan["status"], "BLOCKED")

    def test_unsupported_version(self):
        system = {**SYSTEM, "version": "8"}
        plan = plan_dnf(system, REQUIRED, INSTALLED)
        self.assertEqual(plan["status"], "BLOCKED")

    def test_almalinux_9(self):
        system = {**SYSTEM, "version": "9.7"}
        plan = plan_dnf(
            system,
            ["bind9.18"],
            {"bind9.18": "9.18.33"},
        )
        self.assertEqual(plan["status"], "READY")
        self.assertTrue(plan["existing_bind"])

    def test_invalid_package(self):
        for name in ("--allowerasing", "bind;id", ""):
            with self.assertRaises(ValueError):
                plan_dnf(SYSTEM, [name], INSTALLED)

    def test_existing_packages_preserved(self):
        before = INSTALLED.copy()
        plan_dnf(SYSTEM, REQUIRED, INSTALLED)
        self.assertEqual(INSTALLED, before)

    def test_fresh_installation_blocked(self):
        plan = plan_dnf(SYSTEM, REQUIRED, {})
        self.assertEqual(plan["status"], "BLOCKED")
        self.assertFalse(plan["existing_bind"])

    def test_backend_integration(self):
        with patch(
            "core.packages.installed_packages",
            return_value=INSTALLED,
        ), patch(
            "core.packages.run_readonly"
        ) as command:
            plan = simulate_packages(SYSTEM, REQUIRED)
            self.assertEqual(plan["status"], "READY")
            command.assert_not_called()

    def test_missing_dependency_no_execution(self):
        with patch(
            "core.packages.installed_packages",
            return_value=INSTALLED,
        ), patch(
            "core.packages.run_readonly"
        ) as command:
            plan = simulate_packages(
                SYSTEM,
                REQUIRED + ["certbot"],
            )
            self.assertEqual(plan["status"], "BLOCKED")
            command.assert_not_called()


if __name__ == "__main__":
    unittest.main()
