import contextlib
import hashlib
import io
import json
import unittest

from core.platform_profile import DEBIAN, ALMALINUX
from core.runtime_config import runtime_configuration
from core.runtime_runner import (
    build_runtime_plan,
    main,
)


class RuntimeRunnerTests(unittest.TestCase):

    def plan(self, mode, profile=ALMALINUX):
        return build_runtime_plan(
            profile=profile,
            mode=mode,
        )

    def test_native(self):
        plan = self.plan("native")

        self.assertFalse(plan["apache_required"])
        self.assertFalse(plan["recursive"])
        self.assertEqual(plan["ports"]["dns"], 53)
        self.assertEqual(plan["ports"]["dot"], 853)
        self.assertEqual(plan["ports"]["doh"], 443)
        self.assertNotIn("backend", plan["ports"])

    def test_proxy(self):
        plan = self.plan("proxy")

        self.assertTrue(plan["apache_required"])
        self.assertFalse(plan["recursive"])
        self.assertEqual(plan["ports"]["backend"], 18080)
        self.assertIn("APACHE_START", plan["stages"])

    def test_recursive(self):
        plan = self.plan("recursive")

        self.assertTrue(plan["recursive"])
        self.assertTrue(plan["apache_required"])
        self.assertTrue(plan["external_dns_required"])

        self.assertEqual(
            plan["ports"],
            {
                "dns": 15353,
                "dot": 15853,
                "doh": 15443,
                "backend": 18081,
            },
        )

        self.assertIn(
            "DNSSEC_VERIFICATION",
            plan["stages"],
        )

    def test_namespace_requirements(self):
        for mode in ("native", "proxy", "recursive"):
            with self.subTest(mode=mode):
                plan = self.plan(mode)

                self.assertIs(
                    plan["namespaces"]["mount"], True
                )

                self.assertIs(
                    plan["namespaces"]["pid"], True
                )

                self.assertIs(
                    plan["namespaces"]["network"],
                    mode != "recursive",
                )

                self.assertIs(
                    plan[
                        "shared_network_confirmation_required"
                    ],
                    mode == "recursive",
                )

    def test_platform_paths(self):
        debian = self.plan("native", DEBIAN)
        alma = self.plan("native", ALMALINUX)

        self.assertEqual(
            debian["tls_directory"],
            "/etc/bind/drs-sandbox",
        )

        self.assertEqual(
            alma["tls_directory"],
            "/run/drs-dns-sandbox/tls",
        )

        self.assertEqual(debian["bind_user"], "bind")
        self.assertEqual(alma["bind_user"], "named")

    def test_no_authorization(self):
        for profile in (DEBIAN, ALMALINUX):
            for mode in ("native", "proxy", "recursive"):
                with self.subTest(profile=profile, mode=mode):
                    plan = self.plan(mode, profile)

                    self.assertEqual(
                        plan["status"], "PLAN_ONLY"
                    )

                    for key in (
                        "execution_available",
                        "runtime_authorized",
                        "installation_authorized",
                        "production_authorized",
                        "command_executed",
                    ):
                        self.assertIs(plan[key], False)

    def test_loopback_only(self):
        for mode in ("native", "proxy", "recursive"):
            self.assertIs(
                self.plan(mode)["loopback_only_listeners"],
                True,
            )

    def test_invalid_mode(self):
        for mode in ("", "production", None, True):
            with self.subTest(mode=mode):
                with self.assertRaises(ValueError):
                    self.plan(mode)

    def test_invalid_profile(self):
        with self.assertRaises(ValueError):
            self.plan("native", None)

    def test_configuration_digest(self):
        for mode in ("native", "proxy", "recursive"):
            config = runtime_configuration(
                profile=ALMALINUX,
                mode=mode,
            )

            plan = self.plan(mode)

            for kind in ("bind", "apache"):
                content = config[f"{kind}_config"]

                expected = (
                    hashlib.sha256(
                        content.encode()
                    ).hexdigest()
                    if content is not None
                    else None
                )

                self.assertEqual(
                    plan["configuration_sha256"][kind],
                    expected,
                )

    def test_deterministic_plan(self):
        self.assertEqual(
            self.plan("recursive"),
            self.plan("recursive"),
        )

    def test_stage_order(self):
        for mode in ("native", "proxy", "recursive"):
            stages = self.plan(mode)["stages"]

            self.assertEqual(
                len(stages), len(set(stages))
            )

            for before, after in (
                ("NAMESPACE_VERIFICATION", "FILESYSTEM_SETUP"),
                ("FILESYSTEM_VERIFICATION", "TLS_FIXTURES"),
                ("CONFIGURATION_VALIDATION", "BIND_START"),
                ("TRANSPORT_VERIFICATION", "SERVICE_CLEANUP"),
                ("SERVICE_CLEANUP", "PRODUCTION_INTEGRITY"),
            ):
                self.assertLess(
                    stages.index(before),
                    stages.index(after),
                )

            self.assertEqual(stages[-1], "FINAL_REPORT")

    def test_cli_json(self):
        output = io.StringIO()

        with contextlib.redirect_stdout(output):
            status = main([
                "--mode", "native",
                "--platform", "debian",
            ])

        self.assertEqual(status, 0)

        result = json.loads(output.getvalue())

        self.assertEqual(result["mode"], "native")
        self.assertEqual(result["family"], "debian")
        self.assertEqual(result["status"], "PLAN_ONLY")

    def test_execute_argument_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                main([
                    "--mode", "native",
                    "--platform", "almalinux",
                    "--execute",
                ])

        self.assertEqual(exc.exception.code, 2)

    def test_missing_platform_rejected(self):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as exc:
                main(["--mode", "native"])

        self.assertEqual(exc.exception.code, 2)


if __name__ == "__main__":
    unittest.main()
