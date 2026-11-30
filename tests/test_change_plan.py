import copy
import unittest

from core.change_plan import (
    build_change_plan,
    verify_change_plan,
    content_digest,
)

from core.transaction_manifest import (
    build_manifest,
    manifest_digest,
)


class ChangePlanTests(unittest.TestCase):

    def setUp(self):
        self.system = {
            "id": "debian",
            "version": "13",
            "package_manager": "apt-get",
        }

        self.plan = {
            "mode": "PLAN_ONLY",
            "installation_authorized": False,
            "hostname": "dns.example.test",
            "listen_addresses": [
                {"address": "192.0.2.10"},
            ],
            "trusted_clients": [
                "192.0.2.20/32",
            ],
            "protocols": {
                "DoH": True,
                "DoT": True,
                "DNSSEC": True,
            },
            "certificate_mode": "existing",
            "https_strategy":
                "SNI_INTEGRATION_REVIEW",
            "package_transaction": {
                "status": "READY",
                "transaction": [],
            },
            "blockers": [],
        }

        self.candidates = {
            "bind": {
                "before": b"original bind\n",
                "after": b"candidate bind\n",
                "before_mode": 0o640,
                "after_mode": 0o640,
            },
            "apache": {
                "before": None,
                "after": b"candidate apache\n",
                "before_mode": None,
                "after_mode": 0o644,
            },
        }

    def manifest(self):
        return build_manifest(
            system=self.system,
            plan=self.plan,
        )

    def build(self):
        return build_change_plan(
            system=self.system,
            plan=self.plan,
            manifest=self.manifest(),
            candidates=self.candidates,
        )

    def verify(self, result):
        return verify_change_plan(
            result,
            system=self.system,
            plan=self.plan,
            manifest=self.manifest(),
            candidates=self.candidates,
        )

    def changes(self):
        return {
            item["target"]: item
            for item in self.build()[
                "payload"
            ]["file_changes"]
        }

    def test_create(self):
        change = self.changes()[
            "/etc/apache2/sites-available/"
            "drs-secure-dns.conf"
        ]

        self.assertEqual(
            change["operation"], "CREATE"
        )
        self.assertFalse(change["backup_required"])

        self.assertEqual(
            change["rollback_action"],
            "REMOVE_CREATED_FILE",
        )

    def test_replace(self):
        change = self.changes()[
            "/etc/bind/named.conf"
        ]

        self.assertEqual(
            change["operation"], "REPLACE"
        )
        self.assertTrue(change["backup_required"])

        self.assertEqual(
            change["rollback_action"],
            "RESTORE_ORIGINAL_FILE",
        )

    def test_unchanged(self):
        candidate = self.candidates["bind"]
        candidate["after"] = candidate["before"]

        change = self.changes()[
            "/etc/bind/named.conf"
        ]

        self.assertEqual(
            change["operation"], "UNCHANGED"
        )

    def test_mode_change(self):
        candidate = self.candidates["bind"]
        candidate["after"] = candidate["before"]
        candidate["after_mode"] = 0o600

        change = self.changes()[
            "/etc/bind/named.conf"
        ]

        self.assertEqual(
            change["operation"], "REPLACE"
        )

    def test_content_digest(self):
        change = self.changes()[
            "/etc/bind/named.conf"
        ]

        self.assertEqual(
            change["after"]["sha256"],
            content_digest(b"candidate bind\n"),
        )

    def test_almalinux_targets(self):
        self.system.update({
            "id": "almalinux",
            "version": "10",
            "package_manager": "dnf",
        })

        self.assertEqual(
            set(self.changes()),
            {
                "/etc/named.conf",
                "/etc/httpd/conf.d/"
                "drs-secure-dns.conf",
            },
        )

    def test_native_strategy(self):
        self.plan["https_strategy"] = (
            "NATIVE_BIND_CANDIDATE"
        )

        del self.candidates["apache"]

        self.assertEqual(
            set(self.changes()),
            {"/etc/bind/named.conf"},
        )

    def test_unknown_strategy(self):
        self.plan["https_strategy"] = "UNKNOWN"

        with self.assertRaises(ValueError):
            self.build()

    def test_arbitrary_target_rejected(self):
        self.candidates["/etc/resolv.conf"] = (
            self.candidates["bind"]
        )

        with self.assertRaises(ValueError):
            self.build()

    def test_missing_target_rejected(self):
        del self.candidates["apache"]

        with self.assertRaises(ValueError):
            self.build()

    def test_unsafe_permissions_rejected(self):
        self.candidates["bind"][
            "after_mode"
        ] = 0o666

        with self.assertRaises(ValueError):
            self.build()

    def test_empty_configuration_rejected(self):
        self.candidates["bind"]["after"] = b""

        with self.assertRaises(ValueError):
            self.build()

    def test_null_byte_rejected(self):
        self.candidates["bind"][
            "after"
        ] = b"invalid\x00configuration"

        with self.assertRaises(ValueError):
            self.build()

    def test_oversized_configuration_rejected(self):
        self.candidates["bind"][
            "after"
        ] = b"x" * (1024 * 1024 + 1)

        with self.assertRaises(ValueError):
            self.build()

    def test_deterministic(self):
        self.assertEqual(
            self.build(), self.build()
        )

    def test_verification(self):
        self.assertTrue(
            self.verify(self.build())
        )

    def test_changed_candidate_rejected(self):
        result = self.build()

        self.candidates["bind"][
            "after"
        ] = b"modified candidate"

        with self.assertRaises(ValueError):
            self.verify(result)

    def test_recomputed_digest_rejected(self):
        result = self.build()

        result["payload"][
            "production_authorized"
        ] = True

        result["sha256"] = manifest_digest(
            result["payload"]
        )

        with self.assertRaises(ValueError):
            self.verify(result)

    def test_inputs_unchanged(self):
        original = copy.deepcopy(self.candidates)

        self.build()

        self.assertEqual(
            self.candidates, original
        )

    def test_authorization_remains_blocked(self):
        payload = self.build()["payload"]

        self.assertIs(
            payload["installation_authorized"],
            False,
        )

        self.assertIs(
            payload["production_authorized"],
            False,
        )

        self.assertIs(
            payload["rollback_available"],
            False,
        )

        self.assertTrue(payload["blockers"])

        for change in payload["file_changes"]:
            self.assertIs(
                change["execution_authorized"],
                False,
            )


if __name__ == "__main__":
    unittest.main()
