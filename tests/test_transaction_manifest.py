import copy
import unittest

from core.transaction_manifest import (
    build_manifest,
    canonical_bytes,
    manifest_digest,
    verify_manifest,
)


class TransactionManifestTests(unittest.TestCase):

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
                {"address": "2001:db8::10"},
            ],
            "trusted_clients": [
                "192.0.2.1/32",
                "2001:db8::1/128",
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

    def build(self):
        return build_manifest(
            system=self.system,
            plan=self.plan,
        )

    def verify(self, manifest):
        return verify_manifest(
            manifest,
            system=self.system,
            plan=self.plan,
        )

    def test_debian_manifest(self):
        result = self.build()
        payload = result["payload"]

        self.assertEqual(
            payload["platform"]["family"],
            "debian",
        )

        self.assertEqual(
            payload["configuration_targets"]["bind"],
            "/etc/bind/named.conf",
        )

        self.assertTrue(self.verify(result))

    def test_almalinux_manifest(self):
        self.system.update({
            "id": "almalinux",
            "version": "10",
            "package_manager": "dnf",
        })

        result = self.build()

        self.assertEqual(
            result["payload"]["platform"]["family"],
            "rhel",
        )

        self.assertEqual(
            result["payload"]
            ["configuration_targets"]["bind"],
            "/etc/named.conf",
        )

        self.assertTrue(self.verify(result))

    def test_plan_never_authorizes_installation(self):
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

        self.assertEqual(
            payload["planned_mutations"], []
        )

        self.assertTrue(payload["blockers"])

    def test_deterministic_manifest(self):
        first = self.build()
        second = self.build()

        self.assertEqual(first, second)

    def test_inputs_unchanged(self):
        original = copy.deepcopy(self.plan)

        self.build()

        self.assertEqual(self.plan, original)

    def test_installation_authorization_rejected(self):
        self.plan["installation_authorized"] = True

        with self.assertRaises(ValueError):
            self.build()

    def test_production_authorization_rejected(self):
        self.plan["production_authorized"] = True

        with self.assertRaises(ValueError):
            self.build()

    def test_package_authorization_rejected(self):
        self.plan["package_transaction"][
            "installation_authorized"
        ] = True

        with self.assertRaises(ValueError):
            self.build()

    def test_unsafe_clients_rejected(self):
        for network in ("0.0.0.0/0", "::/0"):
            with self.subTest(network=network):
                self.plan["trusted_clients"] = [
                    network
                ]

                with self.assertRaises(ValueError):
                    self.build()

    def test_wildcard_listeners_rejected(self):
        for address in ("0.0.0.0", "::"):
            with self.subTest(address=address):
                self.plan["listen_addresses"] = [
                    {"address": address}
                ]

                with self.assertRaises(ValueError):
                    self.build()

    def test_invalid_hostname_rejected(self):
        self.plan["hostname"] = "invalid;hostname"

        with self.assertRaises(ValueError):
            self.build()

    def test_disabled_dnssec_rejected(self):
        self.plan["protocols"]["DNSSEC"] = False

        with self.assertRaises(ValueError):
            self.build()

    def test_blocked_package_transaction(self):
        self.plan["package_transaction"][
            "status"
        ] = "BLOCKED"

        payload = self.build()["payload"]

        self.assertIn(
            "Package transaction requires review",
            payload["blockers"],
        )

    def test_modified_payload_rejected(self):
        result = self.build()

        result["payload"]["dns"]["hostname"] = (
            "other.example.test"
        )

        with self.assertRaisesRegex(
            ValueError,
            "MANIFEST_DIGEST_MISMATCH",
        ):
            self.verify(result)

    def test_recomputed_digest_not_authorization(self):
        result = self.build()

        result["payload"][
            "installation_authorized"
        ] = True

        result["sha256"] = manifest_digest(
            result["payload"]
        )

        with self.assertRaisesRegex(
            ValueError,
            "MANIFEST_PLAN_MISMATCH",
        ):
            self.verify(result)

    def test_changed_package_plan_rejected(self):
        result = self.build()

        self.plan["package_transaction"][
            "transaction"
        ] = ["changed"]

        with self.assertRaisesRegex(
            ValueError,
            "MANIFEST_PLAN_MISMATCH",
        ):
            self.verify(result)

    def test_nonfinite_json_rejected(self):
        with self.assertRaises(ValueError):
            canonical_bytes({"value": float("nan")})

    def test_invalid_envelope_rejected(self):
        with self.assertRaises(ValueError):
            self.verify({"payload": {}})


if __name__ == "__main__":
    unittest.main()
