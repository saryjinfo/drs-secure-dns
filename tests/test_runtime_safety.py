import unittest
from dataclasses import replace
from unittest.mock import patch

from core.runtime_safety import (
    NamespaceSnapshot,
    capture_namespaces,
    evaluate_namespace_gate,
    inspect_namespace_gate,
    valid_snapshot,
)


HOST = NamespaceSnapshot(
    mount="mnt:[100]",
    network="net:[200]",
    pid="pid:[300]",
)

ISOLATED = NamespaceSnapshot(
    mount="mnt:[101]",
    network="net:[201]",
    pid="pid:[301]",
)

RECURSIVE = replace(
    ISOLATED,
    network=HOST.network,
)


class RuntimeSafetyTests(unittest.TestCase):

    def gate(self, **kwargs):
        options = {
            "mode": "native",
            "baseline": HOST,
            "current": ISOLATED,
            "effective_uid": 0,
            "confirmed": True,
        }

        options.update(kwargs)

        return evaluate_namespace_gate(**options)

    def blocked(self, reason, **kwargs):
        result = self.gate(**kwargs)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn(reason, result["reasons"])
        self.assertFalse(result["namespace_gate_passed"])

    def test_native_pass(self):
        self.assertEqual(
            self.gate()["status"],
            "PASS",
        )

    def test_proxy_pass(self):
        self.assertEqual(
            self.gate(mode="proxy")["status"],
            "PASS",
        )

    def test_recursive_pass(self):
        result = self.gate(
            mode="recursive",
            current=RECURSIVE,
            shared_network_confirmed=True,
        )

        self.assertEqual(result["status"], "PASS")

    def test_root_required(self):
        self.blocked(
            "ROOT_REQUIRED",
            effective_uid=1000,
        )

    def test_invalid_uid(self):
        for uid in (False, None, "0"):
            self.blocked(
                "ROOT_REQUIRED",
                effective_uid=uid,
            )

    def test_confirmation_required(self):
        for value in (False, None, 1, "yes"):
            self.blocked(
                "EXPLICIT_CONFIRMATION_REQUIRED",
                confirmed=value,
            )

    def test_mount_isolation_required(self):
        self.blocked(
            "MOUNT_NAMESPACE_NOT_ISOLATED",
            current=replace(
                ISOLATED,
                mount=HOST.mount,
            ),
        )

    def test_pid_isolation_required(self):
        self.blocked(
            "PID_NAMESPACE_NOT_ISOLATED",
            current=replace(
                ISOLATED,
                pid=HOST.pid,
            ),
        )

    def test_network_isolation_required(self):
        for mode in ("native", "proxy"):
            self.blocked(
                "NETWORK_NAMESPACE_NOT_ISOLATED",
                mode=mode,
                current=RECURSIVE,
            )

    def test_recursive_confirmation_required(self):
        self.blocked(
            "SHARED_NETWORK_CONFIRMATION_REQUIRED",
            mode="recursive",
            current=RECURSIVE,
        )

    def test_recursive_network_mismatch(self):
        self.blocked(
            "UNEXPECTED_NETWORK_NAMESPACE",
            mode="recursive",
            shared_network_confirmed=True,
        )

    def test_invalid_mode(self):
        for mode in (None, "", "install", "production"):
            self.blocked(
                "INVALID_MODE",
                mode=mode,
            )

    def test_invalid_baseline(self):
        self.blocked(
            "INVALID_BASELINE",
            baseline=None,
        )

    def test_invalid_current(self):
        self.blocked(
            "INVALID_CURRENT_NAMESPACE",
            current=None,
        )

    def test_namespace_format(self):
        for value in (
            "",
            "mnt:[0]",
            "mnt:[-1]",
            "net:[100]",
            "mnt:[100]\n",
            None,
        ):
            self.assertFalse(
                valid_snapshot(
                    replace(HOST, mount=value)
                )
            )

    def test_no_production_authorization(self):
        for result in (
            self.gate(),
            self.gate(confirmed=False),
        ):
            for key in (
                "runtime_authorized",
                "installation_authorized",
                "production_authorized",
                "command_executed",
            ):
                self.assertIs(result[key], False)

    def test_live_snapshot(self):
        self.assertTrue(
            valid_snapshot(capture_namespaces())
        )

    def test_live_host_blocked(self):
        result = inspect_namespace_gate(
            mode="native",
            baseline=capture_namespaces(),
            confirmed=True,
        )

        self.assertEqual(result["status"], "BLOCKED")

        for reason in (
            "MOUNT_NAMESPACE_NOT_ISOLATED",
            "PID_NAMESPACE_NOT_ISOLATED",
            "NETWORK_NAMESPACE_NOT_ISOLATED",
        ):
            self.assertIn(reason, result["reasons"])

    def test_snapshot_failure(self):
        with patch(
            "core.runtime_safety.os.readlink",
            side_effect=OSError("unavailable"),
        ):
            result = inspect_namespace_gate(
                mode="native",
                baseline=HOST,
                confirmed=True,
            )

        self.assertEqual(result["status"], "BLOCKED")
        self.assertIn(
            "INVALID_CURRENT_NAMESPACE",
            result["reasons"],
        )


if __name__ == "__main__":
    unittest.main()
