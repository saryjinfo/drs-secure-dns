import unittest

from contextlib import ExitStack
from unittest.mock import patch

from core.platform_profile import ALMALINUX, DEBIAN
from core.runtime_sandbox import (
    mount_specification,
    prepare_sandbox,
    verify_namespace,
    verify_isolated_network,
)

MODULE = "core.runtime_sandbox"


class RuntimeSandboxTests(unittest.TestCase):

    def setUp(self):
        stack = ExitStack()
        self.addCleanup(stack.close)

        self.mocks = {}

        for name in (
            "os.geteuid",
            "os.close",
            "open_directory",
            "verify_namespace",
            "verify_private_propagation",
            "verify_isolated_network",
            "mount_fresh_tmpfs",
            "inspect_filesystem_gate",
            "run_command",
        ):
            self.mocks[name] = stack.enter_context(
                patch(f"{MODULE}.{name}")
            )

        self.mocks["os.geteuid"].return_value = 0

        self.mocks["inspect_filesystem_gate"].return_value = {
            "filesystem_gate_passed": True,
            "production_authorized": False,
            "verified_mounts": ["/run"],
        }

    def prepare(self, **kwargs):
        options = {
            "profile": ALMALINUX,
            "mode": "native",
            "baseline": None,
            "confirmed": True,
            "shared_network_confirmed": False,
        }

        options.update(kwargs)

        return prepare_sandbox(**options)

    def test_almalinux_mounts(self):
        self.assertEqual(
            mount_specification(ALMALINUX),
            (("/run", "64M"),),
        )

    def test_debian_mounts(self):
        self.assertEqual(
            {
                target for target, _
                in mount_specification(DEBIAN)
            },
            {
                "/run",
                "/etc/bind",
                "/var/cache/bind",
                "/var/lib/bind",
            },
        )

    def test_nonroot_rejected(self):
        self.mocks["os.geteuid"].return_value = 1000

        with self.assertRaisesRegex(
            RuntimeError, "ROOT_REQUIRED"
        ):
            self.prepare()

        self.mocks[
            "mount_fresh_tmpfs"
        ].assert_not_called()

    def test_confirmation_required(self):
        with self.assertRaisesRegex(
            RuntimeError, "CONFIRMATION_REQUIRED"
        ):
            self.prepare(confirmed=False)

        self.mocks[
            "mount_fresh_tmpfs"
        ].assert_not_called()

    def test_recursive_confirmation_required(self):
        with self.assertRaisesRegex(
            RuntimeError, "SHARED_NETWORK_POLICY"
        ):
            self.prepare(mode="recursive")

        self.mocks[
            "mount_fresh_tmpfs"
        ].assert_not_called()

    def test_native_shared_network_rejected(self):
        with self.assertRaisesRegex(
            RuntimeError, "SHARED_NETWORK_POLICY"
        ):
            self.prepare(
                shared_network_confirmed=True
            )

    def test_namespace_failure_blocks_mount(self):
        self.mocks["verify_namespace"].side_effect = (
            RuntimeError("BLOCKED")
        )

        with self.assertRaises(RuntimeError):
            self.prepare()

        self.mocks[
            "mount_fresh_tmpfs"
        ].assert_not_called()

    def test_propagation_failure_blocks_mount(self):
        self.mocks[
            "verify_private_propagation"
        ].side_effect = RuntimeError("BLOCKED")

        with self.assertRaises(RuntimeError):
            self.prepare()

        self.mocks[
            "mount_fresh_tmpfs"
        ].assert_not_called()

    def test_missing_mountpoint_blocks_mount(self):
        self.mocks[
            "open_directory"
        ].side_effect = FileNotFoundError()

        with self.assertRaises(FileNotFoundError):
            self.prepare()

        self.mocks[
            "mount_fresh_tmpfs"
        ].assert_not_called()

    def test_network_failure_blocks_mount(self):
        self.mocks[
            "verify_isolated_network"
        ].side_effect = RuntimeError("BLOCKED")

        with self.assertRaises(RuntimeError):
            self.prepare()

        self.mocks[
            "mount_fresh_tmpfs"
        ].assert_not_called()

    def test_filesystem_failure_blocks_network_setup(self):
        self.mocks[
            "inspect_filesystem_gate"
        ].return_value = {
            "filesystem_gate_passed": False,
        }

        with self.assertRaises(RuntimeError):
            self.prepare()

        self.mocks[
            "run_command"
        ].assert_not_called()

    def test_native_preparation(self):
        result = self.prepare()

        self.assertEqual(result["status"], "PREPARED")
        self.assertTrue(result["network_isolated"])

        self.mocks[
            "mount_fresh_tmpfs"
        ].assert_called_once_with("/run", "64M")

        self.mocks[
            "run_command"
        ].assert_called_once_with(
            "/usr/sbin/ip", "link", "set", "lo", "up"
        )

    def test_recursive_no_network_mutation(self):
        result = self.prepare(
            mode="recursive",
            shared_network_confirmed=True,
        )

        self.assertTrue(result["shared_network"])
        self.assertFalse(result["network_isolated"])

        self.mocks[
            "run_command"
        ].assert_not_called()

        self.mocks[
            "verify_isolated_network"
        ].assert_not_called()

    def test_no_production_authorization(self):
        result = self.prepare()

        for key in (
            "services_started",
            "runtime_authorized",
            "installation_authorized",
            "production_authorized",
        ):
            self.assertIs(result[key], False)

    def test_debian_preparation(self):
        result = self.prepare(profile=DEBIAN)

        self.assertEqual(result["family"], "debian")

        self.assertEqual(
            self.mocks["mount_fresh_tmpfs"].call_count,
            4,
        )


class RuntimeSandboxGateTests(unittest.TestCase):

    @patch(f"{MODULE}.inspect_namespace_gate")
    def test_namespace_gate_rejection(self, gate):
        gate.return_value = {
            "namespace_gate_passed": False,
        }

        with self.assertRaisesRegex(
            RuntimeError, "NAMESPACE_GATE_BLOCKED"
        ):
            verify_namespace(
                mode="native",
                baseline=None,
                confirmed=True,
                shared_network_confirmed=False,
            )

    @patch(f"{MODULE}.run_command")
    def test_unexpected_interface(self, run):
        run.return_value = (
            '[{"ifname":"lo"},{"ifname":"eth0"}]'
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "UNEXPECTED_NETWORK_INTERFACES",
        ):
            verify_isolated_network()

    @patch(f"{MODULE}.run_command")
    def test_default_route_rejected(self, run):
        run.side_effect = [
            '[{"ifname":"lo"}]',
            "default via 192.0.2.1",
        ]

        with self.assertRaisesRegex(
            RuntimeError, "IPV4_DEFAULT_ROUTE"
        ):
            verify_isolated_network()

    @patch(f"{MODULE}.run_command")
    def test_loopback_only(self, run):
        run.side_effect = [
            '[{"ifname":"lo"}]',
            "",
            "",
        ]

        verify_isolated_network()


if __name__ == "__main__":
    unittest.main()
