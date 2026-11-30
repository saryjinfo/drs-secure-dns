import contextlib
import io
import unittest

from unittest.mock import patch

from core.runtime_safety import NamespaceSnapshot

from core.runtime_launch import (
    child_command,
    expected_listeners,
    parse_listeners,
    verify_listeners,
    main,
)

MODULE = "core.runtime_launch"


class RuntimeLaunchTests(unittest.TestCase):

    def baseline(self):
        return NamespaceSnapshot(
            "mnt:[100]",
            "net:[200]",
            "pid:[300]",
        )

    def test_native_listeners(self):
        result = expected_listeners("native")

        self.assertEqual(len(result), 8)
        self.assertIn(
            ("tcp", "[::1]", 443), result
        )

    def test_proxy_listeners(self):
        result = expected_listeners("proxy")

        self.assertEqual(len(result), 8)

        self.assertIn(
            ("tcp", "127.0.0.1", 18080),
            result,
        )

        self.assertNotIn(
            ("tcp", "[::1]", 443),
            result,
        )

    def test_recursive_rejected(self):
        with self.assertRaises(RuntimeError):
            child_command(
                "recursive", self.baseline()
            )

    def test_isolated_child_command(self):
        command = child_command(
            "native", self.baseline()
        )

        for flag in (
            "--mount", "--net", "--pid",
            "--fork", "--kill-child",
            "--mount-proc", "private", "-I",
        ):
            self.assertIn(flag, command)

        self.assertEqual(
            command[-3:],
            ["mnt:[100]", "net:[200]", "pid:[300]"],
        )

    def test_listener_parser(self):
        output = (
            "tcp LISTEN 0 128 127.0.0.1:853 "
            "0.0.0.0:*\n"
            "udp UNCONN 0 0 [::1]:53 [::]:*\n"
        )

        self.assertEqual(
            parse_listeners(output),
            {
                ("tcp", "127.0.0.1", 853),
                ("udp", "[::1]", 53),
            },
        )

    @patch(f"{MODULE}.run")
    def test_unsafe_listener_rejected(self, run):
        run.return_value = (
            "tcp LISTEN 0 128 0.0.0.0:443 "
            "0.0.0.0:*\n"
        )

        with self.assertRaises(RuntimeError):
            verify_listeners("native")

    @patch(f"{MODULE}.launch")
    def test_confirmation_required(self, launch):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main(["--mode", "native"])

        launch.assert_not_called()

    @patch(f"{MODULE}.launch")
    def test_cli_recursive_rejected(self, launch):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main([
                    "--mode", "recursive",
                    "--execute-sandbox",
                ])

        launch.assert_not_called()

    @patch(f"{MODULE}.launch", return_value=0)
    def test_explicit_native_execution(self, launch):
        self.assertEqual(
            main([
                "--mode", "native",
                "--execute-sandbox",
            ]),
            0,
        )

        launch.assert_called_once_with("native")

    @patch(f"{MODULE}.launch", return_value=0)
    def test_explicit_proxy_execution(self, launch):
        self.assertEqual(
            main([
                "--mode", "proxy",
                "--execute-sandbox",
            ]),
            0,
        )

        launch.assert_called_once_with("proxy")



class RecursivePortProtectionTests(unittest.TestCase):

    def conflicts(self, output):
        from core.runtime_launch import (
            recursive_port_conflicts,
        )

        return recursive_port_conflicts(output)

    def test_reserved_ports(self):
        from core.runtime_launch import recursive_ports

        self.assertEqual(
            recursive_ports(),
            {15353, 15853, 15443, 18081},
        )

    def test_empty_socket_table(self):
        self.assertEqual(self.conflicts(""), set())

    def test_production_ports_ignored(self):
        output = (
            "tcp LISTEN 0 128 127.0.0.1:53 "
            "0.0.0.0:*\n"
            "tcp LISTEN 0 128 0.0.0.0:443 "
            "0.0.0.0:*\n"
        )

        self.assertEqual(self.conflicts(output), set())

    def test_all_reserved_ports_detected(self):
        for port in (15353, 15853, 15443, 18081):
            with self.subTest(port=port):
                output = (
                    f"tcp LISTEN 0 128 "
                    f"127.0.0.1:{port} 0.0.0.0:*"
                )

                self.assertEqual(
                    self.conflicts(output),
                    {("tcp", "127.0.0.1", port)},
                )

    def test_ipv4_wildcard_conflict(self):
        self.assertEqual(
            self.conflicts(
                "tcp LISTEN 0 128 "
                "0.0.0.0:15443 0.0.0.0:*"
            ),
            {("tcp", "0.0.0.0", 15443)},
        )

    def test_ipv6_wildcard_conflict(self):
        self.assertEqual(
            self.conflicts(
                "tcp LISTEN 0 128 "
                "[::]:15853 [::]:*"
            ),
            {("tcp", "[::]", 15853)},
        )

    def test_udp_conflict(self):
        self.assertEqual(
            self.conflicts(
                "udp UNCONN 0 0 "
                "[::1]:15353 [::]:*"
            ),
            {("udp", "[::1]", 15353)},
        )

    def test_established_local_port_conflict(self):
        self.assertEqual(
            self.conflicts(
                "tcp ESTAB 0 0 "
                "192.0.2.1:18081 192.0.2.2:443"
            ),
            {("tcp", "192.0.2.1", 18081)},
        )

    def test_remote_port_not_conflict(self):
        self.assertEqual(
            self.conflicts(
                "tcp ESTAB 0 0 "
                "192.0.2.1:40000 192.0.2.2:15443"
            ),
            set(),
        )

    def test_malformed_socket_output(self):
        for output in (
            "invalid",
            "tcp LISTEN 0 128 missing-port *:*",
            "tcp LISTEN 0 128 127.0.0.1:abc *:*",
            "tcp LISTEN 0 128 127.0.0.1:70000 *:*",
        ):
            with self.subTest(output=output):
                with self.assertRaises(RuntimeError):
                    self.conflicts(output)

    @patch(f"{MODULE}.run", return_value="")
    def test_free_ports(self, run):
        from core.runtime_launch import (
            verify_recursive_ports_free,
        )

        self.assertTrue(
            verify_recursive_ports_free()
        )

        run.assert_called_once_with(
            "/usr/sbin/ss", "-H", "-antu"
        )

    @patch(f"{MODULE}.run")
    def test_preflight_blocks_conflict(self, run):
        from core.runtime_launch import (
            verify_recursive_ports_free,
        )

        run.return_value = (
            "tcp LISTEN 0 128 "
            "127.0.0.1:15443 0.0.0.0:*"
        )

        with self.assertRaisesRegex(
            RuntimeError,
            "RECURSIVE_PORT_CONFLICT",
        ):
            verify_recursive_ports_free()



class RecursiveExecutionTests(unittest.TestCase):

    def baseline(self):
        return NamespaceSnapshot(
            "mnt:[100]",
            "net:[200]",
            "pid:[300]",
        )

    def test_recursive_listeners(self):
        result = expected_listeners("recursive")

        self.assertEqual(len(result), 8)

        self.assertEqual(
            {entry[2] for entry in result},
            {15353, 15853, 15443, 18081},
        )

    def test_recursive_namespace_command(self):
        command = child_command(
            "recursive",
            self.baseline(),
            shared_network_confirmed=True,
        )

        self.assertNotIn("--net", command)

        for flag in (
            "--mount", "--pid", "--fork",
            "--kill-child", "--mount-proc",
        ):
            self.assertIn(flag, command)

        self.assertIn("360s", command)

    def test_native_shared_network_blocked(self):
        with self.assertRaises(RuntimeError):
            child_command(
                "native",
                self.baseline(),
                shared_network_confirmed=True,
            )

    @patch(f"{MODULE}.launch", return_value=0)
    def test_recursive_explicit_confirmation(self, launch):
        self.assertEqual(
            main([
                "--mode", "recursive",
                "--execute-sandbox",
                "--confirm-shared-network",
            ]),
            0,
        )

        launch.assert_called_once_with(
            "recursive",
            shared_network_confirmed=True,
        )

    @patch(f"{MODULE}.launch")
    def test_native_confirmation_misuse(self, launch):
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                main([
                    "--mode", "native",
                    "--execute-sandbox",
                    "--confirm-shared-network",
                ])

        launch.assert_not_called()

    @patch(f"{MODULE}.run")
    def test_recursive_listeners_ignore_production(self, run):
        lines = [
            f"{protocol} LISTEN 0 128 "
            f"{address}:{port} *:*"
            for protocol, address, port
            in expected_listeners("recursive")
        ]

        lines.append(
            "tcp LISTEN 0 128 0.0.0.0:443 *:*"
        )

        run.return_value = "\n".join(lines)

        verify_listeners("recursive")

    @patch(f"{MODULE}.run")
    def test_recursive_wildcard_rejected(self, run):
        lines = [
            f"{protocol} LISTEN 0 128 "
            f"{address}:{port} *:*"
            for protocol, address, port
            in expected_listeners("recursive")
        ]

        lines.append(
            "tcp LISTEN 0 128 0.0.0.0:15443 *:*"
        )

        run.return_value = "\n".join(lines)

        with self.assertRaises(RuntimeError):
            verify_listeners("recursive")

    @patch(f"{MODULE}.run")
    def test_cleanup_ignores_production(self, run):
        from core.runtime_launch import (
            verify_listener_cleanup,
        )

        run.return_value = (
            "tcp LISTEN 0 128 0.0.0.0:443 *:*"
        )

        self.assertTrue(
            verify_listener_cleanup("recursive")
        )

    @patch(f"{MODULE}.run")
    def test_cleanup_rejects_reserved_listener(self, run):
        from core.runtime_launch import (
            verify_listener_cleanup,
        )

        run.return_value = (
            "tcp LISTEN 0 128 127.0.0.1:15443 *:*"
        )

        with self.assertRaises(RuntimeError):
            verify_listener_cleanup("recursive")

    @patch(f"{MODULE}.run")
    def test_native_cleanup_remains_strict(self, run):
        from core.runtime_launch import (
            verify_listener_cleanup,
        )

        run.return_value = (
            "tcp LISTEN 0 128 127.0.0.1:12345 *:*"
        )

        with self.assertRaises(RuntimeError):
            verify_listener_cleanup("native")

    @patch(f"{MODULE}.resource_preflight")
    @patch(f"{MODULE}.verify_host")
    def test_unconfirmed_launch_blocked(self, host, resources):
        from core.runtime_launch import launch

        with self.assertRaises(RuntimeError):
            launch("recursive")

        host.assert_not_called()
        resources.assert_not_called()

    @patch(f"{MODULE}.run")
    def test_recursive_https_port(self, run):
        from core.runtime_launch import curl_https

        curl_https(
            "dns.sandbox.test",
            "/run/drs-dns-sandbox/ca.crt",
            port=15443,
        )

        args = run.call_args.args

        self.assertIn(
            "dns.sandbox.test:15443:127.0.0.1",
            args,
        )

        self.assertIn(
            "https://dns.sandbox.test:15443/",
            args,
        )



class DebianLauncherTests(unittest.TestCase):

    def test_platform_detection_debian(self):
        from core.platform_profile import DEBIAN
        from core.runtime_launch import runtime_platform

        self.assertIs(
            runtime_platform(
                'ID=debian\nVERSION_ID="13"\n'
            ),
            DEBIAN,
        )

    def test_platform_detection_almalinux(self):
        from core.platform_profile import ALMALINUX
        from core.runtime_launch import runtime_platform

        self.assertIs(
            runtime_platform(
                'ID="almalinux"\nVERSION_ID="10.2"\n'
            ),
            ALMALINUX,
        )

    def test_unknown_platform_blocked(self):
        from core.runtime_launch import runtime_platform

        for release in (
            "ID=ubuntu\nVERSION_ID=26.04",
            "ID=kali\nVERSION_ID=2026.4",
            "ID=debian\nVERSION_ID=11",
            "ID=debian",
            "ID=debian\nID=almalinux\nVERSION_ID=13",
        ):
            with self.subTest(release=release):
                with self.assertRaises(RuntimeError):
                    runtime_platform(release)

    def test_debian_socket_path(self):
        from core.platform_profile import DEBIAN
        from core.runtime_launch import socket_command

        self.assertEqual(
            socket_command(DEBIAN),
            "/usr/bin/ss",
        )

    @patch(f"{MODULE}.run", return_value="")
    def test_debian_port_preflight(self, run):
        from core.platform_profile import DEBIAN
        from core.runtime_launch import (
            verify_recursive_ports_free,
        )

        self.assertTrue(
            verify_recursive_ports_free(
                profile=DEBIAN,
            )
        )

        run.assert_called_once_with(
            "/usr/bin/ss", "-H", "-antu"
        )

    @patch(f"{MODULE}.run", return_value="")
    def test_debian_cleanup(self, run):
        from core.platform_profile import DEBIAN
        from core.runtime_launch import (
            verify_listener_cleanup,
        )

        self.assertTrue(
            verify_listener_cleanup(
                "recursive",
                profile=DEBIAN,
            )
        )

        run.assert_called_once_with(
            "/usr/bin/ss", "-H", "-lntu"
        )

    @patch(f"{MODULE}.run")
    def test_debian_unmasked_bind_blocked(self, run):
        from core.platform_profile import DEBIAN
        from core.runtime_launch import production_snapshot

        def response(*args):
            if args[1] == "is-active":
                return "active"

            if args[2] == "apache2.service":
                return "123"

            return {
                "ActiveState": "inactive",
                "SubState": "dead",
                "UnitFileState": "enabled",
                "MainPID": "0",
            }[args[4]]

        run.side_effect = response

        with self.assertRaisesRegex(
            RuntimeError,
            "DEBIAN_BIND_NOT_MASKED",
        ):
            production_snapshot(profile=DEBIAN)


if __name__ == "__main__":
    unittest.main()
