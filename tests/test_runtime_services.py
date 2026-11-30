import signal
import subprocess
import unittest

from unittest.mock import Mock, patch

from core.runtime_services import (
    apache_configuration,
    service_command,
    stop_process,
    verify_context,
    prepare_services,
    APACHE_MODULES,
    ZONE,
)

MODULE = "core.runtime_services"


class RuntimeServicesTests(unittest.TestCase):

    def test_apache_loopback(self):
        config = apache_configuration(443)

        self.assertIn(
            "Listen 127.0.0.1:443\n", config
        )

        self.assertEqual(
            config.count("\nListen "), 1
        )

        self.assertNotIn(
            "Listen 0.0.0.0", config
        )

    def test_apache_modules(self):
        config = apache_configuration(443)

        for module in APACHE_MODULES:
            self.assertIn(
                f"LoadModule {module}_module",
                config,
            )

    def test_apache_tls_policy(self):
        config = apache_configuration(443)

        self.assertIn(
            "SSLProtocol -all +TLSv1.2 +TLSv1.3",
            config,
        )

    def test_apache_sni_hostname(self):
        config = apache_configuration(443)

        self.assertIn(
            "ServerName web.sandbox.test", config
        )

        self.assertIn(
            'Include "/run/drs-dns-sandbox/dns-vhost.conf"',
            config,
        )

    def test_apache_invalid_port(self):
        for port in (80, 853, 18081, True, "443"):
            with self.assertRaises(RuntimeError):
                apache_configuration(port)

    def test_zone_ipv4(self):
        self.assertIn(
            "@ IN A 192.0.2.10\n", ZONE
        )

    def test_zone_ipv6(self):
        self.assertIn(
            "@ IN AAAA 2001:db8::10\n", ZONE
        )

    def test_named_command(self):
        self.assertEqual(
            service_command("named"),
            [
                "/usr/sbin/named",
                "-g", "-u", "named",
                "-n", "2", "-U", "1",
                "-c",
                "/run/drs-dns-sandbox/named.conf",
            ],
        )

    def test_httpd_command(self):
        self.assertEqual(
            service_command("httpd"),
            [
                "/usr/sbin/httpd",
                "-DFOREGROUND",
                "-f",
                "/run/drs-dns-sandbox/httpd.conf",
            ],
        )

    def test_unknown_service(self):
        with self.assertRaises(ValueError):
            service_command("systemctl")

    def test_production_blocked(self):
        with self.assertRaisesRegex(
            RuntimeError,
            "UNSUPPORTED_EXECUTION_MODE",
        ):
            verify_context(
                mode="production", baseline=None
            )

    @patch(f"{MODULE}.os.geteuid", return_value=1000)
    def test_nonroot_blocked(self, uid):
        with self.assertRaisesRegex(
            RuntimeError, "ROOT_REQUIRED"
        ):
            verify_context(
                mode="native", baseline=None
            )

    @patch(f"{MODULE}.os.geteuid", return_value=0)
    @patch(f"{MODULE}.os.getpid", return_value=200)
    def test_host_pid_blocked(self, pid, uid):
        with self.assertRaisesRegex(
            RuntimeError,
            "PID_NAMESPACE_INIT_REQUIRED",
        ):
            verify_context(
                mode="native", baseline=None
            )

    @patch(f"{MODULE}.verify_context")
    @patch(f"{MODULE}.create_directory")
    def test_gate_blocks_writes(self, mkdir, gate):
        gate.side_effect = RuntimeError("BLOCKED")

        with self.assertRaises(RuntimeError):
            prepare_services(
                mode="native",
                baseline=None,
            )

        mkdir.assert_not_called()

    @patch(f"{MODULE}.os.killpg")
    def test_stop_running_process(self, killpg):
        process = Mock()
        process.pid = 123
        process.poll.return_value = None

        stop_process(process)

        killpg.assert_called_once_with(
            123, signal.SIGTERM
        )

        process.wait.assert_called_once_with(
            timeout=10
        )

    @patch(f"{MODULE}.os.killpg")
    def test_already_exited_process(self, killpg):
        process = Mock()
        process.poll.return_value = 0

        stop_process(process)

        killpg.assert_not_called()
        process.wait.assert_called_once_with()

    @patch(f"{MODULE}.os.killpg")
    def test_forced_termination(self, killpg):
        process = Mock()
        process.pid = 123
        process.poll.return_value = None

        process.wait.side_effect = [
            subprocess.TimeoutExpired("named", 10),
            0,
        ]

        with self.assertRaisesRegex(
            RuntimeError,
            "FORCED_SERVICE_TERMINATION",
        ):
            stop_process(process)

        self.assertEqual(
            killpg.call_count, 2
        )

        killpg.assert_called_with(
            123, signal.SIGKILL
        )



class RecursiveServiceTests(unittest.TestCase):

    def test_recursive_apache_listener(self):
        config = apache_configuration(15443)

        self.assertIn(
            "Listen 127.0.0.1:15443\n",
            config,
        )

        self.assertIn(
            "<VirtualHost 127.0.0.1:15443>",
            config,
        )

        self.assertNotIn(
            "Listen 127.0.0.1:443\n",
            config,
        )

    @patch(f"{MODULE}.verify_isolated_network")
    @patch(f"{MODULE}.inspect_filesystem_gate")
    @patch(f"{MODULE}.inspect_namespace_gate")
    @patch(f"{MODULE}.os.getpid", return_value=1)
    @patch(f"{MODULE}.os.geteuid", return_value=0)
    def test_recursive_context(
        self, uid, pid, namespace,
        filesystem, network,
    ):
        namespace.return_value = {
            "namespace_gate_passed": True,
        }

        filesystem.return_value = {
            "filesystem_gate_passed": True,
        }

        verify_context(
            mode="recursive",
            baseline=None,
        )

        namespace.assert_called_once_with(
            mode="recursive",
            baseline=None,
            confirmed=True,
            shared_network_confirmed=True,
        )

        network.assert_not_called()

    @patch(f"{MODULE}.verify_context")
    @patch(f"{MODULE}.dot_query")
    @patch(f"{MODULE}.verify_dnssec_answer")
    def test_recursive_bind_readiness(
        self, verify, dot, context,
    ):
        from core.runtime_services import wait_ready

        process = Mock()
        process.poll.return_value = None

        self.assertTrue(
            wait_ready(
                process,
                mode="recursive",
                baseline=None,
                service="named",
            )
        )

        query = dot.call_args.args[0]

        self.assertTrue(query.recursive)
        self.assertTrue(query.dnssec)
        self.assertEqual(query.qtype, 48)

        self.assertEqual(
            dot.call_args.kwargs["port"],
            15853,
        )

        self.assertEqual(
            verify.call_args.args[2],
            "SECURE",
        )

    @patch(f"{MODULE}.verify_context")
    @patch(f"{MODULE}.doh_query")
    @patch(f"{MODULE}.verify_dnssec_answer")
    def test_recursive_apache_readiness(
        self, verify, doh, context,
    ):
        from core.runtime_services import wait_ready

        process = Mock()
        process.poll.return_value = None

        self.assertTrue(
            wait_ready(
                process,
                mode="recursive",
                baseline=None,
                service="httpd",
            )
        )

        query = doh.call_args.args[0]

        self.assertTrue(query.recursive)
        self.assertTrue(query.dnssec)

        self.assertEqual(
            doh.call_args.kwargs["port"],
            15443,
        )

        self.assertEqual(
            doh.call_args.kwargs["method"],
            "GET",
        )

        self.assertEqual(
            verify.call_args.args[2],
            "SECURE",
        )



class DebianServiceTests(unittest.TestCase):

    def test_debian_service_layout(self):
        from core.platform_profile import DEBIAN
        from core.runtime_services import service_layout

        layout = service_layout(DEBIAN)

        self.assertEqual(
            str(layout["named_config"]),
            "/etc/bind/named.conf",
        )

        self.assertEqual(
            layout["named_checkconf"],
            "/usr/bin/named-checkconf",
        )

        self.assertEqual(
            layout["apache_user"],
            "www-data",
        )

    def test_unsupported_layout(self):
        from core.runtime_services import service_layout

        with self.assertRaises(RuntimeError):
            service_layout(None)

    def test_debian_named_command(self):
        from core.platform_profile import DEBIAN

        self.assertEqual(
            service_command("named", profile=DEBIAN),
            [
                "/usr/sbin/named",
                "-g", "-u", "bind",
                "-n", "2",
                "-c", "/etc/bind/named.conf",
            ],
        )

    def test_debian_apache_command(self):
        from core.platform_profile import DEBIAN

        self.assertEqual(
            service_command("httpd", profile=DEBIAN),
            [
                "/usr/sbin/apache2",
                "-DFOREGROUND",
                "-f", "/run/drs-dns-sandbox/httpd.conf",
            ],
        )

    def test_debian_apache_modules(self):
        from core.platform_profile import DEBIAN

        config = apache_configuration(
            443, profile=DEBIAN
        )

        self.assertIn(
            'ServerRoot "/etc/apache2"', config
        )

        self.assertIn(
            "User www-data\n", config
        )

        self.assertIn(
            "Group www-data\n", config
        )

        self.assertNotIn(
            "LoadModule unixd_module", config
        )

        self.assertIn(
            "/usr/lib/apache2/modules/mod_http2.so",
            config,
        )

        self.assertIn(
            "/usr/lib/apache2/modules/mod_mpm_event.so",
            config,
        )

        self.assertNotIn(
            "mpm_prefork", config
        )

    def test_debian_recursive_apache(self):
        from core.platform_profile import DEBIAN

        config = apache_configuration(
            15443, profile=DEBIAN
        )

        self.assertIn(
            "Listen 127.0.0.1:15443\n",
            config,
        )

        self.assertIn(
            "<VirtualHost 127.0.0.1:15443>",
            config,
        )

    @patch(f"{MODULE}.verify_isolated_network")
    @patch(f"{MODULE}.inspect_filesystem_gate")
    @patch(f"{MODULE}.inspect_namespace_gate")
    @patch(f"{MODULE}.os.getpid", return_value=1)
    @patch(f"{MODULE}.os.geteuid", return_value=0)
    def test_debian_filesystem_gate(
        self, uid, pid, namespace,
        filesystem, network,
    ):
        from core.platform_profile import DEBIAN

        namespace.return_value = {
            "namespace_gate_passed": True,
        }

        filesystem.return_value = {
            "filesystem_gate_passed": True,
        }

        verify_context(
            mode="native",
            baseline=None,
            profile=DEBIAN,
        )

        filesystem.assert_called_once_with(
            profile=DEBIAN
        )

        network.assert_called_once()


if __name__ == "__main__":
    unittest.main()
