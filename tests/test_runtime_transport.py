import base64
import struct
import subprocess
import time
import unittest

from unittest.mock import Mock, patch

from core.runtime_dns import (
    TYPE_A,
    build_query,
    verify_local_answer,
)

from core.runtime_transport import (
    build_curl_request,
    parse_curl_output,
    validate_endpoint,
    read_exact,
    doh_query,
    dot_query,
    DOT_PORTS,
    DOH_PORTS,
)


class RuntimeTransportTests(unittest.TestCase):

    def setUp(self):
        self.query = build_query(
            "sandbox.test.",
            TYPE_A,
            transaction_id=0x4452,
        )

        self.ca = "/run/drs-dns-sandbox/ca.crt"

        self.response = (
            struct.pack(
                "!6H",
                0x4452, 0x8400,
                1, 1, 0, 0,
            )
            + self.query.packet[12:]
            + b"\xc0\x0c"
            + struct.pack(
                "!HHIH", 1, 1, 60, 4
            )
            + b"\xc0\x00\x02\x0a"
        )

    def request(self, **kwargs):
        options = {
            "address": "127.0.0.1",
            "port": 443,
            "method": "GET",
            "cafile": self.ca,
        }

        options.update(kwargs)

        return build_curl_request(
            self.query, **options
        )

    def output(self, body=None, metadata=None):
        if body is None:
            body = self.response

        if metadata is None:
            metadata = b"200|2|application/dns-message"

        return (
            body
            + b"\nDRS-METADATA:"
            + metadata
        )

    def test_allowed_endpoints(self):
        for address in ("127.0.0.1", "::1"):
            for port in DOT_PORTS:
                validate_endpoint(
                    address, port, DOT_PORTS
                )

            for port in DOH_PORTS:
                validate_endpoint(
                    address, port, DOH_PORTS
                )

    def test_external_address_rejected(self):
        for address in (
            "8.8.8.8",
            "0.0.0.0",
            "::",
            "localhost",
            "127.0.0.2",
        ):
            with self.subTest(address=address):
                with self.assertRaises(ValueError):
                    self.request(address=address)

    def test_invalid_port(self):
        for port in (53, 80, True, 65536):
            with self.assertRaises(ValueError):
                self.request(port=port)

    def test_get_encoding(self):
        args, payload = self.request()

        encoded = base64.urlsafe_b64encode(
            self.query.packet
        ).rstrip(b"=").decode()

        self.assertEqual(payload, b"")

        self.assertEqual(
            args[-1],
            "https://dns.sandbox.test:443/"
            f"dns-query?dns={encoded}",
        )

    def test_post_binary(self):
        args, payload = self.request(
            method="POST"
        )

        self.assertEqual(
            payload, self.query.packet
        )

        self.assertIn("@-", args)

        self.assertIn(
            "Content-Type: application/dns-message",
            args,
        )

    def test_ipv6_resolve(self):
        args, _ = self.request(
            address="::1"
        )

        self.assertIn(
            "dns.sandbox.test:443:[::1]",
            args,
        )

    def test_tls_policy(self):
        args, _ = self.request()

        self.assertIn("--cacert", args)
        self.assertIn(self.ca, args)
        self.assertIn("--tlsv1.2", args)
        self.assertIn("--tls-max", args)
        self.assertIn("--noproxy", args)
        self.assertEqual(args[1], "-q")

        self.assertNotIn("-k", args)
        self.assertNotIn("--insecure", args)
        self.assertNotIn("--location", args)

    def test_relative_ca_rejected(self):
        with self.assertRaises(ValueError):
            self.request(cafile="ca.crt")

    def test_invalid_method(self):
        with self.assertRaises(ValueError):
            self.request(method="PUT")

    def test_h2c_backend(self):
        args, _ = self.request(
            port=18080,
            backend=True,
            cafile=None,
        )

        self.assertIn(
            "--http2-prior-knowledge", args
        )

        self.assertNotIn("--cacert", args)

        self.assertTrue(
            args[-1].startswith(
                "http://127.0.0.1:18080/"
            )
        )

    def test_backend_ipv6_rejected(self):
        with self.assertRaises(ValueError):
            self.request(
                address="::1",
                port=18080,
                backend=True,
                cafile=None,
            )

    def test_backend_tls_ca_rejected(self):
        with self.assertRaises(ValueError):
            self.request(
                port=18080,
                backend=True,
            )

    def test_valid_http_response(self):
        self.assertEqual(
            parse_curl_output(self.output()),
            self.response,
        )

    def test_http_status_rejected(self):
        with self.assertRaises(ValueError):
            parse_curl_output(
                self.output(
                    metadata=(
                        b"403|2|application/dns-message"
                    )
                )
            )

    def test_http1_rejected(self):
        with self.assertRaises(ValueError):
            parse_curl_output(
                self.output(
                    metadata=(
                        b"200|1.1|application/dns-message"
                    )
                )
            )

    def test_wrong_content_type(self):
        with self.assertRaises(ValueError):
            parse_curl_output(
                self.output(
                    metadata=b"200|2|text/html"
                )
            )

    def test_missing_metadata(self):
        with self.assertRaises(ValueError):
            parse_curl_output(self.response)

    def test_oversized_response(self):
        with self.assertRaises(ValueError):
            parse_curl_output(
                self.output(body=b"x" * 65536)
            )

    def test_fragmented_stream(self):
        conn = Mock()
        conn.recv.side_effect = [
            b"ab", b"cd", b"ef"
        ]

        self.assertEqual(
            read_exact(
                conn, 6, time.monotonic() + 5
            ),
            b"abcdef",
        )

    def test_stream_eof(self):
        conn = Mock()
        conn.recv.return_value = b""

        with self.assertRaises(ConnectionError):
            read_exact(
                conn, 2, time.monotonic() + 5
            )

    def test_expired_deadline(self):
        conn = Mock()

        with self.assertRaises(TimeoutError):
            read_exact(
                conn, 2, time.monotonic() - 1
            )

        conn.recv.assert_not_called()

    @patch("core.runtime_transport.subprocess.run")
    def test_doh_dns_validation(self, run):
        run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=self.output(),
            stderr=b"",
        )

        result = doh_query(
            self.query,
            address="127.0.0.1",
            port=443,
            method="GET",
            cafile=self.ca,
        )

        self.assertEqual(
            result.transport, "doh"
        )

        self.assertTrue(
            verify_local_answer(
                self.query,
                result.response,
                "192.0.2.10",
            )
        )

        self.assertTrue(
            run.call_args.kwargs["check"]
        )

    @patch("core.runtime_transport.subprocess.run")
    def test_doh_wrong_transaction(self, run):
        body = b"\x00\x00" + self.response[2:]

        run.return_value = subprocess.CompletedProcess(
            [], 0,
            stdout=self.output(body=body),
            stderr=b"",
        )

        with self.assertRaises(ValueError):
            doh_query(
                self.query,
                address="127.0.0.1",
                port=443,
                method="GET",
                cafile=self.ca,
            )

    @patch("core.runtime_transport.socket.socket")
    def test_dot_external_rejected(self, sock):
        with self.assertRaises(ValueError):
            dot_query(
                self.query,
                address="8.8.8.8",
                port=853,
                cafile=self.ca,
            )

        sock.assert_not_called()

    @patch("core.runtime_transport.socket.socket")
    @patch("core.runtime_transport.tls_context")
    def test_dot_framing(self, context, sock):
        raw = sock.return_value.__enter__.return_value

        tls = (
            context.return_value.wrap_socket
            .return_value.__enter__.return_value
        )

        tls.version.return_value = "TLSv1.3"

        tls.recv.side_effect = [
            struct.pack("!H", len(self.response)),
            self.response,
        ]

        result = dot_query(
            self.query,
            address="127.0.0.1",
            port=853,
            cafile=self.ca,
        )

        raw.connect.assert_called_once_with(
            ("127.0.0.1", 853)
        )

        tls.sendall.assert_called_once_with(
            struct.pack("!H", len(self.query.packet))
            + self.query.packet
        )

        self.assertEqual(
            result.tls_version, "TLSv1.3"
        )

        self.assertTrue(
            verify_local_answer(
                self.query,
                result.response,
                "192.0.2.10",
            )
        )


if __name__ == "__main__":
    unittest.main()
