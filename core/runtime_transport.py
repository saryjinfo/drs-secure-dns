"""Loopback-only DNS transport clients for sandbox tests.

No production activation or service management.
"""

import base64
import os
import socket
import ssl
import struct
import subprocess
import time

from dataclasses import dataclass

from core.runtime_dns import (
    DNSQuery,
    parse_response,
)


HOSTNAME = "dns.sandbox.test"

DOT_PORTS = (853, 15853)
DOH_PORTS = (443, 15443)
BACKEND_PORTS = (18080, 18081)

LOOPBACK = ("127.0.0.1", "::1")

MAX_RESPONSE = 65535
TIMEOUT = 15


@dataclass(frozen=True)
class TransportResult:
    transport: str
    address: str
    port: int
    response: bytes
    tls_version: str | None
    http_version: str | None


def require(condition, message):
    if not condition:
        raise ValueError(message)


def validate_endpoint(address, port, allowed):
    require(
        type(address) is str and address in LOOPBACK,
        "Only explicit loopback addresses permitted",
    )

    require(
        type(port) is int and port in allowed,
        "Unsupported sandbox port",
    )


def validate_query(query):
    require(
        type(query) is DNSQuery,
        "Invalid DNS query",
    )

    require(
        type(query.packet) is bytes
        and 12 <= len(query.packet) <= MAX_RESPONSE,
        "Invalid DNS query size",
    )


def validate_ca(cafile):
    path = os.fspath(cafile)

    require(
        type(path) is str
        and os.path.isabs(path)
        and "\x00" not in path,
        "Absolute CA path required",
    )

    return path


def tls_context(cafile):
    context = ssl.SSLContext(
        ssl.PROTOCOL_TLS_CLIENT
    )

    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.maximum_version = ssl.TLSVersion.TLSv1_3

    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    context.load_verify_locations(
        cafile=validate_ca(cafile)
    )

    return context


def remaining(deadline):
    timeout = deadline - time.monotonic()

    if timeout <= 0:
        raise TimeoutError("DNS transport deadline exceeded")

    return timeout


def read_exact(connection, size, deadline):
    require(
        type(size) is int
        and 0 <= size <= MAX_RESPONSE,
        "Invalid read length",
    )

    result = bytearray()

    while len(result) < size:
        connection.settimeout(
            remaining(deadline)
        )

        chunk = connection.recv(
            size - len(result)
        )

        if not chunk:
            raise ConnectionError(
                "Unexpected DNS stream EOF"
            )

        result.extend(chunk)

    return bytes(result)


def dot_query(
    query,
    *,
    address,
    port,
    cafile,
):
    validate_endpoint(address, port, DOT_PORTS)
    validate_query(query)

    context = tls_context(cafile)

    deadline = time.monotonic() + TIMEOUT

    family = (
        socket.AF_INET6
        if address == "::1"
        else socket.AF_INET
    )

    with socket.socket(
        family, socket.SOCK_STREAM
    ) as raw:

        raw.settimeout(remaining(deadline))
        raw.connect((address, port))

        raw.settimeout(remaining(deadline))

        with context.wrap_socket(
            raw,
            server_hostname=HOSTNAME,
        ) as tls:

            tls.settimeout(remaining(deadline))

            tls.sendall(
                struct.pack("!H", len(query.packet))
                + query.packet
            )

            length = struct.unpack(
                "!H",
                read_exact(tls, 2, deadline),
            )[0]

            require(
                12 <= length <= MAX_RESPONSE,
                "Invalid DNS stream frame",
            )

            response = read_exact(
                tls, length, deadline
            )

            version = tls.version()

            require(
                version in ("TLSv1.2", "TLSv1.3"),
                "Unexpected TLS version",
            )

    parse_response(query, response)

    return TransportResult(
        transport="dot",
        address=address,
        port=port,
        response=response,
        tls_version=version,
        http_version=None,
    )


def build_curl_request(
    query,
    *,
    address,
    port,
    method,
    cafile=None,
    backend=False,
):
    require(
        type(backend) is bool,
        "Invalid backend flag",
    )

    validate_endpoint(
        address,
        port,
        BACKEND_PORTS if backend else DOH_PORTS,
    )

    validate_query(query)

    require(
        method in ("GET", "POST"),
        "Unsupported HTTP method",
    )

    args = [
        "/usr/bin/curl",
        "-q",
        "--silent",
        "--show-error",
        "--noproxy", "*",
        "--connect-timeout", "5",
        "--max-time", str(TIMEOUT),
        "--max-filesize", str(MAX_RESPONSE),
        "--max-redirs", "0",
        "--header", "Accept: application/dns-message",
        "--output", "-",
        "--write-out",
        "\nDRS-METADATA:%{http_code}|"
        "%{http_version}|%{content_type}",
    ]

    if backend:
        require(
            address == "127.0.0.1",
            "Backend requires IPv4 loopback",
        )

        require(
            cafile is None,
            "Unexpected backend CA",
        )

        args += [
            "--proto", "=http",
            "--http2-prior-knowledge",
        ]

        url = (
            f"http://127.0.0.1:{port}/dns-query"
        )

    else:
        ca = validate_ca(cafile)

        target = (
            "[::1]" if address == "::1"
            else address
        )

        args += [
            "--proto", "=https",
            "--http2",
            "--tlsv1.2",
            "--tls-max", "1.3",
            "--cacert", ca,
            "--resolve",
            f"{HOSTNAME}:{port}:{target}",
        ]

        url = (
            f"https://{HOSTNAME}:{port}/dns-query"
        )

    payload = b""

    if method == "POST":
        args += [
            "--header",
            "Content-Type: application/dns-message",
            "--data-binary", "@-",
        ]

        payload = query.packet

    else:
        encoded = base64.urlsafe_b64encode(
            query.packet
        ).rstrip(b"=").decode("ascii")

        url += f"?dns={encoded}"

    args += ["--url", url]

    return args, payload


def parse_curl_output(output):
    require(
        type(output) is bytes,
        "Invalid curl output",
    )

    body, separator, metadata = output.rpartition(
        b"\nDRS-METADATA:"
    )

    require(
        bool(separator),
        "Missing HTTP metadata",
    )

    require(
        metadata == b"200|2|application/dns-message",
        "Unexpected HTTP response metadata",
    )

    require(
        12 <= len(body) <= MAX_RESPONSE,
        "Invalid HTTP DNS response size",
    )

    return body


def doh_query(
    query,
    *,
    address,
    port,
    method,
    cafile=None,
    backend=False,
):
    args, payload = build_curl_request(
        query,
        address=address,
        port=port,
        method=method,
        cafile=cafile,
        backend=backend,
    )

    completed = subprocess.run(
        args,
        input=payload,
        capture_output=True,
        check=True,
        timeout=TIMEOUT + 5,
        env={
            "PATH": "/usr/bin:/usr/sbin",
            "LC_ALL": "C",
        },
    )

    response = parse_curl_output(
        completed.stdout
    )

    parse_response(query, response)

    return TransportResult(
        transport="h2c" if backend else "doh",
        address=address,
        port=port,
        response=response,
        tls_version=None,
        http_version="2",
    )
