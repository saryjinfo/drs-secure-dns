"""Read-only DNS functional verification."""

import base64
import struct
import re
import shutil
import subprocess


def dns_query(arguments, domain, record, status, ad=False):
    try:
        result = subprocess.run(
            [
                "dig", "-r", *arguments,
                domain, record,
                "+dnssec", "+time=5", "+tries=1",
            ],
            capture_output=True,
            text=True,
            timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False

    if result.returncode != 0:
        return False

    if not re.search(
        rf"status:\s*{status}\b", result.stdout
    ):
        return False

    if ad and not re.search(
        r"flags:[^;]*\bad\b", result.stdout
    ):
        return False

    return True



def verify_https(hostname):
    query = (
        struct.pack("!6H", 0, 0x0120, 1, 0, 0, 1)
        + b"\x02se\x00"
        + struct.pack("!HH", 48, 1)
        + b"\x00"
        + struct.pack("!HHIH", 41, 1232, 0x8000, 0)
    )

    encoded = base64.urlsafe_b64encode(
        query
    ).rstrip(b"=").decode()

    try:
        result = subprocess.run(
            [
                "curl", "-q",
                "--http1.1",
                "--noproxy", "*",
                "--resolve", f"{hostname}:443:127.0.0.1",
                "--fail", "--silent", "--show-error",
                "--max-time", "15",
                "-H", "Accept: application/dns-message",
                f"https://{hostname}/dns-query?dns={encoded}",
            ],
            capture_output=True,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False

    if result.returncode != 0:
        return False

    if len(result.stdout) < 12:
        return False

    ident, flags, qd, an, ns, ar = struct.unpack(
        "!6H", result.stdout[:12]
    )

    return (
        ident == 0
        and bool(flags & 0x8000)
        and bool(flags & 0x0020)
        and flags & 0x000F == 0
        and qd == 1
        and an > 0
    )


def verify_installation(hostname):
    print("=== DRS SECURE DNS VERIFICATION ===")

    if not shutil.which("dig"):
        print("ERROR: dig not installed")
        return 2

    from core.planner import validate_hostname

    try:
        hostname = validate_hostname(hostname)
    except (ValueError, TypeError):
        print("ERROR: Invalid DNS hostname")
        return 2

    checks = [
        ("DNS IPv4", ["@127.0.0.1"]),
        ("DNS IPv6", ["@::1"]),
        ("DoT IPv4", [
            "@127.0.0.1", "-p", "853",
            "+tls", "+tls-ca",
            f"+tls-hostname={hostname}",
        ]),
        ("DoT IPv6", [
            "@::1", "-p", "853",
            "+tls", "+tls-ca",
            f"+tls-hostname={hostname}",
        ]),
        ("DoH backend", [
            "@127.0.0.1", "-p", "18080",
            "+http-plain",
        ]),
    ]

    failures = 0

    for label, arguments in checks:
        valid = dns_query(
            arguments, "se.", "DNSKEY",
            "NOERROR", ad=True,
        )

        bogus = dns_query(
            arguments, "www.dnssec-failed.org.",
            "A", "SERVFAIL",
        )

        passed = valid and bogus

        print(
            f"{label:24}: "
            f"{'PASS' if passed else 'FAIL'}"
        )

        if not passed:
            failures += 1

    https_ok = verify_https(hostname)

    print(
        f"{'DoH HTTPS':24}: "
        f"{'PASS' if https_ok else 'FAIL'}"
    )

    if not https_ok:
        failures += 1
    print("NO SYSTEM CHANGES")
    print("FAILED CHECKS:", failures)

    return 1 if failures else 0
