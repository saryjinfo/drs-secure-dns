"""Common verification cases for DRS DNS sandbox runtimes.

This module defines test cases only.
It does not start services or open network connections.
"""

from dataclasses import dataclass

from core.platform_profile import ALMALINUX, DEBIAN
from core.runtime_config import runtime_configuration
from core.runtime_dns import TYPE_A, TYPE_AAAA, TYPE_DNSKEY


@dataclass(frozen=True)
class VerificationCase:
    label: str
    transport: str
    address: str
    port: int
    method: str | None
    name: str
    qtype: int
    expected: str
    recursive: bool = False
    dnssec: bool = False
    checking_disabled: bool = False


def verification_cases(*, profile, mode):
    config = runtime_configuration(
        profile=profile,
        mode=mode,
    )

    ports = config["ports"]
    cases = []

    def add(
        transport,
        address,
        port,
        method,
        name,
        qtype,
        expected,
        recursive=False,
        dnssec=False,
        checking_disabled=False,
    ):
        label = (
            f"{transport} {method or '-'} "
            f"{address}:{port} "
            f"{name} type={qtype} "
            f"expected={expected}"
        )

        cases.append(VerificationCase(
            label=label,
            transport=transport,
            address=address,
            port=port,
            method=method,
            name=name,
            qtype=qtype,
            expected=expected,
            recursive=recursive,
            dnssec=dnssec,
            checking_disabled=checking_disabled,
        ))

    if mode in ("native", "proxy"):
        for qtype, expected in (
            (TYPE_A, "192.0.2.10"),
            (TYPE_AAAA, "2001:db8::10"),
        ):
            for address in ("127.0.0.1", "::1"):
                add(
                    "dot", address, ports.dot,
                    None, "sandbox.test.",
                    qtype, expected,
                )

            addresses = (
                ("127.0.0.1", "::1")
                if mode == "native"
                else ("127.0.0.1",)
            )

            for address in addresses:
                for method in ("GET", "POST"):
                    add(
                        "doh", address, ports.doh,
                        method, "sandbox.test.",
                        qtype, expected,
                    )

            if mode == "proxy" and qtype == TYPE_A:
                for method in ("GET", "POST"):
                    add(
                        "h2c", "127.0.0.1",
                        ports.backend,
                        method, "sandbox.test.",
                        qtype, expected,
                    )

    elif mode == "recursive":
        definitions = (
            (
                "dot", "127.0.0.1", None,
                "se.", TYPE_DNSKEY,
                "SECURE", False,
            ),
            (
                "dot", "::1", None,
                "org.", TYPE_DNSKEY,
                "SECURE", False,
            ),
            (
                "doh", "127.0.0.1", "POST",
                "se.", TYPE_DNSKEY,
                "SECURE", False,
            ),
            (
                "doh", "127.0.0.1", "GET",
                "org.", TYPE_DNSKEY,
                "SECURE", False,
            ),
            (
                "dot", "127.0.0.1", None,
                "www.dnssec-failed.org.",
                TYPE_A, "BOGUS", False,
            ),
            (
                "doh", "127.0.0.1", "POST",
                "www.dnssec-failed.org.",
                TYPE_A, "BOGUS", False,
            ),
            (
                "dot", "::1", None,
                "www.dnssec-failed.org.",
                TYPE_A, "CD", True,
            ),
            (
                "doh", "127.0.0.1", "GET",
                "www.dnssec-failed.org.",
                TYPE_A, "CD", True,
            ),
        )

        for (
            transport, address, method,
            name, qtype, expected, cd,
        ) in definitions:

            port = (
                ports.dot
                if transport == "dot"
                else ports.doh
            )

            add(
                transport, address, port,
                method, name, qtype, expected,
                recursive=True,
                dnssec=True,
                checking_disabled=cd,
            )

    expected_count = {
        "native": 12,
        "proxy": 10,
        "recursive": 8,
    }[mode]

    if len(cases) != expected_count:
        raise RuntimeError("Unexpected verification count")

    if len({case.label for case in cases}) != len(cases):
        raise RuntimeError("Duplicate verification case")

    return tuple(cases)


def verification_plan(*, profile, mode):
    cases = verification_cases(
        profile=profile,
        mode=mode,
    )

    return {
        "status": "PLAN_ONLY",
        "platform": profile.family,
        "mode": mode,
        "expected_tests": len(cases),
        "tests": [
            case.label for case in cases
        ],
        "execution_available": False,
        "network_connections": False,
        "runtime_authorized": False,
        "installation_authorized": False,
        "production_authorized": False,
    }
