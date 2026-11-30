import ipaddress
import json
import re

from core.environment import (
    detect_listeners,
    detect_services,
    installed_packages,
    package_profile,
)


from core.packages import simulate_packages
from core.config_candidate import preview_candidate


def validate_hostname(value):
    name = value.strip().lower().rstrip(".")

    if len(name) > 253 or "." not in name:
        raise ValueError("A valid DNS hostname is required")

    for label in name.split("."):
        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label,
        ):
            raise ValueError("Invalid DNS hostname")

    if name.split(".")[-1].isdigit():
        raise ValueError("Invalid DNS hostname")

    return name


def validate_clients(value):
    networks = []

    for entry in value.split(","):
        network = ipaddress.ip_network(
            entry.strip(), strict=True
        )

        minimum = 24 if network.version == 4 else 64

        if network.prefixlen < minimum:
            raise ValueError(
                "Client network too broad for default policy"
            )

        if network.network_address.is_multicast:
            raise ValueError("Multicast network not permitted")

        networks.append(str(network))

    if not networks or len(networks) > 16:
        raise ValueError("Specify 1-16 trusted networks")

    return sorted(set(networks))


def read_valid(prompt, validator):
    while True:
        try:
            return validator(input(prompt))
        except ValueError as exc:
            print("INVALID:", exc)


def select_addresses(addresses):
    if not addresses:
        raise RuntimeError("No suitable local addresses detected")

    print("\n=== SELECT SERVER ADDRESSES ===")

    for number, item in enumerate(addresses, 1):
        print(
            f"{number:2}. {item['interface']:18} "
            f"{item['address']}/{item['prefix']}"
        )

    def validate(value):
        numbers = [
            int(part.strip())
            for part in value.split(",")
        ]

        if not numbers or any(
            n < 1 or n > len(addresses)
            for n in numbers
        ):
            raise ValueError("Select valid address numbers")

        return [
            addresses[n - 1]
            for n in sorted(set(numbers))
        ]

    return read_valid(
        "Select IPv4/IPv6 address numbers: ",
        validate,
    )


def conflict_report(listeners):
    if listeners is None:
        return ["Listener detection unavailable"]

    blockers = []

    for port in (53, 443, 853):
        occupied = any(
            item["port"] == port
            and (
                port == 53
                or item["protocol"] == "tcp"
            )
            for item in listeners
        )

        if occupied:
            blockers.append(
                f"Port {port} already occupied"
            )

    return blockers


def create_plan(system, network):
    print("\n=== DRS INTERACTIVE CONFIGURATION ===")

    hostname = read_valid(
        "DNS hostname (FQDN): ",
        validate_hostname,
    )

    addresses = select_addresses(
        network["addresses"]
    )

    print("\nExamples of trusted client networks:")
    print("192.168.1.0/24")
    print("192.168.1.10/32")
    print("2001:db8:1::10/128")

    clients = read_valid(
        "Trusted networks (comma separated): ",
        validate_clients,
    )

    print("\n=== TLS CERTIFICATE ===")
    print("1. Existing trusted certificate")
    print("2. New ACME certificate")

    while True:
        choice = input("Select [1/2]: ").strip()

        if choice in ("1", "2"):
            break

    certificate = (
        "existing" if choice == "1" else "acme"
    )

    packages = installed_packages(system)
    required = list(package_profile(system).values())

    if certificate == "acme":
        required.append("certbot")

    listeners = detect_listeners()
    services = detect_services()

    blockers = conflict_report(listeners)

    if packages is None:
        blockers.append("Package inventory unavailable")

    if services.get("named.service") == "active":
        blockers.append("Existing active BIND requires review")

    if services.get("bind9.service") == "active":
        blockers.append("Existing active BIND requires review")

    missing = (
        None if packages is None
        else sorted(set(required) - set(packages))
    )

    https_occupied = (
        listeners is not None
        and any(
            item["port"] == 443
            and item["protocol"] == "tcp"
            for item in listeners
        )
    )

    package_transaction = simulate_packages(system, required)

    if package_transaction["status"] != "READY":
        blockers.append("Package transaction requires review")

    plan = {
        "distribution": system["name"],
        "hostname": hostname,
        "listen_addresses": addresses,
        "trusted_clients": clients,
        "protocols": {
            "DoH": True,
            "DoT": True,
            "DNSSEC": True,
        },
        "certificate_mode": certificate,
        "required_packages": required,
        "missing_packages": missing,
        "package_transaction": package_transaction,
        "https_strategy": (
            "SNI_INTEGRATION_REVIEW"
            if https_occupied
            else "NATIVE_BIND_CANDIDATE"
            if listeners is not None
            else "UNKNOWN"
        ),
        "blockers": blockers,
        "mode": "PLAN_ONLY",
        "installation_authorized": False,
    }

    print("\n=== PROPOSED INSTALLATION PLAN ===")

    print(json.dumps(plan, indent=2))

    print("\nDoH: https://" + hostname + "/dns-query")
    print("DoT: " + hostname + ":853")

    if blockers:
        print("\nDIRECT INSTALLATION: BLOCKED")

        for reason in blockers:
            print(" -", reason)

    else:
        print("\nNATIVE INSTALLATION: CANDIDATE")
        print("Further security validation required")

    answer = input(
        "\nConfirm proposed plan? [y/N]: "
    ).strip().lower()

    if answer not in ("y", "yes"):
        print("PLAN CANCELLED")
        return 1

    print("\nCONFIGURATION PLAN: CONFIRMED")
    preview_candidate(plan)
    print("PRODUCTION INSTALLATION: BLOCKED")
    print("NO SYSTEM CHANGES")

    return 0
