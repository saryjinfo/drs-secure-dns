#!/usr/bin/env python3

from core.detection import detect_os, detect_network

from core.environment import report_environment

from core.planner import create_plan

VERSION = "0.7.0-alpha.1"


def main():
    print("=" * 52)
    print(" DRS SECURE DNS INSTALLER v" + VERSION)
    print(" Universal DoH / DoT / DNSSEC")
    print("=" * 52)

    system = detect_os()
    network = detect_network()

    print("\n=== OPERATING SYSTEM ===")

    for key, value in system.items():
        print(f"{key:28}: {value}")

    print("\n=== NETWORK ADDRESSES ===")

    for item in network["addresses"]:
        scope = "GLOBAL" if item["global"] else "NON-PUBLIC"

        print(
            f"{item['interface']:18} "
            f"{item['family']:5} "
            f"{item['address']}/{item['prefix']} "
            f"[{scope}]"
        )

    for family in ("ipv4", "ipv6"):
        print(f"\n=== {family.upper()} INTERNET ROUTES ===")

        routes = network[family + "_routes"]

        if not routes:
            print("No matching route detected")

        for route in routes:
            print(
                f"Destination: {route.get('dst', 'default')} | "
                f"Interface: {route.get('dev', '-')} | "
                f"Gateway: {route.get('gateway', '-')}"
            )

    if not system["package_manager_available"]:
        print("\nUNSUPPORTED OR MISSING PACKAGE MANAGER")
        return 2

    report_environment(system)

    print("\n=== CONFIRMATION ===")

    answer = input(
        "Is the detected system information correct? [y/N]: "
    ).strip().lower()

    if answer not in ("y", "yes"):
        print("Configuration not confirmed.")
        return 1

    print("\nSYSTEM DETECTION: CONFIRMED")
    print("NETWORK DETECTION: CONFIRMED")
    return create_plan(system, network)


if __name__ == "__main__":
    raise SystemExit(main())
