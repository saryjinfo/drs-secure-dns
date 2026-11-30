#!/usr/bin/env python3

import argparse
import sys

from core.detection import detect_os, detect_network

from core.environment import report_environment

from core.planner import create_plan

VERSION = "0.8.0-dev"


def interactive_plan():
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




def main(argv=None):
    parser = argparse.ArgumentParser(
        description="DRS Secure DNS for Linux"
    )

    parser.add_argument(
        "--version",
        action="version",
        version=VERSION,
    )

    commands = parser.add_mutually_exclusive_group()

    for command, description in (
        ("plan", "Create configuration plan"),
        ("install", "Install Secure DNS"),
        ("verify", "Verify existing installation"),
        ("status", "Show installation status"),
        ("rollback", "Restore previous configuration"),
    ):
        commands.add_argument(
            "--" + command,
            action="store_true",
            help=description,
        )

    parser.add_argument(
        "--hostname",
        help="DNS hostname for verification",
    )

    parser.add_argument(
        "--lineage",
        help="Existing Let's Encrypt certificate lineage",
    )

    args = parser.parse_args(argv)

    if args.install:
        from core.production_installer import install
        return install(args.hostname, args.lineage)


    if args.verify:
        if not args.hostname:
            parser.error("--verify requires --hostname")

        from core.installation_verify import verify_installation

        return verify_installation(args.hostname)


    if args.status:
        from core.installation_status import show_status
        return show_status()


    for command in (
        "install", "verify", "status", "rollback"
    ):
        if getattr(args, command):
            print(
                f"ERROR: --{command} is not implemented yet.",
                file=sys.stderr,
            )
            return 3

    return interactive_plan()

if __name__ == "__main__":
    raise SystemExit(main())
