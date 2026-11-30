import os
import re
import subprocess
from pathlib import Path

from core.detection import detect_os
from core.environment import (
    installed_packages,
    detect_listeners,
)
from core.packages import dependency_plan


UNITS = (
    "named.service",
    "named-resolvconf.service",
)

POLICY = Path("/usr/sbin/policy-rc.d")

ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
    "DEBIAN_FRONTEND": "noninteractive",
    "NEEDRESTART_MODE": "l",
}


def run(*args, capture=False):
    return subprocess.run(
        args,
        check=True,
        text=True,
        capture_output=capture,
        env=ENV,
    )


def pinned_packages(transaction):
    packages = {}

    for line in transaction:

        if line.startswith(("Remv ", "Purg ")):
            raise RuntimeError("Package removal rejected")

        if not line.startswith("Inst "):
            continue

        match = re.fullmatch(
            r"Inst ([a-z0-9][a-z0-9+.-]*) "
            r"\(([0-9A-Za-z.+:~\-]+)(?: .*)?\)",
            line,
        )

        if not match:
            raise RuntimeError(
                "Unexpected package action: " + line
            )

        name, version = match.groups()

        if name in packages:
            raise RuntimeError("Duplicate package action")

        packages[name] = version

    return packages


def apache_pid():
    return run(
        "/usr/bin/systemctl", "show",
        "apache2.service",
        "-p", "MainPID", "--value",
        capture=True,
    ).stdout.strip()


def check_dns_ports():
    listeners = detect_listeners()

    if listeners is None:
        raise RuntimeError("Listener detection failed")

    if any(
        item["port"] in (53, 853)
        for item in listeners
    ):
        raise RuntimeError("DNS port already occupied")


def check_masks():
    for unit in UNITS:
        path = Path("/etc/systemd/system") / unit

        if not path.is_symlink():
            raise RuntimeError("Missing mask: " + unit)

        if os.readlink(path) != "/dev/null":
            raise RuntimeError("Invalid mask: " + unit)


def install():

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    raise RuntimeError(
        "Legacy APT pilot disabled in public release"
    )

    system = detect_os()

    if system["id"] != "debian" or system["version"] != "13":
        raise RuntimeError("Pilot requires Debian 13")

    if os.path.lexists(POLICY):
        raise RuntimeError("Existing policy-rc.d preserved")

    before = installed_packages(system)

    if before is None or "bind9" in before:
        raise RuntimeError("Fresh BIND installation required")

    audit = run(
        "/usr/bin/dpkg", "--audit",
        capture=True,
    )

    if audit.stdout.strip() or audit.stderr.strip():
        raise RuntimeError("DPKG requires maintenance")

    check_dns_ports()

    resolver = Path("/etc/resolv.conf").read_bytes()
    pid = apache_pid()

    if not pid.isdigit() or int(pid) <= 0:
        raise RuntimeError("Apache is not active")

    plan = dependency_plan(system)

    if plan["status"] != "READY":
        raise RuntimeError("Package transaction blocked")

    packages = pinned_packages(plan["transaction"])

    # Approved package scope for this first pilot.
    expected = {"bind9", "bind9-utils", "dns-root-data"}

    if set(packages) != expected:
        raise RuntimeError("Unexpected dependency set")

    if set(packages) & set(before):
        raise RuntimeError("Existing package modification")

    pins = [
        f"{name}={version}"
        for name, version in sorted(packages.items())
    ]

    print("\n=== PROPOSED INSTALLATION ===")

    for pin in pins:
        print(pin)

    print("\nBIND service will remain masked.")
    print("Apache and firewall will not be reconfigured.")

    if input("Type INSTALL to continue: ").strip() != "INSTALL":
        print("INSTALLATION CANCELLED")
        return 1

    common = [
        "/usr/bin/apt-get",
        "--no-remove",
        "--no-install-recommends",
    ]

    simulation = run(
        *common, "--simulate", "install", *pins,
        capture=True,
    )

    if pinned_packages(simulation.stdout.splitlines()) != packages:
        raise RuntimeError("Package transaction changed")

    for unit in UNITS:
        path = Path("/etc/systemd/system") / unit

        if os.path.lexists(path):
            raise RuntimeError("Existing unit override: " + unit)

    # Persistent safety hold before package installation.
    run("/usr/bin/systemctl", "mask", *UNITS)

    check_masks()
    check_dns_ports()

    # Temporary Debian service-start policy.
    fd = os.open(
        POLICY,
        os.O_WRONLY | os.O_CREAT | os.O_EXCL,
        0o700,
    )

    identity = os.fstat(fd)

    try:
        with os.fdopen(fd, "w") as stream:
            stream.write("#!/bin/sh\nexit 101\n")

        run(
            *common,
            "--assume-yes",
            "install",
            *pins,
        )

        check_masks()
        check_dns_ports()

    finally:
        if os.path.lexists(POLICY):
            current = POLICY.lstat()

            if (
                current.st_dev == identity.st_dev
                and current.st_ino == identity.st_ino
            ):
                POLICY.unlink()

    after = installed_packages(system)

    if after is None:
        raise RuntimeError("Package inventory unavailable")

    if any(after.get(name) != version
           for name, version in before.items()):
        raise RuntimeError("Existing package inventory changed")

    if set(after) - set(before) != expected:
        raise RuntimeError("Unexpected package additions")

    for name, version in packages.items():
        if after.get(name) != version:
            raise RuntimeError("Package version mismatch")

    if Path("/etc/resolv.conf").read_bytes() != resolver:
        raise RuntimeError("Resolver configuration changed")

    if apache_pid() != pid:
        raise RuntimeError("Apache PID changed")

    build = run(
        "/usr/sbin/named", "-V",
        capture=True,
    )

    information = build.stdout + build.stderr

    if "libnghttp2" not in information:
        raise RuntimeError("HTTP/2 capability requires review")

    if "OpenSSL" not in information:
        raise RuntimeError("TLS capability requires review")

    print(information)

    print("PACKAGE INSTALLATION: PASS")
    print("EXISTING PACKAGES: PRESERVED")
    print("BIND SERVICE: MASKED")
    print("DNS LISTENERS: NONE")
    print("SYSTEM RESOLVER: UNCHANGED")
    print("APACHE PID: UNCHANGED")
    print("TLS / HTTP2 BUILD INDICATORS: PRESENT")

    return 0


if __name__ == "__main__":
    raise SystemExit(install())
