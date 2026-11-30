"""Conservative Debian production package preparation."""

from core.environment import installed_packages
from core.packages import simulate_packages
from core.install_apt import pinned_packages


REQUIRED_PACKAGES = (
    "bind9",
    "bind9-dnsutils",
    "iproute2",
    "openssl",
    "ca-certificates",
    "curl",
)


def prepare_packages(system):
    if (
        system["id"] != "debian"
        or str(system["version"]) != "13"
    ):
        raise RuntimeError("Unsupported package platform")

    before = installed_packages(system)

    if before is None:
        raise RuntimeError("Package inventory unavailable")

    missing = sorted(
        set(REQUIRED_PACKAGES) - set(before)
    )

    if not missing:
        return {
            "status": "READY",
            "missing": [],
            "pins": [],
            "before": before,
        }

    plan = simulate_packages(
        system,
        list(REQUIRED_PACKAGES),
    )

    if plan.get("status") != "READY":
        raise RuntimeError("APT transaction blocked")

    packages = pinned_packages(plan["transaction"])

    if set(packages) & set(before):
        raise RuntimeError(
            "Existing package modification rejected"
        )

    if not set(missing).issubset(packages):
        raise RuntimeError(
            "Incomplete dependency transaction"
        )

    return {
        "status": "READY",
        "missing": missing,
        "pins": [
            f"{name}={version}"
            for name, version in sorted(packages.items())
        ],
        "before": before,
    }


def execute_packages(system, prepared):
    """Install approved additions while BIND remains masked."""

    import os
    from pathlib import Path

    from core.install_apt import (
        run,
        check_masks,
        check_dns_ports,
        apache_pid,
        POLICY,
    )

    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    if prepare_packages(system) != prepared:
        raise RuntimeError("Package transaction changed")

    pins = prepared["pins"]

    if not pins:
        return "ALREADY_INSTALLED"

    check_masks()
    check_dns_ports()

    if os.path.lexists(POLICY):
        raise RuntimeError("Existing policy-rc.d preserved")

    audit = run(
        "/usr/bin/dpkg", "--audit",
        capture=True,
    )

    if audit.stdout.strip() or audit.stderr.strip():
        raise RuntimeError("DPKG maintenance required")

    resolver = Path("/etc/resolv.conf").read_bytes()
    pid = apache_pid()

    before = prepared["before"]

    expected = dict(
        pin.split("=", 1) for pin in pins
    )

    common = [
        "/usr/bin/apt-get",
        "--no-remove",
        "--no-install-recommends",
    ]

    simulation = run(
        *common,
        "--simulate",
        "install",
        *pins,
        capture=True,
    )

    actual = pinned_packages(
        simulation.stdout.splitlines()
    )

    if actual != expected:
        raise RuntimeError("APT simulation changed")

    fd = os.open(
        POLICY,
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | os.O_CLOEXEC,
        0o700,
    )

    identity = os.fstat(fd)

    try:
        with os.fdopen(fd, "w") as stream:
            stream.write("#!/bin/sh\\nexit 101\\n")
            stream.flush()
            os.fsync(stream.fileno())

        run(
            *common,
            "--assume-yes",
            "install",
            *pins,
        )

    finally:
        if os.path.lexists(POLICY):
            current = POLICY.lstat()

            if (
                current.st_dev != identity.st_dev
                or current.st_ino != identity.st_ino
            ):
                raise RuntimeError(
                    "Service policy changed externally"
                )

            POLICY.unlink()

    after = installed_packages(system)

    if after is None:
        raise RuntimeError("Package inventory unavailable")

    if any(
        after.get(name) != version
        for name, version in before.items()
    ):
        raise RuntimeError("Existing package inventory changed")

    additions = {
        name: version
        for name, version in after.items()
        if name not in before
    }

    if additions != expected:
        raise RuntimeError("Unexpected package additions")

    check_masks()
    check_dns_ports()

    if Path("/etc/resolv.conf").read_bytes() != resolver:
        raise RuntimeError("System resolver changed")

    if apache_pid() != pid:
        raise RuntimeError("Apache PID changed")

    return "INSTALLED"
