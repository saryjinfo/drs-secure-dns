"""Debian production service operations."""

import os
import subprocess

from pathlib import Path


ENV = {
    "PATH": "/usr/sbin:/usr/bin:/sbin:/bin",
    "LC_ALL": "C",
}


def run(*args, timeout=60):
    if os.geteuid() != 0:
        raise RuntimeError("Root required")

    return subprocess.run(
        args,
        check=True,
        text=True,
        capture_output=True,
        timeout=timeout,
        env=ENV,
    ).stdout.strip()


def mask_bind():
    units = (
        "named.service",
        "named-resolvconf.service",
    )

    for unit in units:
        path = Path("/etc/systemd/system") / unit

        if os.path.lexists(path):
            raise RuntimeError(
                "Existing service override requires review"
            )

    run(
        "/usr/bin/systemctl",
        "mask",
        *units,
    )

    for unit in units:
        path = Path("/etc/systemd/system") / unit

        if not path.is_symlink():
            raise RuntimeError("Service mask missing")

        if os.readlink(path) != "/dev/null":
            raise RuntimeError("Invalid service mask")


def validate_bind():
    run("/usr/bin/named-checkconf")

    print("BIND CONFIGURATION: VALIDATED")


def apache_modules():
    output = run("/usr/sbin/apache2ctl", "-M")

    return {
        line.split()[0]
        for line in output.splitlines()
        if "_module " in line
    }


def enable_proxy():
    before = apache_modules()

    run(
        "/usr/sbin/a2enmod",
        "proxy_http2",
    )

    after = apache_modules()

    required = {
        "proxy_module",
        "http2_module",
        "proxy_http2_module",
    }

    if not required.issubset(after):
        raise RuntimeError(
            "Required Apache modules missing"
        )

    return sorted(after - before)


def validate_apache():
    run("/usr/sbin/apache2ctl", "-t")

    print("APACHE CONFIGURATION: VALIDATED")


def start_bind():
    validate_bind()

    resolver_mask = Path(
        "/etc/systemd/system/"
        "named-resolvconf.service"
    )

    if (
        not resolver_mask.is_symlink()
        or os.readlink(resolver_mask) != "/dev/null"
    ):
        raise RuntimeError("Resolver safety mask missing")

    run(
        "/usr/bin/systemctl",
        "unmask",
        "named.service",
    )

    run(
        "/usr/bin/systemctl",
        "start",
        "named.service",
    )

    run(
        "/usr/bin/systemctl",
        "is-active",
        "--quiet",
        "named.service",
    )

    print("BIND SERVICE: ACTIVE")


def reload_apache():
    validate_apache()

    run(
        "/usr/bin/systemctl",
        "reload",
        "apache2.service",
    )

    run(
        "/usr/bin/systemctl",
        "is-active",
        "--quiet",
        "apache2.service",
    )

    print("APACHE SERVICE: ACTIVE")
