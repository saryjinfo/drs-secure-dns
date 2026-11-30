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


def capture_service_state():
    """Capture service and Apache module state before installation."""

    state = {}

    for unit in (
        "named.service",
        "named-resolvconf.service",
        "apache2.service",
    ):
        output = run(
            "/usr/bin/systemctl",
            "show",
            unit,
            "-p", "LoadState",
            "-p", "ActiveState",
            "-p", "UnitFileState",
            "-p", "MainPID",
        )

        properties = dict(
            line.split("=", 1)
            for line in output.splitlines()
            if "=" in line
        )

        required = {
            "LoadState",
            "ActiveState",
            "UnitFileState",
            "MainPID",
        }

        if not required.issubset(properties):
            raise RuntimeError(
                "Incomplete service state: " + unit
            )

        state[unit] = properties

    return {
        "services": state,
        "apache_modules": sorted(apache_modules()),
    }


def persist_service_state(directory, state):
    """Persist original service state in a private journal."""

    import json
    import stat

    from core.production_transaction import atomic_write

    directory = Path(directory)
    info = directory.lstat()

    if not stat.S_ISDIR(info.st_mode):
        raise RuntimeError("Invalid journal directory")

    if info.st_uid != os.geteuid():
        raise RuntimeError("Unexpected journal owner")

    if stat.S_IMODE(info.st_mode) != 0o700:
        raise RuntimeError("Unsafe journal permissions")

    target = directory / "service-state.json"

    if os.path.lexists(target):
        raise RuntimeError("Service state already recorded")

    payload = {
        "schema_version": 1,
        "original": state,
    }

    atomic_write(
        target,
        json.dumps(
            payload,
            sort_keys=True,
            indent=2,
        ).encode("utf-8"),
        0o600,
        os.geteuid(),
        os.getegid(),
    )

    return target


def module_recovery_plan(original, expected, current):
    """Determine safe Apache module recovery operations."""

    original = set(original)
    expected = set(expected)
    current = set(current)

    permitted = {
        "proxy_module",
        "http2_module",
        "proxy_http2_module",
    }

    if not original.issubset(expected):
        raise RuntimeError("Original modules missing")

    additions = expected - original

    if not additions.issubset(permitted):
        raise RuntimeError("Unexpected module additions")

    if not original.issubset(current):
        raise RuntimeError("Original module state changed")

    if not current.issubset(expected):
        raise RuntimeError("External module changes detected")

    order = (
        ("proxy_http2_module", "proxy_http2"),
        ("http2_module", "http2"),
        ("proxy_module", "proxy"),
    )

    return [
        name for module, name in order
        if module in additions and module in current
    ]


def restore_apache_modules(original, expected):
    """Restore only explicitly recorded module additions."""

    current = apache_modules()

    operations = module_recovery_plan(
        original,
        expected,
        current,
    )

    for module in operations:
        run("/usr/sbin/a2dismod", module)

    if apache_modules() != set(original):
        raise RuntimeError("Apache module recovery incomplete")

    validate_apache()

    return "APACHE_MODULES_RESTORED"


def bind_recovery_plan(original, current):
    """Recovery plan for a fresh BIND installation."""

    if original["ActiveState"] != "inactive":
        raise RuntimeError(
            "Pre-existing BIND service must be preserved"
        )

    if original["LoadState"] != "not-found":
        raise RuntimeError(
            "Pre-existing BIND unit requires review"
        )

    if current["ActiveState"] not in (
        "active", "inactive", "failed"
    ):
        raise RuntimeError(
            "Unexpected BIND service state"
        )

    operations = []

    if current["ActiveState"] in ("active", "failed"):
        operations.append("stop")

    if current["UnitFileState"] == "enabled":
        operations.append("disable")
    elif current["UnitFileState"] not in (
        "", "disabled", "masked"
    ):
        raise RuntimeError(
            "Unexpected BIND unit configuration"
        )

    if current["UnitFileState"] != "masked":
        operations.append("mask")

    return operations



def capture_unit_state(unit):
    """Inspect one approved systemd unit independently."""

    permitted = {
        "named.service",
        "named-resolvconf.service",
        "apache2.service",
    }

    if unit not in permitted:
        raise RuntimeError("Unauthorized systemd unit")

    output = run(
        "/usr/bin/systemctl",
        "show",
        unit,
        "-p", "LoadState",
        "-p", "ActiveState",
        "-p", "UnitFileState",
        "-p", "MainPID",
    )

    properties = dict(
        line.split("=", 1)
        for line in output.splitlines()
        if "=" in line
    )

    required = {
        "LoadState",
        "ActiveState",
        "UnitFileState",
        "MainPID",
    }

    if not required.issubset(properties):
        raise RuntimeError("Incomplete systemd unit state")

    return properties


def recover_bind_service(original):
    """Stop and quarantine newly installed BIND."""

    current = capture_unit_state("named.service")

    operations = bind_recovery_plan(
        original, current
    )

    for operation in operations:
        run(
            "/usr/bin/systemctl",
            operation,
            "named.service",
        )

    current = capture_unit_state("named.service")

    if current["ActiveState"] != "inactive":
        raise RuntimeError("BIND is not inactive")

    if current["UnitFileState"] != "masked":
        raise RuntimeError("BIND safety mask missing")

    return "BIND_QUARANTINED"


def recover_bind_units(original):
    """Quarantine both DNS units from a fresh installation."""

    units = (
        "named.service",
        "named-resolvconf.service",
    )

    plans = {}

    # Validate both original and current states before mutation.
    for unit in units:
        plans[unit] = bind_recovery_plan(
            original[unit],
            capture_unit_state(unit),
        )

    for unit in units:
        for operation in plans[unit]:
            run(
                "/usr/bin/systemctl",
                operation,
                unit,
            )

    for unit in units:
        current = capture_unit_state(unit)

        if current["ActiveState"] != "inactive":
            raise RuntimeError("DNS unit remains active")

        if current["UnitFileState"] != "masked":
            raise RuntimeError("DNS unit mask missing")

        mask = Path("/etc/systemd/system") / unit

        if (
            not mask.is_symlink()
            or os.readlink(mask) != "/dev/null"
        ):
            raise RuntimeError("Invalid DNS safety mask")

    return "BOTH_BIND_UNITS_QUARANTINED"
