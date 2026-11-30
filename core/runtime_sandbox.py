"""Sandbox preparation inside a dedicated child namespace.

Not a standalone launcher.
Never authorizes production installation.
"""

import json
import os
import subprocess

from pathlib import Path

from core.platform_profile import ALMALINUX, DEBIAN
from core.runtime_config import runtime_configuration

from core.runtime_safety import (
    inspect_namespace_gate,
)

from core.runtime_filesystem import (
    parse_mountinfo,
    required_mounts,
    open_directory,
    descriptor_identity,
    inspect_filesystem_gate,
)


ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin",
    "LC_ALL": "C",
}

MOUNT = "/usr/bin/mount"
IP = "/usr/sbin/ip"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run_command(*args):
    return subprocess.check_output(
        args,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=15,
        env=ENVIRONMENT,
    )


def mount_specification(profile):
    """Fixed mount targets. No caller-supplied paths."""

    if profile is ALMALINUX:
        targets = (
            ("/run", "64M"),
        )

    elif profile is DEBIAN:
        targets = (
            ("/run", "64M"),
            ("/etc/bind", "16M"),
            ("/var/cache/bind", "64M"),
            ("/var/lib/bind", "32M"),
        )

    else:
        raise ValueError("Unsupported sandbox profile")

    require(
        {target for target, _ in targets}
        == set(required_mounts(profile)),
        "FILESYSTEM_PROFILE_MISMATCH",
    )

    return targets


def verify_private_propagation():
    entries = parse_mountinfo(
        Path("/proc/self/mountinfo").read_text(
            encoding="utf-8"
        )
    )

    require(
        not any(
            field.startswith((
                "shared:",
                "master:",
                "propagate_from:",
            ))
            for entry in entries
            for field in entry.optional
        ),
        "NONPRIVATE_MOUNT_PROPAGATION",
    )


def verify_namespace(
    *,
    mode,
    baseline,
    confirmed,
    shared_network_confirmed,
):
    gate = inspect_namespace_gate(
        mode=mode,
        baseline=baseline,
        confirmed=confirmed,
        shared_network_confirmed=(
            shared_network_confirmed
        ),
    )

    require(
        gate.get("namespace_gate_passed") is True,
        f"NAMESPACE_GATE_BLOCKED: {gate}",
    )

    require(
        gate.get("production_authorized") is False,
        "INVALID_PRODUCTION_AUTHORIZATION",
    )

    return gate


def mount_fresh_tmpfs(target, size):
    """Internal operation after namespace verification."""

    old_fd = open_directory(target)

    try:
        old = descriptor_identity(old_fd)

        run_command(
            MOUNT,
            "-t", "tmpfs",
            "-o",
            (
                f"size={size},mode=0755,"
                "nosuid,nodev,noexec"
            ),
            "tmpfs",
            target,
        )

        new_fd = open_directory(target)

        try:
            new = descriptor_identity(new_fd)

            require(
                old.mount_id != new.mount_id,
                "MOUNT_ID_NOT_CHANGED",
            )

            require(
                old.device != new.device,
                "FILESYSTEM_NOT_CHANGED",
            )

            require(
                not os.listdir(new_fd),
                "TMPFS_NOT_EMPTY",
            )

        finally:
            os.close(new_fd)

    finally:
        os.close(old_fd)


def verify_isolated_network():
    links = json.loads(
        run_command(IP, "-j", "link", "show")
    )

    require(
        isinstance(links, list)
        and len(links) == 1
        and links[0].get("ifname") == "lo",
        "UNEXPECTED_NETWORK_INTERFACES",
    )

    require(
        not run_command(
            IP, "-4", "route", "show", "default"
        ).strip(),
        "IPV4_DEFAULT_ROUTE_PRESENT",
    )

    require(
        not run_command(
            IP, "-6", "route", "show", "default"
        ).strip(),
        "IPV6_DEFAULT_ROUTE_PRESENT",
    )


def prepare_sandbox(
    *,
    profile,
    mode,
    baseline,
    confirmed=False,
    shared_network_confirmed=False,
):
    """Prepare a dedicated sandbox child.

    The caller must terminate the child namespace on
    success or failure. Never call on the live host.
    """

    config = runtime_configuration(
        profile=profile,
        mode=mode,
    )

    require(os.geteuid() == 0, "ROOT_REQUIRED")

    require(
        confirmed is True,
        "EXPLICIT_CONFIRMATION_REQUIRED",
    )

    require(
        shared_network_confirmed
        is config["recursive"],
        "SHARED_NETWORK_POLICY_MISMATCH",
    )

    verify_namespace(
        mode=mode,
        baseline=baseline,
        confirmed=confirmed,
        shared_network_confirmed=(
            shared_network_confirmed
        ),
    )

    verify_private_propagation()

    targets = mount_specification(profile)

    # All required mountpoints must exist before mounting.
    # Never create missing mountpoints on the host.
    for target, _ in targets:
        fd = open_directory(target)
        os.close(fd)

    if not config["recursive"]:
        verify_isolated_network()

    for target, size in targets:
        verify_namespace(
            mode=mode,
            baseline=baseline,
            confirmed=confirmed,
            shared_network_confirmed=(
                shared_network_confirmed
            ),
        )

        verify_private_propagation()

        mount_fresh_tmpfs(target, size)

    gate = inspect_filesystem_gate(
        profile=profile
    )

    require(
        gate.get("filesystem_gate_passed") is True,
        f"FILESYSTEM_GATE_BLOCKED: {gate}",
    )

    require(
        gate.get("production_authorized") is False,
        "INVALID_PRODUCTION_AUTHORIZATION",
    )

    if not config["recursive"]:
        verify_isolated_network()

        run_command(
            IP, "link", "set", "lo", "up"
        )

        verify_isolated_network()

    # Recursive mode deliberately performs no ip mutations.

    verify_namespace(
        mode=mode,
        baseline=baseline,
        confirmed=confirmed,
        shared_network_confirmed=(
            shared_network_confirmed
        ),
    )

    return {
        "status": "PREPARED",
        "mode": mode,
        "family": profile.family,
        "namespace_gate_passed": True,
        "filesystem_gate_passed": True,
        "network_isolated": not config["recursive"],
        "shared_network": config["recursive"],
        "verified_mounts": gate["verified_mounts"],
        "services_started": False,
        "runtime_authorized": False,
        "installation_authorized": False,
        "production_authorized": False,
    }
