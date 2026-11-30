"""Read-only namespace safety checks for runtime tests."""

import os
import re
from dataclasses import dataclass


@dataclass(frozen=True)
class NamespaceSnapshot:
    mount: str
    network: str
    pid: str


def valid_snapshot(snapshot):
    if type(snapshot) is not NamespaceSnapshot:
        return False

    values = (
        (snapshot.mount, "mnt"),
        (snapshot.network, "net"),
        (snapshot.pid, "pid"),
    )

    return all(
        type(value) is str
        and re.fullmatch(
            rf"{kind}:\[[1-9][0-9]*\]",
            value,
        ) is not None
        for value, kind in values
    )


def capture_namespaces():
    """Read the current process namespace identifiers."""

    snapshot = NamespaceSnapshot(
        mount=os.readlink("/proc/self/ns/mnt"),
        network=os.readlink("/proc/self/ns/net"),
        pid=os.readlink("/proc/self/ns/pid"),
    )

    if not valid_snapshot(snapshot):
        raise RuntimeError("Invalid namespace snapshot")

    return snapshot


def evaluate_namespace_gate(
    *,
    mode,
    baseline,
    current,
    effective_uid,
    confirmed=False,
    shared_network_confirmed=False,
):
    """Evaluate evidence without executing any commands."""

    result = {
        "mode": mode,
        "status": "BLOCKED",
        "reasons": [],
        "namespace_gate_passed": False,
        "runtime_authorized": False,
        "installation_authorized": False,
        "production_authorized": False,
        "command_executed": False,
    }

    reasons = result["reasons"]

    if type(mode) is not str or mode not in (
        "native", "proxy", "recursive",
    ):
        reasons.append("INVALID_MODE")

    if type(effective_uid) is not int or effective_uid != 0:
        reasons.append("ROOT_REQUIRED")

    if confirmed is not True:
        reasons.append("EXPLICIT_CONFIRMATION_REQUIRED")

    if not valid_snapshot(baseline):
        reasons.append("INVALID_BASELINE")

    if not valid_snapshot(current):
        reasons.append("INVALID_CURRENT_NAMESPACE")

    if valid_snapshot(baseline) and valid_snapshot(current):

        if baseline.mount == current.mount:
            reasons.append("MOUNT_NAMESPACE_NOT_ISOLATED")

        if baseline.pid == current.pid:
            reasons.append("PID_NAMESPACE_NOT_ISOLATED")

        if mode in ("native", "proxy"):
            if baseline.network == current.network:
                reasons.append(
                    "NETWORK_NAMESPACE_NOT_ISOLATED"
                )

        elif mode == "recursive":
            if shared_network_confirmed is not True:
                reasons.append(
                    "SHARED_NETWORK_CONFIRMATION_REQUIRED"
                )

            if baseline.network != current.network:
                reasons.append(
                    "UNEXPECTED_NETWORK_NAMESPACE"
                )

    if not reasons:
        result["status"] = "PASS"
        result["namespace_gate_passed"] = True

    return result


def inspect_namespace_gate(
    *,
    mode,
    baseline,
    confirmed=False,
    shared_network_confirmed=False,
):
    """Evaluate live process evidence."""

    try:
        current = capture_namespaces()
    except (OSError, RuntimeError):
        current = None

    return evaluate_namespace_gate(
        mode=mode,
        baseline=baseline,
        current=current,
        effective_uid=os.geteuid(),
        confirmed=confirmed,
        shared_network_confirmed=shared_network_confirmed,
    )
