"""Non-executing DNF package planning backend."""

import re


def plan_dnf(system, required, installed):
    """Plan dependencies without invoking DNF or authorizing installation."""

    base = {
        "backend": "dnf",
        "mode": "PLAN_ONLY",
        "installation_authorized": False,
        "transaction": [],
        "command_executed": False,
    }

    if (
        system.get("id") != "almalinux"
        or system.get("package_manager") != "dnf"
        or str(system.get("version", "")).split(".")[0]
        not in ("9", "10")
    ):
        return {
            **base,
            "status": "BLOCKED",
            "reason": "Unsupported DNF platform",
        }

    if installed is None:
        return {
            **base,
            "status": "BLOCKED",
            "reason": "RPM inventory unavailable",
        }

    if not isinstance(required, (list, tuple, set)):
        raise ValueError("Invalid package collection")

    if any(
        type(name) is not str
        or not re.fullmatch(
            r"[A-Za-z0-9][A-Za-z0-9+._-]*",
            name,
        )
        for name in required
    ):
        raise ValueError("Invalid RPM package name")

    missing = sorted(set(required) - set(installed))

    existing = {
        name: installed[name]
        for name in sorted(set(required) & set(installed))
    }

    report = {
        **base,
        "missing": missing,
        "existing_packages": existing,
        "existing_bind": any(
            name in installed
            for name in (
                "bind",
                "bind9.18",
                "bind9.20",
            )
        ),
    }

    if not missing:
        return {
            **report,
            "status": "READY",
            "action": "NONE",
            "command": [],
        }

    return {
        **report,
        "status": "BLOCKED",
        "action": "TRANSACTION_REVIEW_REQUIRED",
        "reason": "DNF dependency transaction not verified",
        "command": [
            "dnf",
            "--cacheonly",
            "--assumeno",
            "install",
            *missing,
        ],
    }
