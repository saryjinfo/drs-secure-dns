import re

from core.packages_dnf import plan_dnf

from core.environment import (
    installed_packages,
    package_profile,
    run_readonly,
)


def simulate_packages(system, required):

    installed = installed_packages(system)

    if system["package_manager"] == "dnf":
        return plan_dnf(system, required, installed)

    if installed is None:
        return {
            "status": "BLOCKED",
            "reason": "Package inventory unavailable",
        }

    missing = sorted(set(required) - set(installed))

    if not missing:
        return {
            "status": "READY",
            "missing": [],
            "transaction": [],
        }

    if system["package_manager"] != "apt-get":
        return {
            "status": "BLOCKED",
            "reason": "Unsupported package manager",
            "missing": missing,
        }

    command = [
        "apt-get",
        "--simulate",
        "--no-remove",
        "--no-install-recommends",
        "install",
        *missing,
    ]

    result = run_readonly(*command)

    if result is None:
        return {
            "status": "BLOCKED",
            "reason": "APT simulation unavailable",
        }

    output = result.stdout + "\n" + result.stderr

    transaction = [
        line
        for line in output.splitlines()
        if line.startswith(("Inst ", "Conf ", "Remv ", "Purg "))
    ]

    blockers = []

    if result.returncode != 0:
        blockers.append("APT dependency resolution failed")

    for line in transaction:

        if line.startswith(("Remv ", "Purg ")):
            blockers.append("Package removal: " + line)

        if line.startswith("Inst "):
            if re.match(r"^Inst \S+ \[", line):
                blockers.append("Existing package upgrade: " + line)

    return {
        "status": "BLOCKED" if blockers else "READY",
        "missing": missing,
        "command": command,
        "transaction": transaction,
        "blockers": blockers,
        "diagnostics": output.strip(),
        "installation_authorized": False,
    }


def dependency_plan(system, certificate_mode="existing"):

    required = list(package_profile(system).values())

    if certificate_mode == "acme":
        required.append("certbot")

    return simulate_packages(system, required)
