import ipaddress
import json
import platform
import shlex
import shutil
import subprocess
from pathlib import Path


def detect_os():
    release = {}

    for line in Path("/etc/os-release").read_text().splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue

        key, value = line.split("=", 1)
        release[key] = " ".join(shlex.split(value))

    distro = release.get("ID", "unknown")

    managers = {
        "almalinux": "dnf",
        "debian": "apt-get",
        "kali": "apt-get",
    }

    manager = managers.get(distro)

    return {
        "name": release.get("PRETTY_NAME", distro),
        "id": distro,
        "version": release.get("VERSION_ID", "rolling/unknown"),
        "architecture": platform.machine(),
        "kernel": platform.release(),
        "package_manager": manager,
        "package_manager_available": bool(
            manager and shutil.which(manager)
        ),
    }


def ip_json(*args):
    result = subprocess.run(
        ["ip", "-j", *args],
        capture_output=True,
        text=True,
        check=True,
        timeout=10,
    )

    return json.loads(result.stdout)


def detect_network():
    addresses = []

    for interface in ip_json("address", "show"):
        if not isinstance(interface, dict):
            continue

        if not interface.get("ifname"):
            continue

        for item in interface.get("addr_info", []):
            if not isinstance(item, dict):
                continue

            if item.get("scope") != "global":
                continue

            if not item.get("local"):
                continue

            if "prefixlen" not in item:
                continue

            try:
                address = ipaddress.ip_address(item["local"])
            except (ValueError, TypeError):
                continue

            addresses.append({
                "interface": interface["ifname"],
                "family": "IPv{}".format(address.version),
                "address": str(address),
                "prefix": item["prefixlen"],
                "global": address.is_global,
            })

    ipv4_routes = ip_json("-4", "route", "show", "default")

    ipv6_routes = [
        route
        for route in ip_json("-6", "route", "show")
        if route.get("dst") in ("default", "2000::/3")
    ]

    return {
        "addresses": addresses,
        "ipv4_routes": ipv4_routes,
        "ipv6_routes": ipv6_routes,
    }
