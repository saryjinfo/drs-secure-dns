import os
import shutil
import subprocess
from pathlib import Path


SEARCH_PATH = "/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin"


def executable(name):
    return shutil.which(name, path=SEARCH_PATH)


def run_readonly(*args):
    binary = executable(args[0])

    if not binary:
        return None

    try:
        return subprocess.run(
            [binary, *args[1:]],
            capture_output=True,
            text=True,
            timeout=15,
            env={
                **os.environ,
                "LC_ALL": "C",
                "PATH": SEARCH_PATH,
            },
        )
    except (OSError, subprocess.TimeoutExpired):
        return None


def package_profile(system):
    distro = system["id"]
    major = system["version"].split(".")[0]

    if distro == "almalinux" and major == "9":
        bind = "bind9.18"
        utils = "bind9.18-utils"
        network = "iproute"

    elif distro == "almalinux" and major == "10":
        bind = "bind"
        utils = "bind-utils"
        network = "iproute"

    elif distro in ("debian", "kali"):
        bind = "bind9"
        utils = "bind9-dnsutils"
        network = "iproute2"

    else:
        raise RuntimeError("Unsupported package profile")

    return {
        "DNS Engine": bind,
        "DNS Utilities": utils,
        "Network Tools": network,
        "TLS Engine": "openssl",
        "CA Trust": "ca-certificates",
    }


def installed_packages(system):
    packages = {}

    if system["package_manager"] == "apt-get":
        result = run_readonly(
            "dpkg-query", "-W",
            "-f=${Package}\t${Status}\t${Version}\n",
        )

        if result is None or result.returncode != 0:
            return None

        for line in result.stdout.splitlines():
            fields = line.split("\t")

            if len(fields) == 3:
                name, status, version = fields

                if status == "install ok installed":
                    packages[name] = version

    else:
        result = run_readonly(
            "rpm", "-qa",
            "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n",
        )

        if result is None or result.returncode != 0:
            return None

        for line in result.stdout.splitlines():
            fields = line.split("\t")

            if len(fields) == 2:
                packages[fields[0]] = fields[1]

    return packages


def detect_listeners():
    result = run_readonly("ss", "-H", "-lntu")

    if result is None or result.returncode != 0:
        return None

    listeners = []

    for line in result.stdout.splitlines():
        fields = line.split()

        if len(fields) < 5:
            continue

        endpoint = fields[4]
        port = endpoint.rsplit(":", 1)[-1]

        if port in ("53", "80", "443", "853", "18080"):
            listeners.append({
                "protocol": fields[0],
                "endpoint": endpoint,
                "port": int(port),
            })

    return listeners


def detect_services():
    units = (
        "named.service",
        "bind9.service",
        "apache2.service",
        "httpd.service",
        "nginx.service",
        "docker.service",
        "nftables.service",
        "firewalld.service",
        "systemd-resolved.service",
        "dnscrypt-proxy.service",
        "unbound.service",
        "drs-doh.service",
    )

    services = {}

    for unit in units:
        result = run_readonly(
            "systemctl", "show", unit,
            "--property=LoadState,ActiveState",
        )

        if result is None:
            continue

        properties = dict(
            line.split("=", 1)
            for line in result.stdout.splitlines()
            if "=" in line
        )

        if properties.get("LoadState") == "loaded":
            services[unit] = properties.get(
                "ActiveState", "unknown"
            )

    return services


def report_environment(system):
    print("\n=== REQUIRED DEPENDENCIES ===")

    profile = package_profile(system)
    packages = installed_packages(system)

    for role, name in profile.items():
        if packages is None:
            status = "UNKNOWN"
        elif name in packages:
            status = "INSTALLED " + packages[name]
        else:
            status = "NOT INSTALLED"

        print(f"{role:20} {name:22} {status}")

    print("\n=== AVAILABLE TOOLS ===")

    for name in (
        "named",
        "named-checkconf",
        "rndc",
        "dig",
        "openssl",
        "certbot",
        "apache2",
        "httpd",
        "nginx",
        "nft",
        "firewall-cmd",
        "getenforce",
        "aa-status",
        "systemctl",
    ):
        print(
            f"{name:20}: "
            f"{executable(name) or 'NOT FOUND'}"
        )

    print("\n=== BIND BUILD INFORMATION ===")

    result = run_readonly("named", "-V")

    if result and result.returncode == 0:
        print(result.stdout.strip() or result.stderr.strip())
    else:
        print("BIND version/build not available")

    print("\n=== EXISTING SERVICES ===")

    services = detect_services()

    for name, state in services.items():
        print(f"{name:32}: {state}")

    if not services:
        print("No matching services detected or visible")

    print("\n=== EXISTING LISTENERS ===")

    listeners = detect_listeners()

    if listeners is None:
        print("LISTENER DETECTION: UNKNOWN")

    elif not listeners:
        print("No relevant listeners detected")

    else:
        for item in listeners:
            print(
                f"{item['protocol']:5} "
                f"{item['endpoint']}"
            )

    print("\n=== TLS / SNI PREFLIGHT ===")

    if listeners is None:
        print("HTTPS PORT STATUS: UNKNOWN")

    elif any(
        item["port"] == 443
        and item["protocol"] == "tcp"
        for item in listeners
    ):
        print("HTTPS PORT 443: OCCUPIED")
        print("SNI / EXISTING HTTPS REVIEW REQUIRED")
        print("DIRECT BIND DOH: NOT YET APPROVED")

    else:
        print("HTTPS PORT 443: NO LISTENER DETECTED")
        print("NATIVE BIND DOH: POSSIBLE CANDIDATE")

    print("\n=== SECURITY FRAMEWORKS ===")

    result = run_readonly("getenforce")

    if result and result.returncode == 0:
        print("SELinux:", result.stdout.strip())
    else:
        print("SELinux: NOT DETERMINED")

    try:
        apparmor = Path(
            "/sys/module/apparmor/parameters/enabled"
        ).read_text().strip()

        print("AppArmor enabled:", apparmor)
    except OSError:
        print("AppArmor: NOT DETERMINED")

    print("\nENVIRONMENT PREFLIGHT: COMPLETE")
    print("NO PACKAGES INSTALLED")
    print("NO SERVICES MODIFIED")
