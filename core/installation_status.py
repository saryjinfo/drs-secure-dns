"""Read-only installation status."""

import shutil
import subprocess


def execute(args):
    try:
        result = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=10,
        )
        return result.returncode, result.stdout.strip()
    except (OSError, subprocess.TimeoutExpired):
        return 1, ""


def service_state(name):
    rc, output = execute([
        "systemctl", "is-active", name
    ])

    return output or "unknown"


def show_status():
    print("=== DRS SECURE DNS STATUS ===")

    if not shutil.which("systemctl"):
        print("SYSTEMD: UNAVAILABLE")
        return 2

    if not shutil.which("ss"):
        print("SOCKET INSPECTION: UNAVAILABLE")
        return 2

    named = service_state("named.service")
    apache = service_state("apache2.service")
    httpd = service_state("httpd.service")

    print("BIND:", named)
    print("Apache Debian:", apache)
    print("Apache RPM:", httpd)

    rc, output = execute(["ss", "-H", "-lntu"])

    if rc != 0:
        print("SOCKET INSPECTION: FAILED")
        return 2

    ports = (53, 443, 853, 18080)
    listeners = {port: set() for port in ports}

    for line in output.splitlines():
        fields = line.split()

        if len(fields) < 5:
            continue

        address = fields[4]
        _, sep, port = address.rpartition(":")

        if sep and port.isdigit():
            number = int(port)

            if number in listeners:
                listeners[number].add(
                    f"{fields[0]} {address}"
                )

    for port in ports:
        print(f"\nPORT {port}:")

        for listener in sorted(listeners[port]):
            print(" ", listener)

        if not listeners[port]:
            print("  NOT LISTENING")

    print("\n=== INSTALLATION STATE ===")

    if named == "active":
        print("EXISTING DNS SERVICE DETECTED")
        print("OWNERSHIP: NOT YET VERIFIED")
    elif named in ("inactive", "failed"):
        print("NO ACTIVE BIND SERVICE")
    else:
        print("BIND STATE: UNKNOWN")

    print("FUNCTIONAL VERIFICATION: NOT PERFORMED")
    print("NO SYSTEM CHANGES")

    return 0
