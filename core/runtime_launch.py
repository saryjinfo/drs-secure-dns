"""Controlled AlmaLinux native/proxy sandbox launcher.

Never installs or activates production services.
Recursive execution requires shared network confirmation.
"""

import argparse
import hashlib
import json
import os
import socket
import ssl
import stat
import subprocess
import sys

from contextlib import ExitStack
from pathlib import Path

from core.platform_profile import ALMALINUX, DEBIAN
from core.runtime_services import service_layout
from core.runtime_config import runtime_configuration
from core.runtime_safety import (
    NamespaceSnapshot,
    capture_namespaces,
)
from core.runtime_sandbox import prepare_sandbox
from core.runtime_services import (
    WORK,
    WEB_MARKER,
    prepare_services,
    managed_service,
    wait_ready,
    verify_context,
)
from core.runtime_execution import verification_cases
from core.runtime_dns import (
    build_query,
    verify_local_answer,
    verify_dnssec_answer,
)
from core.runtime_transport import (
    dot_query,
    doh_query,
    tls_context,
)


REPOSITORY = Path("/opt/drs-secure-dns")

MODES = ("native", "proxy", "recursive")

ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin",
    "LC_ALL": "C",
}

TIMEOUT = 240


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def run(*args, timeout=15):
    return subprocess.check_output(
        args,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        env=ENVIRONMENT,
    )


def emit(event, **fields):
    print(
        json.dumps({"event": event, **fields}),
        flush=True,
    )


def verify_network_confirmation(mode, confirmed):
    require(mode in MODES, "UNSUPPORTED_MODE")

    require(
        type(confirmed) is bool,
        "INVALID_NETWORK_CONFIRMATION",
    )

    require(
        confirmed == (mode == "recursive"),
        "SHARED_NETWORK_CONFIRMATION_MISMATCH",
    )


def runtime_platform(release=None):
    """Recognize only supported runtime distributions."""

    if release is None:
        release = Path("/etc/os-release").read_text()

    values = {}

    for line in release.splitlines():
        if "=" not in line or line.startswith("#"):
            continue

        key, value = line.split("=", 1)

        if key in ("ID", "VERSION_ID"):
            require(
                key not in values,
                "DUPLICATE_OS_RELEASE_FIELD",
            )

            values[key] = value.strip().strip(
                chr(34) + chr(39)
            )

    distro = values.get("ID")
    version = values.get("VERSION_ID", "")
    major = version.split(".")[0]

    if distro == "almalinux" and major in ("9", "10"):
        return ALMALINUX

    if distro == "debian" and major in ("12", "13"):
        return DEBIAN

    raise RuntimeError("UNSUPPORTED_RUNTIME_PLATFORM")


def socket_command(profile):
    if profile is ALMALINUX:
        return "/usr/sbin/ss"

    if profile is DEBIAN:
        return "/usr/bin/ss"

    raise RuntimeError("UNSUPPORTED_PLATFORM")


def verify_host():
    require(os.geteuid() == 0, "ROOT_REQUIRED")
    require(os.getpid() != 1, "HOST_PROCESS_REQUIRED")

    profile = runtime_platform()

    require(
        Path(__file__).resolve().parent.parent
        == REPOSITORY,
        "TRUSTED_REPOSITORY_REQUIRED",
    )

    paths = [
        Path("/root"),
        REPOSITORY,
        REPOSITORY / "core",
        *(REPOSITORY / "core").rglob("*"),
    ]

    for path in paths:
        info = path.lstat()

        require(
            stat.S_ISDIR(info.st_mode)
            or stat.S_ISREG(info.st_mode),
            f"UNSAFE_SOURCE_TYPE: {path}",
        )

        require(
            info.st_uid == 0
            and not info.st_mode & 0o022,
            f"UNSAFE_SOURCE_PERMISSIONS: {path}",
        )

    return profile


def production_snapshot(*, profile=ALMALINUX):
    services = {}

    require(
        profile is ALMALINUX or profile is DEBIAN,
        "UNSUPPORTED_PLATFORM",
    )

    active_services = (
        ("named.service", "httpd.service")
        if profile is ALMALINUX
        else ("apache2.service",)
    )

    for service in active_services:
        active = run(
            "/usr/bin/systemctl",
            "is-active", service,
        ).strip()

        require(
            active == "active",
            f"PRODUCTION_SERVICE_INACTIVE: {service}",
        )

        pid = run(
            "/usr/bin/systemctl",
            "show", service,
            "-p", "MainPID", "--value",
        ).strip()

        require(
            pid.isdigit() and int(pid) > 0,
            f"INVALID_PRODUCTION_PID: {service}",
        )

        services[service] = pid

    if profile is DEBIAN:
        for service in (
            "named.service",
            "named-resolvconf.service",
        ):
            state = {}

            for field in (
                "ActiveState",
                "SubState",
                "UnitFileState",
                "MainPID",
            ):
                state[field] = run(
                    "/usr/bin/systemctl",
                    "show", service,
                    "-p", field, "--value",
                ).strip()

            require(
                state == {
                    "ActiveState": "inactive",
                    "SubState": "dead",
                    "UnitFileState": "masked",
                    "MainPID": "0",
                },
                f"DEBIAN_BIND_NOT_MASKED: {service}",
            )

            services[service] = state

    mounts = (
        ("/run",)
        if profile is ALMALINUX
        else (
            "/run",
            "/etc/bind",
            "/var/cache/bind",
            "/var/lib/bind",
        )
    )

    identities = {}

    for directory in mounts:
        info = Path(directory).stat()

        identities[directory] = (
            info.st_dev,
            info.st_ino,
            info.st_uid,
            info.st_gid,
            stat.S_IMODE(info.st_mode),
        )

    info = Path("/run").stat()

    return {
        "namespaces": capture_namespaces(),
        "run_identity": (info.st_dev, info.st_ino),
        "resolver_sha256": hashlib.sha256(
            Path("/etc/resolv.conf").read_bytes()
        ).hexdigest(),
        "services": services,
        "platform": profile.family,
        "mount_identities": identities,
    }


def resource_preflight(mode, *, profile=ALMALINUX):
    require(mode in MODES, "UNSUPPORTED_MODE")

    memory = {}

    for line in Path("/proc/meminfo").read_text().splitlines():
        key, value = line.split(":", 1)
        memory[key] = value.strip()

    available = int(
        memory["MemAvailable"].split()[0]
    )

    minimum = (
        1572864 if mode in ("proxy", "recursive")
        else 1048576
    )

    require(
        available >= minimum,
        "INSUFFICIENT_AVAILABLE_MEMORY",
    )

    layout = service_layout(profile)

    commands = [
        "/usr/bin/unshare",
        "/usr/bin/timeout",
        "/usr/bin/mount",
        "/usr/bin/python3",
        "/usr/bin/openssl",
        "/usr/bin/curl",
        "/usr/bin/dig",
        "/usr/sbin/ip",
        socket_command(profile),
        "/usr/sbin/named",
        layout["named_checkconf"],
    ]

    if mode in ("proxy", "recursive"):
        commands.append(layout["apache_binary"])

    for command in commands:
        require(
            os.access(command, os.X_OK),
            f"MISSING_COMMAND: {command}",
        )

    features = run("/usr/bin/curl", "--version")

    require(
        "HTTP2" in features.split(),
        "CURL_HTTP2_REQUIRED",
    )


def expected_listeners(mode):
    require(mode in MODES, "UNSUPPORTED_MODE")

    config = runtime_configuration(
        profile=ALMALINUX,
        mode=mode,
    )

    ports = config["ports"]
    result = set()

    for address in ("127.0.0.1", "[::1]"):
        for protocol in ("udp", "tcp"):
            result.add(
                (protocol, address, ports.dns)
            )

        result.add(
            ("tcp", address, ports.dot)
        )

        if mode == "native":
            result.add(
                ("tcp", address, ports.doh)
            )

    if mode in ("proxy", "recursive"):
        result.add(
            ("tcp", "127.0.0.1", ports.doh)
        )

        result.add(
            ("tcp", "127.0.0.1", ports.backend)
        )

    return result


def parse_listeners(output):
    result = set()

    for line in output.splitlines():
        fields = line.split()

        require(
            len(fields) >= 5,
            "INVALID_LISTENER_OUTPUT",
        )

        address, port = fields[4].rsplit(":", 1)

        result.add(
            (fields[0], address, int(port))
        )

    return result



def recursive_ports():
    config = runtime_configuration(
        profile=ALMALINUX,
        mode="recursive",
    )

    ports = config["ports"]

    result = frozenset({
        ports.dns,
        ports.dot,
        ports.doh,
        ports.backend,
    })

    require(
        result == frozenset({
            15353, 15853, 15443, 18081,
        }),
        "UNEXPECTED_RECURSIVE_PORTS",
    )

    return result


def recursive_port_conflicts(output):
    """Inspect local TCP/UDP endpoints on reserved ports."""

    reserved = recursive_ports()
    conflicts = set()

    for line in output.splitlines():
        fields = line.split()

        require(
            len(fields) >= 5,
            "INVALID_SOCKET_OUTPUT",
        )

        protocol = fields[0]

        require(
            protocol in ("tcp", "udp"),
            "INVALID_SOCKET_PROTOCOL",
        )

        address, separator, port = (
            fields[4].rpartition(":")
        )

        require(
            bool(address) and separator == ":",
            "INVALID_SOCKET_ADDRESS",
        )

        require(
            port.isascii() and port.isdigit(),
            "INVALID_SOCKET_PORT",
        )

        number = int(port)

        require(
            0 <= number <= 65535,
            "INVALID_SOCKET_PORT_RANGE",
        )

        if number in reserved:
            conflicts.add(
                (protocol, address, number)
            )

    return conflicts


def verify_recursive_ports_free(*, profile=ALMALINUX):
    """Read-only preflight. Does not reserve sockets."""

    output = run(
        socket_command(profile),
        "-H", "-antu",
    )

    conflicts = recursive_port_conflicts(output)

    require(
        not conflicts,
        f"RECURSIVE_PORT_CONFLICT: {sorted(conflicts)}",
    )

    return True


def verify_listeners(mode, *, profile=ALMALINUX):
    actual = parse_listeners(
        run(socket_command(profile), "-H", "-lntu")
    )

    if mode == "recursive":
        actual = {
            entry for entry in actual
            if entry[2] in recursive_ports()
        }

    expected = expected_listeners(mode)

    require(
        actual == expected,
        f"LISTENER_MISMATCH: {actual ^ expected}",
    )


def verify_listener_cleanup(mode, *, profile=ALMALINUX):
    actual = parse_listeners(
        run(socket_command(profile), "-H", "-lntu")
    )

    if mode == "recursive":
        actual = {
            entry for entry in actual
            if entry[2] in recursive_ports()
        }

    require(
        not actual,
        f"LISTENERS_REMAIN_AFTER_CLEANUP: {actual}",
    )

    return True


def execute_cases(
    mode, baseline, cafile, *, profile=ALMALINUX,
):
    verify_context(
        mode=mode,
        baseline=baseline,
        profile=profile,
    )

    results = []

    for case in verification_cases(
        profile=profile,
        mode=mode,
    ):
        query = build_query(
            case.name,
            case.qtype,
            recursive=case.recursive,
            dnssec=case.dnssec,
            checking_disabled=case.checking_disabled,
        )

        if case.transport == "dot":
            result = dot_query(
                query,
                address=case.address,
                port=case.port,
                cafile=cafile,
            )

        elif case.transport in ("doh", "h2c"):
            backend = case.transport == "h2c"

            result = doh_query(
                query,
                address=case.address,
                port=case.port,
                method=case.method,
                cafile=None if backend else cafile,
                backend=backend,
            )

        else:
            raise RuntimeError(
                "UNSUPPORTED_TRANSPORT"
            )

        if mode == "recursive":
            verify_dnssec_answer(
                query,
                result.response,
                case.expected,
            )
        else:
            verify_local_answer(
                query,
                result.response,
                case.expected,
            )

        results.append(case.label)

        emit(
            "TRANSPORT_PASS",
            test=case.label,
            tls_version=result.tls_version,
            http_version=result.http_version,
        )

    return results


def verify_sni(cafile, fingerprints, *, port=443):
    passed = []

    for hostname, kind in (
        ("dns.sandbox.test", "dns"),
        ("web.sandbox.test", "web"),
    ):
        context = tls_context(cafile)
        context.set_alpn_protocols(["h2"])

        with socket.create_connection(
            ("127.0.0.1", port),
            timeout=5,
        ) as raw:

            with context.wrap_socket(
                raw,
                server_hostname=hostname,
            ) as tls:

                actual = hashlib.sha256(
                    tls.getpeercert(binary_form=True)
                ).hexdigest()

                require(
                    actual == fingerprints[kind],
                    f"SNI_CERTIFICATE_MISMATCH: {hostname}",
                )

                require(
                    tls.selected_alpn_protocol() == "h2",
                    "HTTP2_ALPN_REQUIRED",
                )

        passed.append(f"SNI {hostname}")

    return passed


def curl_https(hostname, cafile, path="/", extra=(), *, port=443):
    require(
        hostname in (
            "dns.sandbox.test",
            "web.sandbox.test",
        ),
        "UNSUPPORTED_HTTPS_HOSTNAME",
    )

    return run(
        "/usr/bin/curl",
        "-q",
        "--silent",
        "--show-error",
        "--noproxy", "*",
        "--http2",
        "--proto", "=https",
        "--tlsv1.2",
        "--tls-max", "1.3",
        "--connect-timeout", "5",
        "--max-time", "10",
        "--max-filesize", "65535",
        "--cacert", cafile,
        "--resolve",
        f"{hostname}:{port}:127.0.0.1",
        "--write-out", "\n%{http_code}|%{http_version}",
        *extra,
        f"https://{hostname}:{port}{path}",
        timeout=15,
    )


def verify_proxy_security(cafile, fingerprints, *, port=443):
    passed = verify_sni(
        cafile, fingerprints, port=port
    )

    response = curl_https(
        "web.sandbox.test",
        cafile,
        port=port,
    )

    require(
        response == WEB_MARKER + "\n\n200|2",
        "WEB_VHOST_RESPONSE_MISMATCH",
    )

    passed.append("Web virtual host")

    response = curl_https(
        "dns.sandbox.test",
        cafile,
        port=port,
    )

    require(
        response.endswith("\n403|2"),
        "DNS_ROOT_ENDPOINT_NOT_BLOCKED",
    )

    passed.append("DNS root endpoint denied")

    for headers in (
        (),
        ("--header", "X-Forwarded-For: 127.0.0.1"),
        ("--header", "X-Real-IP: 127.0.0.1"),
    ):
        response = curl_https(
            "dns.sandbox.test",
            cafile,
            path="/dns-query",
            port=port,
            extra=(
                "--interface", "127.0.0.2",
                *headers,
            ),
        )

        require(
            response.endswith("\n403|2"),
            "UNAUTHORIZED_CLIENT_NOT_BLOCKED",
        )

        passed.append(
            "ACL " + (
                headers[-1] if headers else "direct"
            )
        )

    return passed


def verify_wrong_hostname(mode, cafile):
    port = runtime_configuration(
        profile=ALMALINUX,
        mode=mode,
    )["ports"].dot

    context = tls_context(cafile)

    try:
        with socket.create_connection(
            ("127.0.0.1", port),
            timeout=5,
        ) as raw:

            with context.wrap_socket(
                raw,
                server_hostname="wrong.sandbox.test",
            ):
                pass

    except ssl.SSLCertVerificationError:
        return "DoT incorrect hostname rejected"

    raise RuntimeError(
        "WRONG_TLS_HOSTNAME_ACCEPTED"
    )


def child(mode, baseline, *, shared_network_confirmed=False):
    verify_network_confirmation(
        mode, shared_network_confirmed
    )
    require(os.geteuid() == 0, "ROOT_REQUIRED")
    require(os.getpid() == 1, "CHILD_PID1_REQUIRED")

    profile = runtime_platform()

    os.umask(0o077)

    if mode == "recursive":
        verify_recursive_ports_free(profile=profile)

    sandbox = prepare_sandbox(
        profile=profile,
        mode=mode,
        baseline=baseline,
        confirmed=True,
        shared_network_confirmed=shared_network_confirmed,
    )

    emit("SANDBOX_PREPARED", result=sandbox)

    configured = prepare_services(
        mode=mode,
        baseline=baseline,
        profile=profile,
    )

    emit("SERVICES_CONFIGURED", result=configured)

    cafile = configured["ca_certificate"]

    if mode == "recursive":
        verify_recursive_ports_free(profile=profile)

    ports = runtime_configuration(
        profile=profile,
        mode=mode,
    )["ports"]

    results = []

    try:
        with ExitStack() as stack:
            named = stack.enter_context(
                managed_service(
                    "named",
                    mode=mode,
                    baseline=baseline,
                    profile=profile,
                )
            )

            wait_ready(
                named,
                mode=mode,
                baseline=baseline,
                service="named",
                profile=profile,
            )

            emit("BIND_READY")

            if mode in ("proxy", "recursive"):
                httpd = stack.enter_context(
                    managed_service(
                        "httpd",
                        mode=mode,
                        baseline=baseline,
                        profile=profile,
                    )
                )

                wait_ready(
                    httpd,
                    mode=mode,
                    baseline=baseline,
                    service="httpd",
                    profile=profile,
                )

                emit("APACHE_READY")

            verify_listeners(mode, profile=profile)
            emit("LISTENER_VERIFICATION_PASS")

            results.extend(
                execute_cases(
                    mode, baseline, cafile,
                    profile=profile,
                )
            )

            results.append(
                verify_wrong_hostname(
                    mode, cafile
                )
            )

            if mode in ("proxy", "recursive"):
                results.extend(
                    verify_proxy_security(
                        cafile,
                        configured["fingerprints"],
                        port=ports.doh,
                    )
                )

            require(
                named.poll() is None,
                "BIND_EXITED_DURING_TESTS",
            )

            if mode in ("proxy", "recursive"):
                require(
                    httpd.poll() is None,
                    "APACHE_EXITED_DURING_TESTS",
                )

    except BaseException:
        for name in (
            "named.log",
            "httpd.log",
            "apache-error.log",
        ):
            path = WORK / name

            if path.is_file():
                with path.open("rb") as stream:
                    stream.seek(
                        max(0, path.stat().st_size - 12000)
                    )

                    print(
                        stream.read().decode(
                            errors="replace"
                        ),
                        file=sys.stderr,
                    )

        raise

    verify_listener_cleanup(mode, profile=profile)

    expected = {
        "native": 13,
        "proxy": 18,
        "recursive": 16,
    }[mode]

    require(
        len(results) == expected
        and len(set(results)) == expected,
        "VERIFICATION_COUNT_MISMATCH",
    )

    emit(
        "CHILD_COMPLETE",
        status="PASS",
        mode=mode,
        tests_passed=len(results),
        tests_expected=expected,
        tests=results,
        listeners_remaining=False,
        production_authorized=False,
        installation_authorized=False,
    )


def child_command(mode, baseline, *, shared_network_confirmed=False):
    verify_network_confirmation(
        mode, shared_network_confirmed
    )

    bootstrap = (
        "import sys;"
        "sys.path.insert(0,'/opt/drs-secure-dns');"
        "from core.runtime_launch import child;"
        "from core.runtime_safety import NamespaceSnapshot;"
        "child(sys.argv[1],NamespaceSnapshot(*sys.argv[2:5]),"
        "shared_network_confirmed=(sys.argv[1]=='recursive'))"
    )

    return [
        "/usr/bin/timeout",
        "--kill-after=5s",
        f"{360 if mode == 'recursive' else TIMEOUT}s",
        "/usr/bin/unshare",
        "--mount",
        *(["--net"] if mode != "recursive" else []),
        "--pid",
        "--fork",
        "--kill-child",
        "--mount-proc",
        "--propagation", "private",
        "--",
        "/usr/bin/python3",
        "-I", "-B",
        "-c", bootstrap,
        mode,
        baseline.mount,
        baseline.network,
        baseline.pid,
    ]


def launch(mode, *, shared_network_confirmed=False):
    verify_network_confirmation(
        mode, shared_network_confirmed
    )
    profile = verify_host()
    resource_preflight(mode, profile=profile)

    baseline = production_snapshot(profile=profile)

    if mode == "recursive":
        verify_recursive_ports_free(profile=profile)
        emit("RECURSIVE_PORT_PREFLIGHT_PASS")

    emit(
        "PRODUCTION_BASELINE_CAPTURED",
        mode=mode,
    )

    completed = None

    try:
        completed = subprocess.run(
            child_command(
                mode,
                baseline["namespaces"],
                shared_network_confirmed=shared_network_confirmed,
            ),
            cwd=REPOSITORY,
            env=ENVIRONMENT,
            stdin=subprocess.DEVNULL,
            check=False,
        )

    finally:
        require(
            production_snapshot(profile=profile) == baseline,
            "PRODUCTION_INTEGRITY_MISMATCH",
        )

        emit("PRODUCTION_INTEGRITY_PASS")

        if mode == "recursive":
            verify_listener_cleanup(mode, profile=profile)
            emit("RECURSIVE_LISTENER_CLEANUP_PASS")

    require(
        completed is not None
        and completed.returncode == 0,
        "SANDBOX_EXECUTION_FAILED: "
        + str(
            None if completed is None
            else completed.returncode
        ),
    )

    emit(
        "FINAL_REPORT",
        status="PASS",
        mode=mode,
        production_integrity=True,
        production_authorized=False,
        installation_authorized=False,
    )

    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="DRS Secure DNS sandbox execution",
        allow_abbrev=False,
    )

    parser.add_argument(
        "--mode",
        choices=MODES,
        required=True,
    )

    parser.add_argument(
        "--execute-sandbox",
        action="store_true",
    )

    parser.add_argument(
        "--confirm-shared-network",
        action="store_true",
    )

    args = parser.parse_args(argv)

    if not args.execute_sandbox:
        parser.error(
            "--execute-sandbox is required"
        )

    if args.mode == "recursive":
        if not args.confirm_shared_network:
            parser.error(
                "--confirm-shared-network is required"
            )

        return launch(
            args.mode,
            shared_network_confirmed=True,
        )

    if args.confirm_shared_network:
        parser.error(
            "Shared network confirmation is recursive-only"
        )

    return launch(args.mode)


if __name__ == "__main__":
    raise SystemExit(main())
