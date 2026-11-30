"""AlmaLinux sandbox service configuration and lifecycle.

Internal child-namespace operations only.
No systemd activation or production installation.
"""

import os
import pwd
import shutil
import signal
import subprocess
import time

from contextlib import contextmanager
from pathlib import Path

from core.platform_profile import ALMALINUX, DEBIAN
from core.runtime_config import runtime_configuration

from core.runtime_safety import inspect_namespace_gate
from core.runtime_filesystem import inspect_filesystem_gate
from core.runtime_sandbox import verify_isolated_network

from core.runtime_tls import (
    create_ca,
    create_leaf,
    verify_certificate,
    verify_keypair,
    DNS_HOSTNAME,
    WEB_HOSTNAME,
)

from core.runtime_dns import (
    build_query,
    verify_local_answer,
    TYPE_A,
    TYPE_DNSKEY,
    verify_dnssec_answer,
)

from core.runtime_transport import (
    dot_query,
    doh_query,
)


WORK = Path("/run/drs-dns-sandbox")

ENVIRONMENT = {
    "PATH": "/usr/sbin:/usr/bin",
    "LC_ALL": "C",
}

WEB_MARKER = "DRS-SANDBOX-SNI-OK"

ZONE = (
    "$TTL 60\n"
    "$ORIGIN sandbox.test.\n"
    "@ IN SOA ns.sandbox.test. "
    "hostmaster.sandbox.test. "
    "(1 60 60 3600 60)\n"
    "@ IN NS ns.sandbox.test.\n"
    "ns IN A 192.0.2.53\n"
    "@ IN A 192.0.2.10\n"
    "@ IN AAAA 2001:db8::10\n"
)

APACHE_MODULES = (
    "unixd",
    "mpm_event",
    "authz_core",
    "authz_host",
    "mime",
    "dir",
    "socache_shmcb",
    "ssl",
    "proxy",
    "http2",
    "proxy_http2",
)


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def verify_context(
    *, mode, baseline, profile=ALMALINUX,
):
    require(
        profile is ALMALINUX or profile is DEBIAN,
        "UNSUPPORTED_PLATFORM",
    )

    require(
        mode in ("native", "proxy", "recursive"),
        "UNSUPPORTED_EXECUTION_MODE",
    )

    require(os.geteuid() == 0, "ROOT_REQUIRED")
    require(os.getpid() == 1, "PID_NAMESPACE_INIT_REQUIRED")

    namespace = inspect_namespace_gate(
        mode=mode,
        baseline=baseline,
        confirmed=True,
        shared_network_confirmed=(mode == "recursive"),
    )

    require(
        namespace.get("namespace_gate_passed") is True,
        "NAMESPACE_GATE_BLOCKED",
    )

    filesystem = inspect_filesystem_gate(
        profile=profile
    )

    require(
        filesystem.get("filesystem_gate_passed") is True,
        "FILESYSTEM_GATE_BLOCKED",
    )

    if mode != "recursive":
        verify_isolated_network()


def run(*args, timeout=15):
    return subprocess.check_output(
        args,
        stderr=subprocess.STDOUT,
        text=True,
        timeout=timeout,
        env=ENVIRONMENT,
    )


def create_directory(path, mode, uid=0, gid=0):
    path.mkdir(mode=mode)
    os.chown(path, uid, gid)
    path.chmod(mode)


def write_file(path, content, mode, gid=0):
    with path.open("x", encoding="ascii") as stream:
        stream.write(content)

    os.chown(path, 0, gid)
    path.chmod(mode)


def copy_file(source, target, mode, gid=0):
    with source.open("rb") as src:
        with target.open("xb") as dst:
            shutil.copyfileobj(src, dst)

    os.chown(target, 0, gid)
    target.chmod(mode)


def service_layout(profile):
    """Fixed paths for supported sandbox platforms."""

    if profile is ALMALINUX:
        return {
            "named_config": WORK / "named.conf",
            "named_checkconf": "/usr/sbin/named-checkconf",
            "apache_binary": "/usr/sbin/httpd",
            "apache_root": "/etc/httpd",
            "apache_modules": "/usr/lib64/httpd/modules",
            "apache_user": "apache",
            "static_modules": frozenset(),
        }

    if profile is DEBIAN:
        return {
            "named_config": Path("/etc/bind/named.conf"),
            "named_checkconf": "/usr/bin/named-checkconf",
            "apache_binary": "/usr/sbin/apache2",
            "apache_root": "/etc/apache2",
            "apache_modules": "/usr/lib/apache2/modules",
            "apache_user": "www-data",
            "static_modules": frozenset({"unixd"}),
        }

    raise RuntimeError("UNSUPPORTED_PLATFORM")


def apache_configuration(port, *, profile=ALMALINUX):
    layout = service_layout(profile)

    require(
        type(port) is int and port in (443, 15443),
        "UNSUPPORTED_APACHE_PORT",
    )

    lines = [
        f'ServerRoot "{layout["apache_root"]}"',
        "ServerName web.sandbox.test",
    ]

    for module in APACHE_MODULES:
        if module in layout["static_modules"]:
            continue

        lines.append(
            f"LoadModule {module}_module "
            f'{layout["apache_modules"]}/mod_{module}.so'
        )

    lines.extend([
        f"Listen 127.0.0.1:{port}",
        f'User {layout["apache_user"]}',
        f'Group {layout["apache_user"]}',
        'PidFile "/run/drs-dns-sandbox/httpd.pid"',
        'DefaultRuntimeDir "/run"',
        'ScoreBoardFile "/run/drs-scoreboard"',
        'ErrorLog "/run/drs-dns-sandbox/apache-error.log"',
        "LogLevel warn",
        'TypesConfig "/etc/mime.types"',
        "Protocols h2 http/1.1",
        "SSLSessionCache shmcb:/run/drs-ssl-cache(512000)",
        "StartServers 1",
        "ServerLimit 2",
        "ThreadLimit 25",
        "ThreadsPerChild 25",
        "MaxRequestWorkers 50",
        "MinSpareThreads 25",
        "MaxSpareThreads 50",
        '<Directory "/">',
        "    Require all denied",
        "</Directory>",
        ("<VirtualHost *:443>" if port == 443
         else f"<VirtualHost 127.0.0.1:{port}>"),
        "    ServerName web.sandbox.test",
        "    SSLEngine on",
        "    SSLProtocol -all +TLSv1.2 +TLSv1.3",
        '    SSLCertificateFile "/run/drs-dns-sandbox/web.crt"',
        '    SSLCertificateKeyFile "/run/drs-dns-sandbox/web.key"',
        '    DocumentRoot "/run/drs-dns-sandbox/www"',
        '    <Directory "/run/drs-dns-sandbox/www">',
        "        Require all granted",
        "        DirectoryIndex index.html",
        "    </Directory>",
        "</VirtualHost>",
        'Include "/run/drs-dns-sandbox/dns-vhost.conf"',
    ])

    return "\n".join(lines) + "\n"


def prepare_services(
    *, mode, baseline, profile=ALMALINUX,
):
    verify_context(
        mode=mode,
        baseline=baseline,
        profile=profile,
    )

    config = runtime_configuration(
        profile=profile,
        mode=mode,
    )

    tls = Path(config["tls_directory"])
    state = Path(config["state_directory"])

    layout = service_layout(profile)

    expected_tls = (
        WORK / "tls"
        if profile is ALMALINUX
        else Path("/etc/bind/drs-sandbox")
    )

    expected_state = (
        WORK / "state"
        if profile is ALMALINUX
        else Path("/var/cache/bind")
    )

    require(tls == expected_tls, "INVALID_TLS_PATH")
    require(state == expected_state, "INVALID_STATE_PATH")

    account = pwd.getpwnam(profile.bind_user)

    create_directory(WORK, 0o755)
    create_directory(tls, 0o750, gid=account.pw_gid)

    if profile is DEBIAN:
        require(
            state.is_dir() and not state.is_symlink(),
            "INVALID_PRIVATE_STATE_DIRECTORY",
        )

        os.chown(
            state, account.pw_uid, account.pw_gid
        )

        os.chmod(state, 0o750)

    else:
        create_directory(
            state, 0o750,
            account.pw_uid, account.pw_gid,
        )

    create_directory(
        Path("/run/named"), 0o755,
        account.pw_uid, account.pw_gid,
    )

    private = WORK / "fixtures"
    create_directory(private, 0o700)

    ca, ca_key = create_ca(private)

    try:
        dns = create_leaf(
            private, ca, ca_key, DNS_HOSTNAME
        )

        web = None

        if mode in ("proxy", "recursive"):
            web = create_leaf(
                private, ca, ca_key, WEB_HOSTNAME
            )

    finally:
        ca_key.unlink(missing_ok=True)

    copy_file(
        ca, WORK / "ca.crt", 0o644
    )

    copy_file(
        dns.certificate,
        tls / "server.crt",
        0o644,
    )

    copy_file(
        dns.private_key,
        tls / "server.key",
        0o640,
        account.pw_gid,
    )

    verify_certificate(
        WORK / "ca.crt",
        tls / "server.crt",
        DNS_HOSTNAME,
    )

    verify_keypair(
        tls / "server.crt",
        tls / "server.key",
    )

    fingerprints = {"dns": dns.sha256}

    if web is not None:
        copy_file(
            web.certificate,
            WORK / "web.crt",
            0o644,
        )

        copy_file(
            web.private_key,
            WORK / "web.key",
            0o600,
        )

        verify_certificate(
            WORK / "ca.crt",
            WORK / "web.crt",
            WEB_HOSTNAME,
        )

        verify_keypair(
            WORK / "web.crt",
            WORK / "web.key",
        )

        require(
            dns.sha256 != web.sha256,
            "DUPLICATE_CERTIFICATES",
        )

        fingerprints["web"] = web.sha256

        create_directory(WORK / "www", 0o755)

        write_file(
            WORK / "www/index.html",
            WEB_MARKER + "\n",
            0o644,
        )

        write_file(
            WORK / "dns-vhost.conf",
            config["apache_config"],
            0o600,
        )

        write_file(
            WORK / "httpd.conf",
            apache_configuration(
                config["ports"].doh,
                profile=profile,
            ),
            0o600,
        )

    shutil.rmtree(private)

    write_file(
        layout["named_config"],
        config["bind_config"],
        0o640,
        account.pw_gid,
    )

    if mode != "recursive":
        write_file(
            tls / "sandbox.zone",
            ZONE,
            0o644,
        )

    run(
        layout["named_checkconf"],
        "-z", str(layout["named_config"]),
    )

    if mode in ("proxy", "recursive"):
        run(
            layout["apache_binary"],
            "-t", "-f",
            str(WORK / "httpd.conf"),
        )

    return {
        "status": "CONFIGURED",
        "mode": mode,
        "ca_certificate": str(WORK / "ca.crt"),
        "fingerprints": fingerprints,
        "production_authorized": False,
        "installation_authorized": False,
    }


def service_command(service, *, profile=ALMALINUX):
    layout = service_layout(profile)

    if service == "named":
        return [
            "/usr/sbin/named",
            "-g", "-u", profile.bind_user,
            "-n", "2",
            *(["-U", "1"] if profile is ALMALINUX else []),
            "-c", str(layout["named_config"]),
        ]

    if service == "httpd":
        return [
            layout["apache_binary"],
            "-DFOREGROUND",
            "-f", str(WORK / "httpd.conf"),
        ]

    raise ValueError("Unsupported service")


def stop_process(process):
    if process.poll() is not None:
        process.wait()
        return

    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass

    try:
        process.wait(timeout=10)

    except subprocess.TimeoutExpired:
        try:
            os.killpg(process.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

        process.wait(timeout=5)

        raise RuntimeError("FORCED_SERVICE_TERMINATION")


@contextmanager
def managed_service(
    service, *, mode, baseline, profile=ALMALINUX,
):
    verify_context(
        mode=mode,
        baseline=baseline,
        profile=profile,
    )

    require(
        service != "httpd" or mode in ("proxy", "recursive"),
        "APACHE_NOT_REQUIRED",
    )

    command = service_command(service, profile=profile)
    log = WORK / f"{service}.log"

    with log.open("xb") as stream:
        process = subprocess.Popen(
            command,
            stdout=stream,
            stderr=subprocess.STDOUT,
            start_new_session=True,
            env=ENVIRONMENT,
        )

    try:
        yield process

    finally:
        stop_process(process)


def wait_ready(
    process, *, mode, baseline, service,
    profile=ALMALINUX,
):
    verify_context(
        mode=mode,
        baseline=baseline,
        profile=profile,
    )

    require(
        service in ("named", "httpd"),
        "INVALID_SERVICE",
    )

    config = runtime_configuration(
        profile=profile,
        mode=mode,
    )

    ports = config["ports"]

    deadline = time.monotonic() + (
        60 if mode == "recursive" else 30
    )

    while time.monotonic() < deadline:
        require(
            process.poll() is None,
            f"{service.upper()}_EXITED",
        )

        try:
            if mode == "recursive":
                query = build_query(
                    ".",
                    TYPE_DNSKEY,
                    recursive=True,
                    dnssec=True,
                )

                if service == "named":
                    result = dot_query(
                        query,
                        address="127.0.0.1",
                        port=ports.dot,
                        cafile=str(WORK / "ca.crt"),
                    )

                else:
                    result = doh_query(
                        query,
                        address="127.0.0.1",
                        port=ports.doh,
                        method="GET",
                        cafile=str(WORK / "ca.crt"),
                    )

                verify_dnssec_answer(
                    query,
                    result.response,
                    "SECURE",
                )

                return True

            if service == "named":
                answer = run(
                    "/usr/bin/dig",
                    "-r", "@127.0.0.1",
                    "-p", str(ports.dns),
                    "sandbox.test.", "A",
                    "+short", "+time=1",
                    "+tries=1",
                    timeout=3,
                ).strip()

                if answer == "192.0.2.10":
                    return True

            else:
                query = build_query(
                    "sandbox.test.", TYPE_A
                )

                result = doh_query(
                    query,
                    address="127.0.0.1",
                    port=ports.doh,
                    method="GET",
                    cafile=str(WORK / "ca.crt"),
                )

                verify_local_answer(
                    query,
                    result.response,
                    "192.0.2.10",
                )

                return True

        except ValueError:
            if mode != "recursive":
                raise

        except (
            OSError,
            subprocess.SubprocessError,
        ):
            pass

        time.sleep(0.5)

    raise TimeoutError(
        f"{service.upper()}_READINESS_TIMEOUT"
    )
