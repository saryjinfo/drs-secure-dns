"""Non-activating configuration builder for runtime tests."""

from dataclasses import dataclass

from core.platform_profile import DEBIAN, ALMALINUX
from core.tls_config import (
    render_tls_config,
    render_apache_config,
)


@dataclass(frozen=True)
class RuntimePorts:
    dns: int
    dot: int
    doh: int
    backend: int


LOCAL_PORTS = RuntimePorts(
    dns=53,
    dot=853,
    doh=443,
    backend=18080,
)

RECURSIVE_PORTS = RuntimePorts(
    dns=15353,
    dot=15853,
    doh=15443,
    backend=18081,
)


def replace_once(config, old, new):
    if config.count(old) != 1:
        raise RuntimeError(
            f"Unexpected configuration marker: {old}"
        )

    return config.replace(old, new, 1)


def runtime_configuration(*, profile, mode):
    """Build test configurations without filesystem writes."""

    if profile is not DEBIAN and profile is not ALMALINUX:
        raise ValueError("Unsupported runtime profile")

    if type(mode) is not str:
        raise ValueError("Invalid runtime mode")

    if mode not in ("native", "proxy", "recursive"):
        raise ValueError("Unsupported runtime mode")

    recursive = mode == "recursive"
    proxy = mode in ("proxy", "recursive")

    ports = (
        RECURSIVE_PORTS
        if recursive
        else LOCAL_PORTS
    )

    if profile is DEBIAN:
        tls_dir = "/etc/bind/drs-sandbox"
        state_dir = "/var/cache/bind"
    else:
        tls_dir = "/run/drs-dns-sandbox/tls"
        state_dir = "/run/drs-dns-sandbox/state"

    cert = f"{tls_dir}/server.crt"
    key = f"{tls_dir}/server.key"

    bind = render_tls_config(
        profile=profile,
        strategy="proxy" if proxy else "native",
        ipv6=True,
        cert_file=cert,
        key_file=key,
    )

    bind = replace_once(
        bind,
        f'directory "{profile.bind_directory}";',
        f'''directory "{state_dir}";
    pid-file "/run/named/named.pid";
    session-keyfile "/run/named/session.key";
    managed-keys-directory "{state_dir}";
    max-cache-size 32M;''',
    )

    if not recursive:
        bind = replace_once(
            bind,
            "recursion yes;",
            "recursion no;",
        )

        bind = replace_once(
            bind,
            "allow-recursion { drs_trusted; };",
            "",
        )

        bind = replace_once(
            bind,
            "dnssec-validation auto;",
            "dnssec-validation no;",
        )

        bind += f'''
zone "sandbox.test" {{
    type master;
    file "{tls_dir}/sandbox.zone";
    allow-update {{ none; }};
}};
'''

    apache = None

    if proxy:
        apache = render_apache_config(
            hostname="dns.sandbox.test",
            cert_file=cert,
            key_file=key,
            clients=("127.0.0.1/32", "::1/128"),
        )

    if recursive:
        replacements = (
            ("port 53 ", "port 15353 ", 2),
            ("port 853 ", "port 15853 ", 2),
            ("port 18080 ", "port 18081 ", 1),
        )

        for old, new, count in replacements:
            if bind.count(old) != count:
                raise RuntimeError(
                    f"Unexpected listener marker: {old}"
                )

            bind = bind.replace(old, new)

        apache = replace_once(
            apache,
            "<VirtualHost *:443>",
            "<VirtualHost 127.0.0.1:15443>",
        )

        apache = replace_once(
            apache,
            "h2c://127.0.0.1:18080/dns-query",
            "h2c://127.0.0.1:18081/dns-query",
        )

    return {
        "mode": mode,
        "family": profile.family,
        "bind_user": profile.bind_user,
        "network_namespace_required": not recursive,
        "mount_namespace_required": True,
        "pid_namespace_required": True,
        "recursive": recursive,
        "ports": ports,
        "tls_directory": tls_dir,
        "state_directory": state_dir,
        "bind_config": bind,
        "apache_config": apache,
        "runtime_authorized": False,
        "installation_authorized": False,
        "production_authorized": False,
    }
