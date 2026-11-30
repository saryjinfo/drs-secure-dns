"""Isolated encrypted DNS configuration candidates."""

from core.bind_config import render_config
from core.platform_profile import DEBIAN


def render_tls_candidate(
    *, strategy="native", ipv6=True, profile=DEBIAN
):
    """Generate loopback-only encrypted DNS candidates."""

    if strategy not in ("native", "proxy"):
        raise ValueError("Unsupported TLS strategy")

    if type(ipv6) is not bool:
        raise ValueError("Invalid IPv6 setting")

    base = render_config(ipv6=ipv6, profile=profile)

    listeners = [
        "    listen-on port 853 tls ephemeral { 127.0.0.1; };",
    ]

    if ipv6:
        listeners.append(
            "    listen-on-v6 port 853 tls ephemeral { ::1; };"
        )

    if strategy == "native":
        listeners.append(
            "    listen-on port 443 tls ephemeral http default "
            "{ 127.0.0.1; };"
        )

        if ipv6:
            listeners.append(
                "    listen-on-v6 port 443 tls ephemeral http default "
                "{ ::1; };"
            )

    else:
        listeners.append(
            "    listen-on port 18080 tls none http default "
            "{ 127.0.0.1; };"
        )

    marker = "    recursion yes;"

    if base.count(marker) != 1:
        raise RuntimeError("Unexpected base configuration")

    config = base.replace(
        marker,
        "\n".join(listeners) + "\n\n" + marker,
        1,
    )

    return (
        "// DRS TLS TEST CANDIDATE\n"
        "// NOT AUTHORIZED FOR PRODUCTION\n"
        "// TEMPORARY TLS CERTIFICATES ONLY\n\n"
        + config
    )


def _safe_tls_path(value):
    """Validate configuration syntax, not file contents."""

    import re
    from pathlib import PurePosixPath

    if type(value) is not str:
        raise ValueError("Invalid TLS path")

    if not re.fullmatch(r"/[A-Za-z0-9._/-]+", value):
        raise ValueError("Unsafe TLS path")

    path = PurePosixPath(value)

    if ".." in path.parts or str(path) != value:
        raise ValueError("Noncanonical TLS path")

    return value


def _safe_server_name(value):
    import ipaddress
    import re

    if type(value) is not str or not value.isascii():
        raise ValueError("Invalid hostname")

    value = value.lower()

    if len(value) > 253:
        raise ValueError("Hostname too long")

    labels = value.split(".")

    if len(labels) < 2:
        raise ValueError("Fully qualified hostname required")

    for label in labels:
        if not re.fullmatch(
            r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?",
            label,
        ):
            raise ValueError("Invalid hostname label")

    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value

    raise ValueError("IP address is not a DNS hostname")


def render_tls_config(
    *,
    cert_file,
    key_file,
    strategy="proxy",
    ipv6=True,
    profile=DEBIAN,
):
    """Render a loopback-only explicit TLS candidate."""

    cert_file = _safe_tls_path(cert_file)
    key_file = _safe_tls_path(key_file)

    if cert_file == key_file:
        raise ValueError("Certificate and key must differ")

    config = render_tls_candidate(
        strategy=strategy,
        ipv6=ipv6,
        profile=profile,
    )

    config = config.replace(
        "// TEMPORARY TLS CERTIFICATES ONLY\n",
        "// EXPLICIT TLS CONFIGURATION CANDIDATE\n",
        1,
    )

    config = config.replace(
        "tls ephemeral",
        "tls drs_tls",
    )

    config = config.replace(
        "http default",
        "http drs_doh",
    )

    definitions = (
        "// DRS Secure DNS TLS configuration\n"
        "// NOT AUTHORIZED FOR PRODUCTION\n\n"
        "tls drs_tls {\n"
        f'    cert-file "{cert_file}";\n'
        f'    key-file "{key_file}";\n'
        "    protocols { TLSv1.2; TLSv1.3; };\n"
        "};\n\n"
        "http drs_doh {\n"
        '    endpoints { "/dns-query"; };\n'
        "};\n\n"
    )

    return definitions + config


def render_apache_config(
    *,
    hostname,
    cert_file,
    key_file,
    clients=("127.0.0.1/32", "::1/128"),
):
    """Render a restricted DoH SNI VirtualHost candidate."""

    import ipaddress

    hostname = _safe_server_name(hostname)
    cert_file = _safe_tls_path(cert_file)
    key_file = _safe_tls_path(key_file)

    if cert_file == key_file:
        raise ValueError("Certificate and key must differ")

    if type(clients) not in (tuple, list):
        raise ValueError("Invalid client ACL")

    if not clients:
        raise ValueError("Empty client ACL")

    networks = []

    for client in clients:
        if type(client) is not str:
            raise ValueError("Invalid client network")

        network = ipaddress.ip_network(
            client,
            strict=True,
        )

        if network.prefixlen == 0:
            raise ValueError("Unrestricted access prohibited")

        networks.append(str(network))

    acl = " ".join(dict.fromkeys(networks))

    return f"""# DRS Secure DNS
# NOT AUTHORIZED FOR PRODUCTION
# Requires mod_ssl, mod_proxy and mod_proxy_http2

<VirtualHost *:443>
    ServerName {hostname}

    SSLEngine on
    SSLProtocol -all +TLSv1.2 +TLSv1.3
    SSLCertificateFile "{cert_file}"
    SSLCertificateKeyFile "{key_file}"

    ProxyRequests Off
    ProxyPreserveHost Off

    <Location "/">
        Require all denied
    </Location>

    <LocationMatch "^/dns-query$">
        Require ip {acl}
    </LocationMatch>

    ProxyPass "/dns-query" "h2c://127.0.0.1:18080/dns-query"
</VirtualHost>
"""
