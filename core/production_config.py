"""Debian production configuration candidates."""

from core.planner import validate_hostname


CERTIFICATE = "/etc/bind/drs-tls/fullchain.pem"
PRIVATE_KEY = "/etc/bind/drs-tls/privkey.pem"


def render_bind():
    return f"""// Managed by DRS Secure DNS

tls drs_tls {{
    cert-file "{CERTIFICATE}";
    key-file "{PRIVATE_KEY}";
    protocols {{ TLSv1.3; }};
}};

options {{
    directory "/var/cache/bind";

    listen-on port 53 {{ 127.0.0.1; }};

    listen-on port 853 tls drs_tls {{
        127.0.0.1;
    }};

    listen-on port 18080 tls none http default {{
        127.0.0.1;
    }};

    listen-on-v6 port 53 {{ ::1; }};

    listen-on-v6 port 853 tls drs_tls {{
        ::1;
    }};

    recursion yes;

    allow-query {{ 127.0.0.1; ::1; }};
    allow-recursion {{ 127.0.0.1; ::1; }};
    allow-query-cache {{ 127.0.0.1; ::1; }};

    allow-transfer {{ none; }};

    dnssec-validation auto;
    minimal-responses yes;

    version none;
}};
"""


def render_apache():
    return """
    # BEGIN DRS SECURE DNS
    ProxyRequests Off
    ProxyPreserveHost Off

    <LocationMatch "^/dns-query(?:/.*)?$">
        Require ip 127.0.0.1 ::1
    </LocationMatch>

    ProxyPass "/dns-query" "h2c://127.0.0.1:18080/dns-query"
    # END DRS SECURE DNS
"""


def build_candidates(hostname):
    hostname = validate_hostname(hostname)

    return {
        "hostname": hostname,
        "bind": render_bind(),
        "apache": render_apache(),
        "certificate": CERTIFICATE,
        "private_key": PRIVATE_KEY,
        "access_policy": "LOCAL_ONLY",
    }
