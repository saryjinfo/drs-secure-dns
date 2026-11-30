"""Conservative Apache virtual host integration."""

import re

from core.planner import validate_hostname
from core.production_config import render_apache


def integrate_apache(original, hostname):
    hostname = validate_hostname(hostname)

    if type(original) is not str:
        raise TypeError("Configuration text required")

    if "\x00" in original:
        raise ValueError("Invalid configuration")

    active = "\n".join(
        line for line in original.splitlines()
        if not line.lstrip().startswith("#")
    )

    opening = re.findall(
        r"(?im)^\s*<VirtualHost\s+([^>]+)>\s*$",
        active,
    )

    if opening != ["*:443"]:
        raise RuntimeError(
            "Single HTTPS VirtualHost required"
        )

    closing = list(re.finditer(
        r"(?im)^[ \t]*</VirtualHost>[ \t]*$",
        original,
    ))

    if len(closing) != 1:
        raise RuntimeError(
            "Ambiguous VirtualHost configuration"
        )

    names = re.findall(
        r"(?im)^[ \t]*ServerName[ \t]+(\S+)[ \t]*$",
        active,
    )

    if names != [hostname]:
        raise RuntimeError("ServerName mismatch")

    block = render_apache()

    if original.count(block) == 1:
        return original

    if "DRS SECURE DNS" in original:
        raise RuntimeError("Existing managed block requires review")

    if re.search(
        r"(?im)^[ \t]*(?:"
        r"ProxyPass(?:Match)?|ProxyRequests|"
        r"ProxyPreserveHost|RewriteRule|RewriteCond|"
        r"Redirect(?:Match)?|Include(?:Optional)?|"
        r"RemoteIPHeader"
        r")[ \t]+",
        active,
    ):
        # Permit only the standard Certbot SSL include.
        filtered = re.sub(
            r"(?im)^[ \t]*Include[ \t]+"
            r"/etc/letsencrypt/options-ssl-apache\.conf"
            r"[ \t]*$",
            "",
            active,
        )

        if re.search(
            r"(?im)^[ \t]*(?:"
            r"ProxyPass(?:Match)?|ProxyRequests|"
            r"ProxyPreserveHost|RewriteRule|RewriteCond|"
            r"Redirect(?:Match)?|Include(?:Optional)?|"
            r"RemoteIPHeader"
            r")[ \t]+",
            filtered,
        ):
            raise RuntimeError(
                "Existing Apache directives require review"
            )

    if "/dns-query" in active:
        raise RuntimeError("Existing DNS endpoint detected")

    position = closing[0].start()

    return (
        original[:position]
        + block
        + original[position:]
    )
