"""Distribution-specific defaults for configuration candidates."""

from dataclasses import dataclass


@dataclass(frozen=True)
class PlatformProfile:
    family: str
    package_manager: str
    bind_config: str
    bind_directory: str
    bind_user: str
    apache_service: str
    apache_config_directory: str
    firewall: str
    security_framework: str


DEBIAN = PlatformProfile(
    family="debian",
    package_manager="apt-get",
    bind_config="/etc/bind/named.conf",
    bind_directory="/var/cache/bind",
    bind_user="bind",
    apache_service="apache2.service",
    apache_config_directory="/etc/apache2",
    firewall="ufw",
    security_framework="apparmor",
)


ALMALINUX = PlatformProfile(
    family="rhel",
    package_manager="dnf",
    bind_config="/etc/named.conf",
    bind_directory="/var/named",
    bind_user="named",
    apache_service="httpd.service",
    apache_config_directory="/etc/httpd",
    firewall="firewalld",
    security_framework="selinux",
)


def platform_profile(system):
    """Select defaults without authorizing system changes."""

    if not isinstance(system, dict):
        raise ValueError("Invalid system information")

    distro = system.get("id")
    version = system.get("version")
    manager = system.get("package_manager")

    if type(version) is not str or not version:
        raise ValueError("Invalid distribution version")

    major = version.split(".")[0]

    if distro == "almalinux" and major in ("9", "10"):
        profile = ALMALINUX

    elif distro == "debian" and major in ("12", "13"):
        profile = DEBIAN

    elif distro == "kali":
        profile = DEBIAN

    else:
        raise ValueError("Unsupported distribution")

    if manager != profile.package_manager:
        raise ValueError("Package manager mismatch")

    return profile
