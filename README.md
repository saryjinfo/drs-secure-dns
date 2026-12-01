# DRS Secure DNS

![Release](https://img.shields.io/badge/release-v0.8.0--beta.4-blue)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)
![Status](https://img.shields.io/badge/status-beta-orange)

**Security by Design. Production First.**

A security-focused Linux DNS framework providing
encrypted DNS transports, recursive DNSSEC validation,
Apache integration and controlled installation.

## Features

- DNS over HTTPS (DoH)
- DNS over TLS (DoT)
- Recursive DNSSEC validation
- IPv4 and IPv6
- Apache SNI and HTTP/2 backend integration
- TLS certificate and key validation
- Restricted localhost DNS access
- Transaction-based installation
- Persistent recovery journal
- Explicit administrator authorization

## Platform Support

| Platform | Support |
|---|---|
| Debian 13 | Experimental installer |
| Debian 13.7 | Install, rollback and reinstall verified |
| AlmaLinux 10.2 | Previous runtime baseline |
| Other Linux distributions | Planned |

## Installation

The experimental installer requires:

- Debian 13
- Root privileges
- Existing Apache HTTPS VirtualHost
- Valid Let's Encrypt certificate
- Existing inactive BIND packages are supported
- Available DNS listener ports

From the repository directory, run:

    sudo python3 -B drs-secure-dns.py --install

Enter your DNS hostname and confirm with INSTALL.

The installer is experimental and has not yet been
validated through a complete fresh installation.
Use an isolated test environment.

## Commands

    python3 -B drs-secure-dns.py --plan
    python3 -B drs-secure-dns.py --status
    python3 -B drs-secure-dns.py --version

Verify an existing DNS installation:

    python3 -B drs-secure-dns.py \
        --verify --hostname dns.example.test

Experimental recovery command:

    sudo python3 -B drs-secure-dns.py --rollback

Rollback retains BIND packages and restores managed configuration. Completed recovery journals are archived during reinstallation.

## Runtime Verification

Verified through automated installation, rollback and reinstallation on Debian 13.7 with existing BIND packages:

| Check | Result |
|---|---|
| DNS IPv4 | PASS |
| DNS IPv6 | PASS |
| DoT IPv4 | PASS |
| DoT IPv6 | PASS |
| DoH backend | PASS |
| DoH HTTPS | PASS |

Total: 6/6 successful checks.

## Security Principles

- Localhost-only DNS access.
- Preserve the existing system resolver.
- No automatic firewall modifications.
- No disabling AppArmor or SELinux.
- Explicit authorization for installation.
- No private deployment data in the repository.

## Known Limitations

- Fresh automated installation is not yet verified.
- Rollback and reinstallation verified on Debian 13.7 with existing BIND packages.
- Automatic certificate renewal is not implemented.
- Existing functional BIND deployments are verified
  without reinstallation.
- Automatic repair of incomplete deployments is not supported.
- Not recommended for unattended production deployment.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation](docs/INSTALLATION.md)
- [Security Model](docs/SECURITY-MODEL.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)

## License

Apache License, Version 2.0.

See [LICENSE](LICENSE).


## Beta.4 platform support

Verified on Debian 13.7 and AlmaLinux 10.2:

| Feature | Debian | AlmaLinux |
|---|---|---|
| Automated installation | PASS | PASS |
| Automated rollback | PASS | PASS |
| Automated reinstallation | PASS | PASS |
| Repeated installation | PASS | PASS |
| DNS and DNSSEC | PASS | PASS |
| DNS-over-TLS | PASS | PASS |
| DNS-over-HTTPS | PASS | PASS |

Both platforms were tested using existing BIND packages.

The AlmaLinux pilot requires an existing active BIND
service, Apache HTTPD, a valid certificate and SELinux
already disabled. Rollback preserves the original
active DNS service.

Native platform CA trust stores are supported.

### Known limitations

- Automatic certificate renewal is not implemented.
- Fresh installation without existing BIND packages
  remains unverified.
- AlmaLinux with active SELinux is not supported.
- Comprehensive security verification remains pending.

This is an experimental prerelease.
