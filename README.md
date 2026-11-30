# DRS Secure DNS — DoH, DoT, SNI & DNSSEC for Linux

![Release](https://img.shields.io/badge/release-v0.7.0--alpha.1-blue)
![License](https://img.shields.io/badge/license-Apache%202.0-blue)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)
![Status](https://img.shields.io/badge/status-development-orange)

**Security by Design. Production First.**

A security-focused Linux DNS framework for encrypted
DNS transports, Apache SNI integration, recursive
DNSSEC validation and controlled installation planning.

## Features

- DNS over HTTPS (DoH)
- DNS over TLS (DoT)
- Apache SNI integration
- TLS 1.3 and HTTP/2
- Recursive DNSSEC validation
- IPv4 and IPv6 transport
- Restricted DNS client access
- TLS certificate and key validation
- Platform-aware configuration planning
- Deterministic transaction manifests

## Platform Support

| Distribution | Runtime baseline |
|---|---|
| AlmaLinux 10.2 | Verified |
| Debian 13.7 | Verified |
| AlmaLinux 9 | Planned validation |
| Debian 12 | Planned validation |
| Kali Linux | Planned validation |

## Validation Results

| Test category | Result |
|---|---:|
| Public test suite | 485 |
| Passed | 474 |
| Skipped | 11 |
| Failures | 0 |
| Original runtime verification | 94/94 |
| Original privileged regression | 894/894 |

Runtime results refer to the original development
baseline. Privileged verification of the adapted
public source is pending.

## Getting Started

Run the regression suite as an ordinary user:

    python3 -B -m unittest discover -s tests -v

Launch the interactive configuration planner:

    python3 -B drs-secure-dns.py

The planner does not authorize production installation.

## Security Principles

- No automatic production activation.
- No unrestricted recursive DNS access.
- No global firewall flush.
- No disabling AppArmor or SELinux.
- No private deployment data in the repository.
- Explicit authorization for installation changes.

## Release Status

**v0.7.0-alpha.1 — Development Release**

Not ready for production deployment.

Production installation, firewall automation,
certificate deployment and rollback remain unfinished.

## License

Apache License, Version 2.0.

See [LICENSE](LICENSE).

## CLI Verification

The following commands can be used to verify an
independently configured DNS deployment.

Replace dns.example.test and 192.0.2.10 with
your own DNS hostname and server address.

### BIND configuration

    sudo named-checkconf

### DNSSEC validation

    dig @127.0.0.1 se. DNSKEY +dnssec
    dig @127.0.0.1 www.dnssec-failed.org A +dnssec

Expected results:

- Valid DNSSEC response: NOERROR with AD flag.
- Invalid DNSSEC response: SERVFAIL.

### DNS over TLS (DoT)

    kdig @192.0.2.10 +tls +tls-ca \
        +tls-hostname=dns.example.test example.org A

### DNS over HTTPS (DoH)

    kdig @192.0.2.10 +https=/dns-query \
        +tls-ca +tls-hostname=dns.example.test \
        example.org A

### TLS 1.3 and SNI

    openssl s_client \
        -connect 192.0.2.10:443 \
        -servername dns.example.test \
        -verify_hostname dns.example.test \
        -verify_return_error \
        -tls1_3 -alpn h2 </dev/null

### Listening ports

    sudo ss -lntup

### Service status

Debian:

    systemctl status named apache2 --no-pager

AlmaLinux:

    systemctl status named httpd --no-pager

### Troubleshooting

    sudo journalctl -u named -n 50 --no-pager

These commands require the corresponding DNS client
utilities and a configured DNS service.

The kdig build must support TLS and HTTPS.

This release provides configuration planning and
sandbox verification, not automatic production
installation.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Installation and Usage](docs/INSTALLATION.md)
- [Security Model](docs/SECURITY-MODEL.md)
- [Test Results](docs/TEST-RESULTS.md)
- [Security Policy](SECURITY.md)
- [Changelog](CHANGELOG.md)
- [Contributing](CONTRIBUTING.md)

## Continuous Integration

GitHub Actions runs the non-root regression
suite on Python 3.12 and 3.13.

Privileged runtime verification is performed
separately in controlled Linux test environments.
