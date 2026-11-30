# Installation and Usage

## Requirements

- Linux
- Python 3.12 or newer recommended
- OpenSSL
- BIND9 with TLS and HTTP/2 support for runtime tests
- Apache HTTP Server for proxy mode
- HTTP/2-capable curl
- DNS client utilities

## Obtain the Source

    git clone https://github.com/saryjinfo/drs-secure-dns.git
    cd drs-secure-dns

## Run Regression Tests

    python3 -B -m unittest discover -s tests -v

## Configuration Planner

    python3 -B drs-secure-dns.py

Provide your own hostname, server addresses,
trusted client networks and certificate preferences.

The planner does not activate production services.

## Runtime Planning

    python3 -B -m core.runtime_runner --help

## Privileged Runtime

Use a disposable Linux virtual machine.

The runtime launcher requires a trusted root-owned
source tree at /opt/drs-secure-dns.

Never run privileged code from an untrusted
or user-writable source tree.

The public runtime adaptation requires additional
privileged verification.

## Deployment Verification

See the CLI Verification section in the README
for DoH, DoT, SNI, TLS and DNSSEC checks.

## Limitations

This is a development release, not an automated
production installer.

The legacy APT pilot and legacy shell transport
script are deliberately disabled.
