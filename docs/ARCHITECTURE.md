# DRS Secure DNS — Architecture

## DNS Transport Architecture

    Trusted DNS Clients
         |         |
       HTTPS      TLS
       :443       :853
         |         |
    Apache SNI     |
         |         |
      HTTP/2       |
         |         |
         +----+----+
              |
        BIND9 Resolver
              |
      DNSSEC Validation
              |
    Authoritative DNS Servers

Native BIND9 DoH is also supported by the
runtime testing framework.

## Runtime Modes

- Native: BIND9 DoH and DoT.
- Proxy: Apache SNI and local HTTP/2 backend.
- Recursive: recursive DNSSEC verification.

Native and proxy tests use isolated network
namespaces. Recursive tests explicitly share
host networking and use reserved loopback ports.

## Configuration Planning

The framework provides platform detection,
dependency planning, certificate validation,
configuration generation, deterministic
transaction manifests and file change planning.

Planning does not authorize installation.

## Encryption and Authentication

DoH and DoT encrypt client-to-resolver traffic.
DNSSEC authenticates DNS data.

Recursive traffic to authoritative DNS servers
is not necessarily encrypted.

## Development Status

Production installation and automatic rollback
are not implemented in this release.
