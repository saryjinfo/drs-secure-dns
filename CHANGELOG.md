# Changelog

## v0.8.0-beta.4

### Improvements

- Add AlmaLinux 10 pilot installation support.
- Preserve existing active BIND services during rollback.
- Support adoption of compatible legacy deployments.
- Preserve configuration ownership during recovery.
- Use the native AlmaLinux CA trust store.
- Add AlmaLinux transaction regression tests.

### Verified

- Debian 13.7 installation, rollback and reinstallation.
- AlmaLinux 10.2 installation, rollback and reinstallation.
- Repeated installation without configuration changes.
- All six functional DNS checks passed on both platforms.

### Limitations

- Existing BIND packages required for verified deployments.
- AlmaLinux requires SELinux already disabled.
- Automatic certificate renewal remains unimplemented.
- Comprehensive security verification remains pending.

## v0.8.0-beta.3

### Improvements

- Support existing inactive BIND installations on Debian 13.
- Support previously masked BIND services.
- Preserve installed system packages during rollback.
- Archive completed recovery journals during reinstallation.
- Protect customized BIND configuration from automatic replacement.
- Add regression tests for repeatable installation.

### Verified

- Debian 13.7 automated installation.
- Automated rollback and reinstallation.
- All six DNS transport checks passed.
- Regression suite: 489 tests, 477 passed, 12 skipped.

### Limitations

- Fresh installation without existing packages remains unverified.
- AlmaLinux automated installation is not supported.
- Automatic certificate renewal is not implemented.
- Automatic repair of incomplete deployments is not supported.

## v0.7.0-alpha.1

Initial public development release.

### Features

- DNS over HTTPS and DNS over TLS.
- Apache SNI and HTTP/2 integration.
- Recursive DNSSEC verification.
- IPv4 and IPv6 transport support.
- Debian and AlmaLinux platform profiles.
- TLS certificate and private key validation.
- Deterministic transaction manifests.
- Configuration change planning.
- Namespace-based runtime isolation.
- English documentation and CLI verification.

### Limitations

Production installation, firewall automation,
certificate deployment and rollback are unfinished.

Legacy installation execution is disabled.
