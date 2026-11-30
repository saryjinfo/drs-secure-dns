# Security Model

## Design Principles

- Restricted recursive DNS access.
- TLS certificate and hostname verification.
- Explicit authorization of privileged actions.
- Protection of existing production services.
- No global firewall flush.
- No disabling AppArmor or SELinux.
- Separation of deployment data and source code.

## Known Limitations

- Production activation is not implemented.
- Automatic rollback is not implemented.
- Firewall integration is unfinished.
- Public certificate deployment is unfinished.
- Shared-network port reservation is not atomic.
- Complete socket ownership verification is pending.
- Process-level AppArmor verification is pending.
- SELinux enforcing-mode testing is pending.
- Public runtime adaptation requires revalidation.

The project is not production-ready.

Never commit private keys, credentials, personal
network inventories or live configuration backups.
