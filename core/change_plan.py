"""Pure, non-executing configuration change planning."""

import hashlib

from core.platform_profile import platform_profile

from core.transaction_manifest import (
    require,
    manifest_digest,
    canonical_bytes,
    verify_manifest,
)

MAX_CONFIGURATION_SIZE = 1024 * 1024

ALLOWED_MODES = (0o600, 0o640, 0o644)


def content_digest(data):
    require(
        type(data) is bytes,
        "CONFIGURATION_BYTES_REQUIRED",
    )

    require(
        len(data) <= MAX_CONFIGURATION_SIZE,
        "CONFIGURATION_SIZE_LIMIT",
    )

    return hashlib.sha256(data).hexdigest()


def configuration_targets(system):
    """Fixed configuration paths, never arbitrary user paths."""

    profile = platform_profile(system)

    if profile.family == "debian":
        apache = (
            "/etc/apache2/sites-available/"
            "drs-secure-dns.conf"
        )

    elif profile.family == "rhel":
        apache = (
            "/etc/httpd/conf.d/"
            "drs-secure-dns.conf"
        )

    else:
        raise ValueError("UNSUPPORTED_PLATFORM")

    return {
        "bind": profile.bind_config,
        "apache": apache,
    }


def file_change(
    *,
    target,
    before,
    after,
    before_mode,
    after_mode,
):
    """Compare supplied data without accessing the filesystem."""

    require(
        after_mode in ALLOWED_MODES
        and type(after_mode) is int,
        "UNSAFE_TARGET_MODE",
    )

    after_sha256 = content_digest(after)

    require(
        bool(after),
        "EMPTY_CONFIGURATION_REJECTED",
    )

    require(
        b"\x00" not in after,
        "INVALID_CONFIGURATION_CONTENT",
    )

    if before is None:
        require(
            before_mode is None,
            "INCONSISTENT_ABSENT_FILE",
        )

        operation = "CREATE"
        before_sha256 = None

    else:
        require(
            type(before_mode) is int
            and 0 <= before_mode <= 0o7777,
            "INVALID_ORIGINAL_MODE",
        )

        before_sha256 = content_digest(before)

        operation = (
            "UNCHANGED"
            if before == after
            and before_mode == after_mode
            else "REPLACE"
        )

    return {
        "target": target,
        "operation": operation,
        "before": {
            "exists": before is not None,
            "sha256": before_sha256,
            "size": (
                None if before is None else len(before)
            ),
            "mode": before_mode,
        },
        "after": {
            "sha256": after_sha256,
            "size": len(after),
            "mode": after_mode,
        },
        "backup_required": operation == "REPLACE",
        "rollback_action": {
            "CREATE": "REMOVE_CREATED_FILE",
            "REPLACE": "RESTORE_ORIGINAL_FILE",
            "UNCHANGED": "NONE",
        }[operation],
        "execution_authorized": False,
    }


def build_change_plan(
    *,
    system,
    plan,
    manifest,
    candidates,
):
    """Build a review-only plan from supplied candidates."""

    verify_manifest(
        manifest,
        system=system,
        plan=plan,
    )

    targets = configuration_targets(system)

    require(
        type(candidates) is dict,
        "INVALID_CANDIDATES",
    )

    strategy = manifest["payload"]["dns"][
        "https_strategy"
    ]

    expected = {
        "NATIVE_BIND_CANDIDATE": {"bind"},
        "SNI_INTEGRATION_REVIEW": {
            "bind", "apache"
        },
    }

    require(
        strategy in expected,
        "UNRESOLVED_HTTPS_STRATEGY",
    )

    require(
        set(candidates) == expected[strategy],
        "CONFIGURATION_TARGET_MISMATCH",
    )

    changes = []

    for name in sorted(candidates):
        entry = candidates[name]

        require(
            type(entry) is dict
            and set(entry) == {
                "before",
                "after",
                "before_mode",
                "after_mode",
            },
            "INVALID_CANDIDATE_ENTRY",
        )

        changes.append(
            file_change(
                target=targets[name],
                **entry,
            )
        )

    blockers = list(
        manifest["payload"]["blockers"]
    )

    blockers.extend([
        "Live filesystem state not verified",
        "Configuration syntax not verified",
        "Candidate provenance not verified",
        "Package execution plan not validated",
        "Backup data not persisted",
        "Firewall integration not implemented",
    ])

    payload = {
        "schema_version": 1,
        "state": "PLAN_ONLY",
        "manifest_sha256": manifest["sha256"],
        "platform": manifest["payload"]["platform"].copy(),
        "https_strategy": strategy,
        "package_plan": {
            **manifest["payload"]["package_plan"],
        },
        "file_changes": changes,
        "blockers": sorted(set(blockers)),
        "installation_authorized": False,
        "production_authorized": False,
        "rollback_available": False,
    }

    return {
        "payload": payload,
        "sha256": manifest_digest(payload),
    }


def verify_change_plan(
    change_plan,
    *,
    system,
    plan,
    manifest,
    candidates,
):
    expected = build_change_plan(
        system=system,
        plan=plan,
        manifest=manifest,
        candidates=candidates,
    )

    require(
        canonical_bytes(change_plan)
        == canonical_bytes(expected),
        "CHANGE_PLAN_MISMATCH",
    )

    return True
