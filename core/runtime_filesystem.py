"""Read-only sandbox mount topology verification."""

import os
import re
from dataclasses import dataclass
from pathlib import Path

from core.platform_profile import DEBIAN, ALMALINUX


@dataclass(frozen=True)
class MountEntry:
    mount_id: int
    parent_id: int
    device: str
    root: str
    target: str
    options: frozenset
    optional: tuple
    filesystem: str
    super_options: frozenset


def decode_mount_path(value):
    """Decode mountinfo octal path escapes."""

    return re.sub(
        r"\\([0-7]{3})",
        lambda match: chr(
            int(match.group(1), 8)
        ),
        value,
    )


def parse_mountinfo(content):
    """Parse kernel mount information or fail closed."""

    if type(content) is not str or not content.strip():
        raise ValueError("Empty mount information")

    entries = []
    identifiers = set()

    for line in content.splitlines():

        fields = line.split()

        if fields.count("-") != 1:
            raise ValueError("Invalid mount separator")

        separator = fields.index("-")

        if separator < 6:
            raise ValueError("Incomplete mount entry")

        if len(fields) != separator + 4:
            raise ValueError("Invalid filesystem fields")

        if not fields[0].isdigit():
            raise ValueError("Invalid mount identifier")

        if not fields[1].isdigit():
            raise ValueError("Invalid parent identifier")

        if not re.fullmatch(
            r"[0-9]+:[0-9]+", fields[2]
        ):
            raise ValueError("Invalid device identifier")

        mount_id = int(fields[0])

        if mount_id <= 0 or mount_id in identifiers:
            raise ValueError("Duplicate or invalid mount ID")

        identifiers.add(mount_id)

        root = decode_mount_path(fields[3])
        target = decode_mount_path(fields[4])

        filesystem = fields[separator + 1]

        namespace_root = (
            filesystem == "nsfs"
            and re.fullmatch(
                r"(?:cgroup|ipc|mnt|net|pid|pid_for_children|"
                r"time|time_for_children|user|uts):"
                r"\[[1-9][0-9]*\]",
                root,
            ) is not None
        )

        if not root.startswith("/") and not namespace_root:
            raise ValueError("Invalid mount root")

        if not target.startswith("/"):
            raise ValueError("Invalid mount target")

        if "\x00" in root or "\x00" in target:
            raise ValueError("Invalid mount path")

        entries.append(
            MountEntry(
                mount_id=mount_id,
                parent_id=int(fields[1]),
                device=fields[2],
                root=root,
                target=target,
                options=frozenset(
                    fields[5].split(",")
                ),
                optional=tuple(
                    fields[6:separator]
                ),
                filesystem=fields[separator + 1],
                super_options=frozenset(
                    fields[separator + 3].split(",")
                ),
            )
        )

    if not any(
        entry.target == "/" for entry in entries
    ):
        raise ValueError("Missing root mount")

    return tuple(entries)


@dataclass(frozen=True)
class MountIdentity:
    mount_id: int
    device: str


def descriptor_identity(fd):
    content = Path(
        f"/proc/self/fdinfo/{fd}"
    ).read_text()

    values = [
        line.split(":", 1)[1].strip()
        for line in content.splitlines()
        if line.startswith("mnt_id:")
    ]

    if len(values) != 1 or not re.fullmatch(
        r"[1-9][0-9]*", values[0]
    ):
        raise ValueError("Invalid descriptor mount ID")

    device = os.fstat(fd).st_dev

    return MountIdentity(
        mount_id=int(values[0]),
        device=f"{os.major(device)}:{os.minor(device)}",
    )


def open_directory(path):
    """Open absolute directories without following symlinks."""

    flags = (
        os.O_RDONLY
        | os.O_DIRECTORY
        | os.O_NOFOLLOW
        | os.O_CLOEXEC
    )

    fd = os.open("/", flags)

    try:
        for component in path.split("/")[1:]:
            if component in ("", ".", ".."):
                raise ValueError("Invalid directory path")

            child = os.open(
                component, flags, dir_fd=fd
            )

            os.close(fd)
            fd = child

        return fd

    except BaseException:
        os.close(fd)
        raise


def ancestor_ids(entry, entries):
    """Return mount ancestors; reject cyclic ancestry."""

    index = {
        item.mount_id: item
        for item in entries
    }

    seen = {entry.mount_id}
    ancestors = set()
    parent = entry.parent_id

    while parent in index:
        if parent in seen:
            raise ValueError("Cyclic mount hierarchy")

        seen.add(parent)
        ancestors.add(parent)
        parent = index[parent].parent_id

    return ancestors


def select_active_mount(matches, identity, entries):
    if type(identity) is not MountIdentity:
        raise ValueError("Missing active mount identity")

    selected = [
        item for item in matches
        if item.mount_id == identity.mount_id
        and item.device == identity.device
    ]

    if len(selected) != 1:
        raise ValueError("Active mount identity mismatch")

    active = selected[0]
    ancestors = ancestor_ids(active, entries)

    covered = {
        item.mount_id for item in matches
        if item.mount_id != active.mount_id
    }

    if not covered.issubset(ancestors):
        raise ValueError("Ambiguous mount stack")

    return active, covered


def unsafe_nested_mounts(
    *, active, covered, entries
):
    """Ignore only descendants of proven covered mounts."""

    unsafe = []

    for entry in entries:
        if entry.mount_id == active.mount_id:
            continue

        ancestors = ancestor_ids(entry, entries)

        if active.mount_id in ancestors:
            unsafe.append(entry)
            continue

        if entry.target.startswith(active.target + "/"):
            if not ancestors.intersection(covered):
                unsafe.append(entry)

    return unsafe


def required_mounts(profile):

    if profile is DEBIAN:
        return (
            "/run",
            "/etc/bind",
            "/var/cache/bind",
            "/var/lib/bind",
        )

    if profile is ALMALINUX:
        return ("/run",)

    raise ValueError("Unsupported runtime profile")


def evaluate_filesystem_gate(
    *, profile, mountinfo, identities=None
):
    """Check mount topology without modifying the system."""

    result = {
        "status": "BLOCKED",
        "reasons": [],
        "verified_mounts": [],
        "filesystem_gate_passed": False,
        "runtime_authorized": False,
        "installation_authorized": False,
        "production_authorized": False,
        "command_executed": False,
    }

    reasons = result["reasons"]

    try:
        required = required_mounts(profile)
    except ValueError:
        reasons.append("INVALID_PLATFORM_PROFILE")
        return result

    try:
        entries = parse_mountinfo(mountinfo)
    except ValueError:
        reasons.append("INVALID_MOUNT_INFORMATION")
        return result

    for entry in entries:

        if any(
            field.startswith((
                "shared:",
                "master:",
                "propagate_from:",
            ))
            for field in entry.optional
        ):
            reasons.append(
                f"NONPRIVATE_MOUNT:{entry.target}"
            )

    required_options = {
        "rw",
        "nosuid",
        "nodev",
        "noexec",
    }

    devices = set()

    for target in required:

        matches = [
            entry for entry in entries
            if entry.target == target
        ]

        covered = set()

        if identities is None:
            if len(matches) != 1:
                reasons.append(
                    f"MISSING_OR_AMBIGUOUS_MOUNT:{target}"
                )
                continue

            entry = matches[0]

        else:
            try:
                entry, covered = select_active_mount(
                    matches,
                    identities.get(target),
                    entries,
                )
            except (ValueError, AttributeError):
                reasons.append(
                    f"ACTIVE_MOUNT_IDENTITY_INVALID:{target}"
                )
                continue

        valid = True

        if entry.filesystem != "tmpfs":
            reasons.append(
                f"NOT_TMPFS:{target}"
            )
            valid = False

        if entry.root != "/":
            reasons.append(
                f"NONROOT_MOUNT_SOURCE:{target}"
            )
            valid = False

        if not required_options.issubset(
            entry.options
        ):
            reasons.append(
                f"UNSAFE_MOUNT_OPTIONS:{target}"
            )
            valid = False

        if (
            "rw" not in entry.super_options
            or "ro" in entry.options
            or "ro" in entry.super_options
        ):
            reasons.append(
                f"READONLY_OR_CONFLICTING_MOUNT:{target}"
            )
            valid = False

        aliases = [
            item for item in entries
            if item.device == entry.device
            and item.mount_id != entry.mount_id
        ]

        if aliases or entry.device in devices:
            reasons.append(
                f"ALIASED_MOUNT_DEVICE:{target}"
            )
            valid = False

        devices.add(entry.device)

        try:
            nested = unsafe_nested_mounts(
                active=entry,
                covered=covered,
                entries=entries,
            )
        except ValueError:
            reasons.append(
                f"INVALID_MOUNT_HIERARCHY:{target}"
            )
            continue

        if nested:
            reasons.append(
                f"UNEXPECTED_NESTED_MOUNT:{target}"
            )
            valid = False

        if valid:
            result["verified_mounts"].append(
                target
            )

    if not reasons:
        result["status"] = "PASS"
        result["filesystem_gate_passed"] = True

    return result


def inspect_filesystem_gate(*, profile):
    """Verify live mounts using open directory descriptors."""

    descriptors = {}
    identities = {}

    try:
        targets = required_mounts(profile)

        for target in targets:
            fd = open_directory(target)
            descriptors[target] = fd
            identities[target] = descriptor_identity(fd)

        mountinfo = Path(
            "/proc/self/mountinfo"
        ).read_text(encoding="utf-8")

        result = evaluate_filesystem_gate(
            profile=profile,
            mountinfo=mountinfo,
            identities=identities,
        )

        for target, fd in descriptors.items():

            if descriptor_identity(fd) != identities[target]:
                raise ValueError("Mount identity changed")

            current = open_directory(target)

            try:
                if descriptor_identity(current) != identities[target]:
                    raise ValueError("Active mount changed")
            finally:
                os.close(current)

        return result

    except (OSError, UnicodeError, ValueError):
        return evaluate_filesystem_gate(
            profile=profile,
            mountinfo=None,
        )

    finally:
        for fd in descriptors.values():
            os.close(fd)
