import unittest
from unittest.mock import patch

from core.platform_profile import (
    DEBIAN,
    ALMALINUX,
)

from core.runtime_filesystem import (
    decode_mount_path,
    parse_mountinfo,
    required_mounts,
    evaluate_filesystem_gate,
    inspect_filesystem_gate,
)


ROOT = (
    "1 0 8:1 / / rw,relatime"
    " - ext4 /dev/test rw\n"
)


def mount(
    identifier,
    target,
    *,
    filesystem="tmpfs",
    options="rw,nosuid,nodev,noexec",
    optional="",
    root="/",
    device=None,
    super_options="rw",
):
    device = device or f"0:{identifier}"

    return (
        f"{identifier} 1 {device} "
        f"{root} {target} {options}"
        f"{optional} - {filesystem} "
        f"tmpfs {super_options}\n"
    )


DEBIAN_MOUNTS = ROOT + "".join(
    mount(number, target)
    for number, target in enumerate(
        required_mounts(DEBIAN), 10
    )
)

ALMA_MOUNTS = ROOT + mount(10, "/run")


class RuntimeFilesystemTests(unittest.TestCase):

    def gate(
        self,
        content=ALMA_MOUNTS,
        profile=ALMALINUX,
    ):
        return evaluate_filesystem_gate(
            profile=profile,
            mountinfo=content,
        )

    def blocked(self, content, reason):
        result = self.gate(content)

        self.assertEqual(
            result["status"], "BLOCKED"
        )

        self.assertIn(
            reason, result["reasons"]
        )

        self.assertFalse(
            result["filesystem_gate_passed"]
        )

    def test_almalinux_pass(self):
        result = self.gate()

        self.assertEqual(
            result["status"], "PASS"
        )

        self.assertEqual(
            result["verified_mounts"], ["/run"]
        )

    def test_debian_pass(self):
        result = self.gate(
            DEBIAN_MOUNTS, DEBIAN
        )

        self.assertEqual(
            result["status"], "PASS"
        )

        self.assertEqual(
            len(result["verified_mounts"]), 4
        )

    def test_missing_mount(self):
        self.blocked(
            ROOT,
            "MISSING_OR_AMBIGUOUS_MOUNT:/run",
        )

    def test_debian_missing_overlay(self):
        result = self.gate(
            ALMA_MOUNTS, DEBIAN
        )

        self.assertEqual(
            result["status"], "BLOCKED"
        )

    def test_non_tmpfs(self):
        self.blocked(
            ROOT + mount(
                10, "/run", filesystem="ext4"
            ),
            "NOT_TMPFS:/run",
        )

    def test_missing_mount_options(self):
        for option in (
            "nosuid", "nodev", "noexec"
        ):
            options = ",".join(
                item for item in (
                    "rw", "nosuid",
                    "nodev", "noexec",
                )
                if item != option
            )

            self.blocked(
                ROOT + mount(
                    10, "/run",
                    options=options,
                ),
                "UNSAFE_MOUNT_OPTIONS:/run",
            )

    def test_readonly_superblock(self):
        self.blocked(
            ROOT + mount(
                10, "/run",
                super_options="ro",
            ),
            "READONLY_OR_CONFLICTING_MOUNT:/run",
        )

    def test_shared_mount(self):
        self.blocked(
            ROOT + mount(
                10, "/run",
                optional=" shared:7",
            ),
            "NONPRIVATE_MOUNT:/run",
        )

    def test_slave_mount(self):
        self.blocked(
            ROOT + mount(
                10, "/run",
                optional=" master:7",
            ),
            "NONPRIVATE_MOUNT:/run",
        )

    def test_shared_root(self):
        content = ROOT.replace(
            " - ext4", " shared:1 - ext4"
        ) + mount(10, "/run")

        self.blocked(
            content,
            "NONPRIVATE_MOUNT:/",
        )

    def test_nested_mount(self):
        self.blocked(
            ALMA_MOUNTS + mount(
                11, "/run/unsafe"
            ),
            "UNEXPECTED_NESTED_MOUNT:/run",
        )

    def test_stacked_mount(self):
        self.blocked(
            ALMA_MOUNTS + mount(
                11, "/run"
            ),
            "MISSING_OR_AMBIGUOUS_MOUNT:/run",
        )

    def test_bind_mount_subdirectory(self):
        self.blocked(
            ROOT + mount(
                10, "/run",
                root="/unsafe",
            ),
            "NONROOT_MOUNT_SOURCE:/run",
        )

    def test_aliased_device(self):
        self.blocked(
            ALMA_MOUNTS + mount(
                11, "/elsewhere",
                device="0:10",
            ),
            "ALIASED_MOUNT_DEVICE:/run",
        )

    def test_invalid_mountinfo(self):
        for content in (
            None, "", "broken",
            ROOT + ROOT,
            mount(10, "/run"),
        ):
            self.blocked(
                content,
                "INVALID_MOUNT_INFORMATION",
            )

    def test_invalid_profile(self):
        result = self.gate(
            profile=None
        )

        self.assertEqual(
            result["status"], "BLOCKED"
        )

        self.assertIn(
            "INVALID_PLATFORM_PROFILE",
            result["reasons"],
        )

    def test_path_decoding(self):
        self.assertEqual(
            decode_mount_path(
                r"/tmp/test\040directory"
            ),
            "/tmp/test directory",
        )

    def test_no_authorization(self):
        for result in (
            self.gate(),
            self.gate(ROOT),
        ):
            for key in (
                "runtime_authorized",
                "installation_authorized",
                "production_authorized",
                "command_executed",
            ):
                self.assertIs(
                    result[key], False
                )

    def test_nsfs_network_root(self):
        content = ROOT + (
            "1541 1 0:5 net:[4026531833] "
            "/run/docker/netns/default rw "
            "shared:1279 - nsfs nsfs rw\\n"
        )

        entries = parse_mountinfo(content)

        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[1].filesystem, "nsfs")
        self.assertEqual(
            entries[1].root, "net:[4026531833]"
        )

    def test_nsfs_namespace_types(self):
        for kind in (
            "cgroup", "ipc", "mnt", "net",
            "pid", "pid_for_children",
            "time", "time_for_children",
            "user", "uts",
        ):
            with self.subTest(kind=kind):
                content = ROOT + mount(
                    10,
                    "/namespace",
                    filesystem="nsfs",
                    root=f"{kind}:[12345]",
                )

                self.assertEqual(
                    len(parse_mountinfo(content)), 2
                )

    def test_nsfs_invalid_roots(self):
        for root in (
            "net:[0]",
            "net:[-1]",
            "net:[]",
            "unknown:[123]",
            "relative",
        ):
            with self.subTest(root=root):
                content = ROOT + mount(
                    10,
                    "/namespace",
                    filesystem="nsfs",
                    root=root,
                )

                with self.assertRaises(ValueError):
                    parse_mountinfo(content)

    def test_non_nsfs_namespace_root_rejected(self):
        content = ROOT + mount(
            10,
            "/run",
            filesystem="tmpfs",
            root="net:[12345]",
        )

        with self.assertRaises(ValueError):
            parse_mountinfo(content)

    def test_nsfs_shared_mount_still_blocked(self):
        content = ALMA_MOUNTS + mount(
            11,
            "/namespace",
            filesystem="nsfs",
            root="net:[12345]",
            optional=" shared:7",
        )

        self.blocked(
            content,
            "NONPRIVATE_MOUNT:/namespace",
        )

    def test_nsfs_nested_mount_still_blocked(self):
        content = ALMA_MOUNTS + mount(
            11,
            "/run/docker/netns/default",
            filesystem="nsfs",
            root="net:[12345]",
        )

        self.blocked(
            content,
            "UNEXPECTED_NESTED_MOUNT:/run",
        )

    def test_nsfs_cannot_replace_tmpfs(self):
        content = ROOT + mount(
            10,
            "/run",
            filesystem="nsfs",
            root="net:[12345]",
        )

        self.blocked(
            content,
            "NOT_TMPFS:/run",
        )

    def stacked_fixture(self):
        return (
            ROOT
            + mount(10, "/run")
            + mount(11, "/run/credentials").replace(
                "11 1 ", "11 10 ", 1
            )
            + mount(
                12,
                "/run/docker/netns/default",
                filesystem="nsfs",
                root="net:[12345]",
            ).replace("12 1 ", "12 10 ", 1)
            + mount(20, "/run").replace(
                "20 1 ", "20 10 ", 1
            )
        )

    def identity_gate(self, content, mount_id=20, device="0:20"):
        from core.runtime_filesystem import MountIdentity

        return evaluate_filesystem_gate(
            profile=ALMALINUX,
            mountinfo=content,
            identities={
                "/run": MountIdentity(
                    mount_id=mount_id,
                    device=device,
                ),
            },
        )

    def test_parent_id_preserved(self):
        entries = parse_mountinfo(
            self.stacked_fixture()
        )

        active = next(
            item for item in entries
            if item.mount_id == 20
        )

        self.assertEqual(active.parent_id, 10)

    def test_covered_mounts_accepted(self):
        result = self.identity_gate(
            self.stacked_fixture()
        )

        self.assertEqual(
            result["status"], "PASS"
        )

    def test_visible_nested_mount_rejected(self):
        content = self.stacked_fixture() + mount(
            21, "/run/unsafe"
        ).replace("21 1 ", "21 20 ", 1)

        result = self.identity_gate(content)

        self.assertEqual(
            result["status"], "BLOCKED"
        )

        self.assertIn(
            "UNEXPECTED_NESTED_MOUNT:/run",
            result["reasons"],
        )

    def test_unrelated_nested_mount_rejected(self):
        content = self.stacked_fixture() + mount(
            21, "/run/unsafe"
        )

        result = self.identity_gate(content)

        self.assertEqual(
            result["status"], "BLOCKED"
        )

    def test_unrelated_stack_rejected(self):
        content = self.stacked_fixture() + mount(
            21, "/run"
        )

        result = self.identity_gate(content)

        self.assertEqual(
            result["status"], "BLOCKED"
        )

    def test_device_mismatch_rejected(self):
        result = self.identity_gate(
            self.stacked_fixture(),
            device="0:999",
        )

        self.assertEqual(
            result["status"], "BLOCKED"
        )

    def test_mount_id_mismatch_rejected(self):
        result = self.identity_gate(
            self.stacked_fixture(),
            mount_id=999,
        )

        self.assertEqual(
            result["status"], "BLOCKED"
        )

    def test_cyclic_topology_rejected(self):
        content = self.stacked_fixture().replace(
            "10 1 0:10 ", "10 20 0:10 ", 1
        )

        result = self.identity_gate(content)

        self.assertEqual(
            result["status"], "BLOCKED"
        )

    def test_covered_shared_mount_rejected(self):
        content = self.stacked_fixture().replace(
            "11 10 0:11 / /run/credentials rw,nosuid,nodev,noexec",
            "11 10 0:11 / /run/credentials rw,nosuid,nodev,noexec shared:7",
            1,
        )

        result = self.identity_gate(content)

        self.assertEqual(
            result["status"], "BLOCKED"
        )

    def test_live_descriptor_identity(self):
        import os

        from core.runtime_filesystem import (
            descriptor_identity,
            open_directory,
        )

        fd = open_directory("/run")

        try:
            identity = descriptor_identity(fd)

            self.assertGreater(identity.mount_id, 0)
            self.assertIn(":", identity.device)
        finally:
            os.close(fd)

    def test_live_mountinfo(self):
        with open(
            "/proc/self/mountinfo",
            encoding="utf-8",
        ) as handle:
            entries = parse_mountinfo(
                handle.read()
            )

        self.assertTrue(entries)

    def test_read_failure(self):
        with patch(
            "core.runtime_filesystem.Path.read_text",
            side_effect=OSError("unavailable"),
        ):
            result = inspect_filesystem_gate(
                profile=ALMALINUX
            )

        self.assertEqual(
            result["status"], "BLOCKED"
        )

        self.assertIn(
            "INVALID_MOUNT_INFORMATION",
            result["reasons"],
        )


if __name__ == "__main__":
    unittest.main()
