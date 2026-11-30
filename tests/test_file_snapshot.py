"""Secure public certificate snapshot regression tests."""

import hashlib
import os
import stat
import tempfile
import unittest

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from core.file_snapshot import (
    MAX_FILE_SIZE,
    read_public_snapshot,
    validate_directory,
    validate_path,
    validate_public_file,
)


class SnapshotPolicyTests(unittest.TestCase):

    def test_relative_path_rejected(self):
        with self.assertRaises(ValueError):
            validate_path("cert1.pem")

    def test_parent_traversal_rejected(self):
        with self.assertRaises(ValueError):
            validate_path("/root/../etc/cert1.pem")

    def test_private_filename_rejected(self):
        with self.assertRaises(ValueError):
            validate_path("/root/privkey1.pem")

    def test_nonroot_directory_rejected(self):
        info = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o700,
            st_uid=1000,
        )

        with self.assertRaises(ValueError):
            validate_directory(info)

    def test_writable_directory_rejected(self):
        info = SimpleNamespace(
            st_mode=stat.S_IFDIR | 0o777,
            st_uid=0,
        )

        with self.assertRaises(ValueError):
            validate_directory(info)

    def test_nonroot_file_rejected(self):
        info = SimpleNamespace(
            st_mode=stat.S_IFREG | 0o600,
            st_uid=1000,
        )

        with self.assertRaises(ValueError):
            validate_public_file(info)


@unittest.skipUnless(
    os.geteuid() == 0,
    "Root required for secure ownership fixtures",
)
class SnapshotRuntimeTests(unittest.TestCase):

    def setUp(self):
        self.work = tempfile.TemporaryDirectory(
            prefix="drs-snapshot-test-",
            dir="/root",
        )

        self.addCleanup(self.work.cleanup)

        self.base = Path(self.work.name)
        self.path = self.base / "cert1.pem"

        self.path.write_bytes(b"synthetic public data")
        self.path.chmod(0o600)

    def test_valid_snapshot(self):
        result = read_public_snapshot(self.path)

        self.assertEqual(
            result.data,
            b"synthetic public data",
        )

        self.assertEqual(
            result.sha256,
            hashlib.sha256(result.data).hexdigest(),
        )

    def test_file_symlink_rejected(self):
        link = self.base / "cert2.pem"
        link.symlink_to(self.path)

        with self.assertRaises(OSError):
            read_public_snapshot(link)

    def test_directory_symlink_rejected(self):
        target = self.base / "real"
        target.mkdir()

        certificate = target / "cert1.pem"
        certificate.write_bytes(b"test")

        link = self.base / "alias"
        link.symlink_to(target)

        with self.assertRaises(OSError):
            read_public_snapshot(link / "cert1.pem")

    def test_writable_file_rejected(self):
        self.path.chmod(0o666)

        with self.assertRaises(ValueError):
            read_public_snapshot(self.path)

    def test_writable_parent_rejected(self):
        self.base.chmod(0o777)

        try:
            with self.assertRaises(ValueError):
                read_public_snapshot(self.path)
        finally:
            self.base.chmod(0o700)

    def test_hardlink_rejected(self):
        os.link(
            self.path,
            self.base / "cert2.pem",
        )

        with self.assertRaises(ValueError):
            read_public_snapshot(self.path)

    def test_empty_file_rejected(self):
        self.path.write_bytes(b"")

        with self.assertRaises(ValueError):
            read_public_snapshot(self.path)

    def test_oversized_file_rejected(self):
        self.path.write_bytes(
            b"x" * (MAX_FILE_SIZE + 1)
        )

        with self.assertRaises(ValueError):
            read_public_snapshot(self.path)

    def test_fifo_rejected_without_blocking(self):
        fifo = self.base / "cert2.pem"
        os.mkfifo(fifo, 0o600)

        with self.assertRaises(ValueError):
            read_public_snapshot(fifo)

    def test_modification_during_read_rejected(self):
        original_read = os.read
        changed = False

        def modified_read(fd, size):
            nonlocal changed

            data = original_read(fd, size)

            if data and not changed:
                changed = True

                with self.path.open("ab") as stream:
                    stream.write(b"changed")

            return data

        with patch(
            "core.file_snapshot.os.read",
            side_effect=modified_read,
        ):
            with self.assertRaises(ValueError):
                read_public_snapshot(self.path)

    def test_replacement_during_read_rejected(self):
        original_read = os.read
        changed = False

        def replaced_read(fd, size):
            nonlocal changed

            data = original_read(fd, size)

            if data and not changed:
                changed = True

                replacement = self.base / "replacement"
                replacement.write_bytes(b"replacement")
                replacement.chmod(0o600)

                os.replace(replacement, self.path)

            return data

        with patch(
            "core.file_snapshot.os.read",
            side_effect=replaced_read,
        ):
            with self.assertRaises(ValueError):
                read_public_snapshot(self.path)


if __name__ == "__main__":
    unittest.main()
