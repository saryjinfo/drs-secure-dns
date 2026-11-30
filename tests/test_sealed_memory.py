"""Linux sealed memory security regression tests."""

import errno
import fcntl
import os
import subprocess
import unittest

from core.sealed_memory import (
    MAX_MEMORY_SIZE,
    REQUIRED_SEALS,
    descriptor_path,
    sealed_public_memory,
)


class SealedMemoryTests(unittest.TestCase):

    def test_valid_content(self):
        data = b"synthetic public certificate"

        with sealed_public_memory(data) as fd:
            self.assertEqual(
                os.pread(fd, len(data), 0),
                data,
            )

    def test_all_seals_present(self):
        with sealed_public_memory(b"test") as fd:
            actual = fcntl.fcntl(
                fd,
                fcntl.F_GET_SEALS,
            )

            self.assertEqual(
                actual & REQUIRED_SEALS,
                REQUIRED_SEALS,
            )

    def test_write_rejected(self):
        with sealed_public_memory(b"test") as fd:
            with self.assertRaises(OSError) as exc:
                os.pwrite(fd, b"x", 0)

            self.assertEqual(exc.exception.errno, errno.EPERM)

    def test_shrink_rejected(self):
        with sealed_public_memory(b"test") as fd:
            with self.assertRaises(OSError) as exc:
                os.ftruncate(fd, 1)

            self.assertEqual(exc.exception.errno, errno.EPERM)

    def test_growth_rejected(self):
        with sealed_public_memory(b"test") as fd:
            with self.assertRaises(OSError) as exc:
                os.ftruncate(fd, 4096)

            self.assertEqual(exc.exception.errno, errno.EPERM)

    def test_empty_input_rejected(self):
        with self.assertRaises(ValueError):
            with sealed_public_memory(b""):
                self.fail("Empty data accepted")

    def test_oversized_input_rejected(self):
        with self.assertRaises(ValueError):
            with sealed_public_memory(
                b"x" * (MAX_MEMORY_SIZE + 1)
            ):
                self.fail("Oversized data accepted")

    def test_invalid_input_type_rejected(self):
        with self.assertRaises(ValueError):
            with sealed_public_memory("invalid"):
                self.fail("Text input accepted")

    def test_descriptor_closed_after_use(self):
        with sealed_public_memory(b"test") as fd:
            self.assertGreaterEqual(fd, 0)

        with self.assertRaises(OSError) as exc:
            os.fstat(fd)

        self.assertEqual(exc.exception.errno, errno.EBADF)

    def test_descriptor_closed_after_exception(self):
        fd = None

        with self.assertRaisesRegex(RuntimeError, "synthetic"):
            with sealed_public_memory(b"test") as opened:
                fd = opened
                raise RuntimeError("synthetic")

        self.assertIsNotNone(fd)

        with self.assertRaises(OSError) as exc:
            os.fstat(fd)

        self.assertEqual(exc.exception.errno, errno.EBADF)

    def test_descriptor_not_inheritable_by_default(self):
        with sealed_public_memory(b"test") as fd:
            self.assertFalse(os.get_inheritable(fd))

    def test_unsealed_descriptor_rejected(self):
        fd = os.memfd_create(
            "synthetic",
            os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
        )

        try:
            with self.assertRaises(ValueError):
                descriptor_path(fd)
        finally:
            os.close(fd)

    def test_explicit_subprocess_descriptor(self):
        data = b"synthetic public certificate"

        with sealed_public_memory(data) as fd:
            result = subprocess.run(
                ["/usr/bin/cat", descriptor_path(fd)],
                pass_fds=(fd,),
                capture_output=True,
                check=True,
                timeout=5,
            )

            self.assertEqual(result.stdout, data)

    def test_invalid_descriptor_rejected(self):
        for value in (None, True, -1, "5"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    descriptor_path(value)


if __name__ == "__main__":
    unittest.main()
