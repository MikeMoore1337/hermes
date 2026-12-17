"""Isolated kernel check for cold-restore overlay origin portability.

Synthetic directories only. This is not a Docker/VPS recovery rehearsal.
Run explicitly on a disposable GitHub-hosted pull-request runner.
"""
from __future__ import annotations

import ctypes
import errno
import os
from pathlib import Path
import stat
import tempfile
import unittest


ENABLED = (
    os.name == "posix"
    and getattr(os, "geteuid", lambda: -1)() == 0
    and os.environ.get("HERMES_CI_OVERLAY_FIXTURE") == "1"
    and os.environ.get("GITHUB_ACTIONS") == "true"
    and os.environ.get("GITHUB_EVENT_NAME") == "pull_request"
    and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
)


@unittest.skipUnless(ENABLED, "NOT_RUN: disposable hosted Linux PR runner required")
class OverlayOriginFixture(unittest.TestCase):
    def test_indexed_upper_rejects_different_lower_even_with_identical_files(self):
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                               ctypes.c_ulong, ctypes.c_char_p]
        libc.mount.restype = ctypes.c_int
        libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
        libc.umount2.restype = ctypes.c_int

        with tempfile.TemporaryDirectory(prefix="h33-origin-fixture-") as tmp:
            root = Path(tmp)
            lower_a, lower_b = root / "lower-a", root / "lower-b"
            upper, work, merged = root / "upper", root / "work", root / "merged"
            for directory in (lower_a, lower_b, upper, work, merged):
                directory.mkdir(mode=0o700)
            for lower in (lower_a, lower_b):
                (lower / "payload").write_bytes(b"synthetic-image-content\n")
            self.assertEqual((lower_a / "payload").read_bytes(),
                             (lower_b / "payload").read_bytes())
            self.assertNotEqual(lower_a.stat().st_ino, lower_b.stat().st_ino)

            def mount(lower):
                options = f"lowerdir={lower},upperdir={upper},workdir={work},index=on"
                ctypes.set_errno(0)
                status = libc.mount(b"overlay", os.fsencode(merged), b"overlay",
                                    0, os.fsencode(options))
                return status, ctypes.get_errno()

            def unmount():
                ctypes.set_errno(0)
                if libc.umount2(os.fsencode(merged), 0) != 0:
                    raise OSError(ctypes.get_errno(), "synthetic overlay unmount failed")

            status, error = mount(lower_a)
            if status != 0 and error in (errno.EPERM, errno.EACCES, errno.ENODEV,
                                         errno.EOPNOTSUPP):
                self.skipTest("NOT_RUN: hosted runner lacks required overlay mount capability")
            self.assertEqual(status, 0, f"synthetic initial overlay mount failed: errno={error}")
            mounted = True
            try:
                try:
                    origin = os.getxattr(upper, "trusted.overlay.origin")
                except OSError as exc:
                    if exc.errno in (errno.ENODATA, errno.ENOTSUP, errno.EOPNOTSUPP):
                        self.skipTest("NOT_RUN: runner did not expose overlay origin metadata")
                    raise
                self.assertTrue(origin, "indexed upper must carry a lower-origin identity")
                unmount()
                mounted = False

                status, error = mount(lower_a)
                self.assertEqual(status, 0, f"same-lower remount failed: errno={error}")
                mounted = True
                self.assertEqual((merged / "payload").read_bytes(), b"synthetic-image-content\n")
                unmount()
                mounted = False

                status, error = mount(lower_b)
                if status == 0:
                    mounted = True
                self.assertNotEqual(status, 0, "upper from one lower was accepted for another")
                self.assertEqual(error, errno.ESTALE,
                                 f"unexpected refusal for changed lower: errno={error}")
                print("H33_SYNTHETIC_OVERLAY_ORIGIN_MISMATCH=ESTALE")
            finally:
                if mounted:
                    unmount()


    def test_redirected_upper_may_resolve_different_lower_data_without_index(self):
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mount.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
                               ctypes.c_ulong, ctypes.c_char_p]
        libc.mount.restype = ctypes.c_int
        libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
        libc.umount2.restype = ctypes.c_int

        with tempfile.TemporaryDirectory(prefix="h33-redirect-fixture-") as tmp:
            root = Path(tmp)
            lower_a, lower_b = root / "lower-a", root / "lower-b"
            upper, work, merged = root / "upper", root / "work", root / "merged"
            for directory in (lower_a, lower_b, upper, work, merged):
                directory.mkdir(mode=0o700)
            for lower, content in ((lower_a, b"synthetic-original"),
                                   (lower_b, b"synthetic-different")):
                (lower / "shared").mkdir()
                (lower / "shared" / "payload").write_bytes(content)
                (lower / "shared" / "payload").chmod(0o640)

            def mount(lower):
                options = (f"lowerdir={lower},upperdir={upper},workdir={work},"
                           "index=off,redirect_dir=on")
                ctypes.set_errno(0)
                status = libc.mount(b"overlay", os.fsencode(merged), b"overlay",
                                    0, os.fsencode(options))
                return status, ctypes.get_errno()

            def unmount():
                ctypes.set_errno(0)
                if libc.umount2(os.fsencode(merged), 0) != 0:
                    raise OSError(ctypes.get_errno(), "synthetic overlay unmount failed")

            status, error = mount(lower_a)
            if status != 0 and error in (errno.EPERM, errno.EACCES, errno.ENODEV,
                                         errno.EOPNOTSUPP):
                self.skipTest("NOT_RUN: hosted runner lacks required overlay mount capability")
            self.assertEqual(status, 0, f"synthetic initial overlay mount failed: errno={error}")
            mounted = True
            try:
                try:
                    os.rename(merged / "shared", merged / "renamed")
                except OSError as exc:
                    if exc.errno in (errno.EXDEV, errno.ENOTSUP, errno.EOPNOTSUPP):
                        self.skipTest("NOT_RUN: runner lacks overlay directory redirect")
                    raise
                self.assertEqual((merged / "renamed" / "payload").read_bytes(),
                                 b"synthetic-original")
                self.assertTrue(os.getxattr(upper / "renamed", "trusted.overlay.redirect"))
                unmount()
                mounted = False

                status, error = mount(lower_a)
                self.assertEqual(status, 0, f"same-lower remount failed: errno={error}")
                mounted = True
                restored = merged / "renamed" / "payload"
                self.assertEqual(restored.read_bytes(), b"synthetic-original")
                self.assertEqual(stat.S_IMODE(restored.stat().st_mode), 0o640)
                unmount()
                mounted = False

                status, error = mount(lower_b)
                if status != 0 and error == errno.ESTALE:
                    print("H33_SYNTHETIC_REDIRECTED_UPPER=REFUSED_ESTALE")
                    return
                self.assertEqual(status, 0, f"synthetic remount failed: errno={error}")
                mounted = True
                self.assertEqual((merged / "renamed" / "payload").read_bytes(),
                                 b"synthetic-different")
                print("H33_SYNTHETIC_REDIRECTED_UPPER=DIFFERENT_LOWER_DATA")
            finally:
                if mounted:
                    unmount()


if __name__ == "__main__":
    unittest.main()
