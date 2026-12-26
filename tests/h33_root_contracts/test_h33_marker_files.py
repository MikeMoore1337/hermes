"""Root-only tests of isolated marker file primitives; no production host."""
from __future__ import annotations

import hashlib
import os
import signal
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import h33_marker_files as marker
from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class MarkerFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-marker-fixture-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.host, self.archive, self.pins = (root / n for n in ("host", "archive", "pins"))
        for p in (self.host, self.archive, self.pins):
            p.mkdir(mode=0o700)
        self.h, self.a, self.p = (os.open(path, os.O_RDONLY | os.O_DIRECTORY) for path in
                                  (self.host, self.archive, self.pins))
        for fd in (self.h, self.a, self.p):
            self.addCleanup(os.close, fd)
        self.guard = b"reviewed guard\n"
        files.create(self.h, marker.HOST_GUARD, self.guard)
        files.create(self.p, marker.PIN_GUARD, self.guard)
        files.create(self.p, "capacity-1031-cutover.pending", b"CAPACITY_1031\n")
        self.name = "hermes-h454-personal-1023-cutover.pending"
        self.value = b"historical marker\n"
        files.create(self.h, self.name, self.value)
        info = os.stat(self.name, dir_fd=self.h, follow_symlinks=False)
        self.expected = (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns)
        self.digest = hashlib.sha256(self.value).hexdigest()

    def move(self, to_archive=True):
        marker.move_marker(self.h, self.a, self.p, self.name, self.digest,
                           self.guard, self.expected, to_archive=to_archive)

    def test_round_trip_retains_inode_content_and_both_guards(self):
        self.move()
        self.assertFalse((self.host / self.name).exists())
        self.assertEqual((self.archive / self.name).read_bytes(), self.value)
        self.assertEqual((self.archive / self.name).stat().st_ino, self.expected[1])
        self.move(False)
        self.assertFalse((self.archive / self.name).exists())
        self.assertEqual((self.host / self.name).read_bytes(), self.value)
        self.assertEqual((self.host / self.name).stat().st_ino, self.expected[1])
        self.assertEqual((self.host / marker.HOST_GUARD).read_bytes(), self.guard)
        self.assertEqual((self.pins / marker.PIN_GUARD).read_bytes(), self.guard)

    def test_interruption_after_link_keeps_both_and_can_be_explicitly_recovered(self):
        original_unlink = marker.os.unlink
        def fail(name, *args, **kwargs):
            if name == self.name:
                raise OSError("simulated interruption")
            return original_unlink(name, *args, **kwargs)
        with patch.object(marker.os, "unlink", side_effect=fail), self.assertRaises(OSError):
            self.move()
        self.assertEqual((self.host / self.name).stat().st_ino, (self.archive / self.name).stat().st_ino)
        self.assertEqual((self.host / self.name).stat().st_nlink, 2)
        self.move(False)
        self.assertEqual((self.host / self.name).read_bytes(), self.value)
        self.assertFalse((self.archive / self.name).exists())

    def test_sigkill_after_link_preserves_recoverable_exact_marker(self):
        pid = os.fork()
        if pid == 0:
            try:
                link = marker.os.link
                def die(*args, **kwargs):
                    link(*args, **kwargs)
                    os.kill(os.getpid(), signal.SIGKILL)
                with patch.object(marker.os, "link", side_effect=die):
                    self.move()
            finally:
                os._exit(3)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        self.assertEqual((self.host / self.name).stat().st_ino, (self.archive / self.name).stat().st_ino)
        self.move(False)
        self.assertEqual((self.host / self.name).read_bytes(), self.value)

    def test_foreign_collision_is_never_overwritten(self):
        files.create(self.a, self.name, self.value)
        with self.assertRaises(Hold):
            self.move()
        self.assertEqual((self.host / self.name).read_bytes(), self.value)
        self.assertEqual((self.archive / self.name).read_bytes(), self.value)
        self.assertNotEqual((self.host / self.name).stat().st_ino, (self.archive / self.name).stat().st_ino)

    def test_changed_marker_and_missing_guard_fail_closed(self):
        (self.host / self.name).write_bytes(b"changed marker\n")
        with self.assertRaises(Hold):
            self.move()
        self.assertFalse((self.archive / self.name).exists())
        (self.pins / marker.PIN_GUARD).unlink()
        with self.assertRaises((Hold, FileNotFoundError)):
            self.move()
        self.assertTrue((self.host / self.name).exists())

    def test_same_bytes_at_different_inode_are_not_accepted(self):
        old = self.host / self.name
        old.rename(self.host / "held-original")
        files.create(self.h, self.name, self.value)
        with self.assertRaises(Hold):
            self.move()
        self.assertEqual(old.read_bytes(), self.value)
        self.assertFalse((self.archive / self.name).exists())

    def test_symlink_and_invalid_names_are_never_followed(self):
        (self.host / self.name).unlink()
        os.symlink("/etc/passwd", self.host / self.name)
        with self.assertRaises((Hold, OSError)):
            self.move()
        with self.assertRaises(Hold):
            marker.move_marker(self.h, self.a, self.p, "../etc/passwd", self.digest,
                               self.guard, self.expected, to_archive=True)
        self.assertTrue((self.host / self.name).is_symlink())

    def test_missing_both_copies_fails_closed(self):
        (self.host / self.name).unlink()
        with self.assertRaisesRegex(Hold, "MARKER_MISSING"):
            self.move()
        self.assertFalse((self.archive / self.name).exists())


    def test_guard_lost_after_link_prevents_unlink_and_allows_explicit_restore(self):
        sync = marker.os.fsync

        def drop_guard(fd):
            result = sync(fd)
            if fd == self.a and (self.pins / marker.PIN_GUARD).exists():
                (self.pins / marker.PIN_GUARD).unlink()
            return result

        with patch.object(marker.os, "fsync", side_effect=drop_guard), self.assertRaises((Hold, FileNotFoundError)):
            self.move()
        self.assertEqual((self.host / self.name).stat().st_ino, (self.archive / self.name).stat().st_ino)
        files.create(self.p, marker.PIN_GUARD, self.guard)
        self.move(False)
        self.assertEqual((self.host / self.name).read_bytes(), self.value)
        self.assertFalse((self.archive / self.name).exists())

    def test_unacknowledged_source_fsync_keeps_archive_for_explicit_restore(self):
        sync = marker.os.fsync

        def fail_host_sync(fd):
            if fd == self.h:
                raise OSError("synthetic fsync failure after unlink")
            return sync(fd)

        with patch.object(marker.os, "fsync", side_effect=fail_host_sync), self.assertRaises(OSError):
            self.move()
        self.assertFalse((self.host / self.name).exists())
        self.assertEqual((self.archive / self.name).read_bytes(), self.value)
        self.move(False)
        self.assertEqual((self.host / self.name).read_bytes(), self.value)
        self.assertFalse((self.archive / self.name).exists())


    def test_aliasing_guard_and_archive_directories_is_refused(self):
        with self.assertRaisesRegex(Hold, "MARKER_FILESYSTEM_INVALID"):
            marker.move_marker(self.h, self.a, self.a, self.name, self.digest,
                               self.guard, self.expected, to_archive=True)
        self.assertEqual((self.host / self.name).read_bytes(), self.value)
        self.assertFalse((self.archive / self.name).exists())


    def set_plan(self):
        second = "hermes-h454-personal-1035-cutover.pending"
        files.create(self.h, second, b"second marker\n")
        info = os.stat(second, dir_fd=self.h, follow_symlinks=False)
        return {self.name: (self.digest, self.expected),
                second: (hashlib.sha256(b"second marker\n").hexdigest(),
                         (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns))}

    def transfer_set(self, plan, to_archive):
        marker.move_marker_set(self.h, self.a, self.p, plan, self.guard, to_archive=to_archive)

    def test_complete_set_round_trip_keeps_guards_and_exact_markers(self):
        plan = self.set_plan()
        self.transfer_set(plan, True)
        self.assertTrue(all(not (self.host / n).exists() and (self.archive / n).exists() for n in plan))
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())
        self.transfer_set(plan, False)
        self.assertTrue(all((self.host / n).exists() and not (self.archive / n).exists() for n in plan))
        self.assertTrue((self.pins / "capacity-1031-cutover.pending").exists())

    def test_interrupted_set_keeps_guards_and_explicit_restore_recovers_all(self):
        plan = self.set_plan()
        original = marker.move_marker
        calls = []
        def stop_after_one(*args, **kwargs):
            if calls:
                raise OSError("synthetic interruption between markers")
            result = original(*args, **kwargs)
            calls.append(args[3])
            return result
        with patch.object(marker, "move_marker", side_effect=stop_after_one), self.assertRaises(OSError):
            self.transfer_set(plan, True)
        self.assertEqual(len(calls), 1)
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())
        self.transfer_set(plan, False)
        self.assertTrue(all((self.host / n).exists() and not (self.archive / n).exists() for n in plan))

    def test_foreign_pending_file_blocks_before_any_marker_move(self):
        plan = self.set_plan()
        foreign = self.host / "hermes-h454-foreign_UNEXPECTED-cutover.pending"
        foreign.write_bytes(b"foreign")
        with self.assertRaisesRegex(Hold, "MARKER_SET_DRIFT"):
            self.transfer_set(plan, True)
        self.assertTrue(all((self.host / n).exists() for n in plan))
        self.assertEqual(foreign.read_bytes(), b"foreign")

    def test_changed_later_member_blocks_whole_set_before_any_move(self):
        plan = self.set_plan()
        second = next(n for n in plan if n != self.name)
        (self.host / second).write_bytes(b"tampered")
        with self.assertRaises(Hold):
            self.transfer_set(plan, True)
        self.assertTrue((self.host / self.name).exists())
        self.assertFalse((self.archive / self.name).exists())

    def test_capacity_marker_is_required_even_with_other_guards(self):
        plan = self.set_plan()
        (self.pins / "capacity-1031-cutover.pending").unlink()
        with self.assertRaises((Hold, FileNotFoundError)):
            self.transfer_set(plan, True)
        self.assertTrue(all((self.host / n).exists() for n in plan))


if __name__ == "__main__":
    unittest.main()
