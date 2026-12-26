"""Root-only tests of the inert marker journal; no production host."""
from __future__ import annotations

import hashlib
import os
import signal
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import h33_marker_files as marker
from scripts import h33_marker_journal as journal
from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class MarkerJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-marker-journal-")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.host, self.archive, self.pins = (root / n for n in ("host", "archive", "pins"))
        for p in (self.host, self.archive, self.pins):
            p.mkdir(mode=0o700)
        self.h, self.a, self.p = (os.open(path, os.O_RDONLY | os.O_DIRECTORY) for path in
                                  (self.host, self.archive, self.pins))
        for fd in (self.h, self.a, self.p):
            self.addCleanup(os.close, fd)
        files.create(self.p, "capacity-1031-cutover.pending", b"CAPACITY_1031\n")
        self.plan = {}
        for name, value in (("hermes-h454-personal-1023-cutover.pending", b"first\n"),
                            ("hermes-h454-personal-1035-cutover.pending", b"second\n")):
            files.create(self.h, name, value)
            info = os.stat(name, dir_fd=self.h, follow_symlinks=False)
            self.plan[name] = (hashlib.sha256(value).hexdigest(),
                               (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns))

    def seal(self):
        journal.seal_plan(self.a, self.plan)

    def guards(self, resume=False):
        return journal.acquire_guards(self.h, self.a, self.p, self.plan, resume=resume)

    def transfer(self, to_archive):
        journal.transfer(self.h, self.a, self.p, self.plan, to_archive=to_archive)

    def test_sealed_plan_guarded_transfer_and_restore_never_release_guards(self):
        self.seal()
        guard = self.guards()
        self.assertEqual(journal.read_plan(self.a), self.plan)
        self.transfer(True)
        self.assertTrue(all((self.archive / name).exists() for name in self.plan))
        self.transfer(False)
        self.assertTrue(all((self.host / name).exists() for name in self.plan))
        self.assertEqual((self.host / marker.HOST_GUARD).read_bytes(), guard)
        self.assertEqual((self.pins / marker.PIN_GUARD).read_bytes(), guard)

    def test_foreign_guard_is_preserved_before_any_guard_creation(self):
        self.seal()
        files.create(self.h, marker.HOST_GUARD, b"foreign\n")
        with self.assertRaisesRegex(Hold, "FOREIGN_GUARD"):
            self.guards()
        self.assertEqual((self.host / marker.HOST_GUARD).read_bytes(), b"foreign\n")
        self.assertFalse((self.pins / marker.PIN_GUARD).exists())
        self.assertTrue(all((self.host / name).exists() for name in self.plan))

    def test_sigkill_after_first_guard_requires_explicit_resume(self):
        self.seal()
        pid = os.fork()
        if pid == 0:
            try:
                create = journal.files.create
                def die(directory, name, value, **kwargs):
                    result = create(directory, name, value, **kwargs)
                    if name == marker.PIN_GUARD:
                        os.kill(os.getpid(), signal.SIGKILL)
                    return result
                with patch.object(journal.files, "create", side_effect=die):
                    self.guards()
            finally:
                os._exit(3)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())
        self.assertFalse((self.host / marker.HOST_GUARD).exists())
        with self.assertRaisesRegex(Hold, "FOREIGN_GUARD"):
            self.guards()
        self.guards(resume=True)
        self.transfer(True)
        self.transfer(False)
        self.assertTrue(all((self.host / name).exists() for name in self.plan))

    def test_tampered_plan_blocks_before_any_marker_move(self):
        self.seal()
        self.guards()
        (self.archive / journal.PLAN).write_bytes(b"{}\n")
        with self.assertRaises(Hold):
            self.transfer(True)
        self.assertTrue(all((self.host / name).exists() for name in self.plan))
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())

    def test_unexpected_plan_is_rejected_without_guards(self):
        self.seal()
        altered = dict(self.plan)
        altered.pop(next(iter(altered)))
        with self.assertRaisesRegex(Hold, "MARKER_PLAN_DRIFT"):
            journal.acquire_guards(self.h, self.a, self.p, altered, resume=False)
        self.assertFalse((self.pins / marker.PIN_GUARD).exists())
        self.assertFalse((self.host / marker.HOST_GUARD).exists())

    def test_interrupted_set_requires_explicit_restore_and_preserves_guards(self):
        self.seal()
        self.guards()
        original = marker.move_marker
        calls = []
        def stop_after_one(*args, **kwargs):
            if calls:
                raise OSError("synthetic interruption between markers")
            result = original(*args, **kwargs)
            calls.append(args[3])
            return result
        with patch.object(marker, "move_marker", side_effect=stop_after_one), self.assertRaises(OSError):
            self.transfer(True)
        self.assertEqual(len(calls), 1)
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())
        self.transfer(False)
        self.assertTrue(all((self.host / name).exists() for name in self.plan))


    def test_release_requires_all_markers_on_the_requested_side(self):
        self.seal()
        self.guards()
        with self.assertRaisesRegex(Hold, "MARKER_SET_INCOMPLETE"):
            journal.release_guards(self.h, self.a, self.p, self.plan, to_archive=True, resume=False)
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())

    def test_archive_release_is_refused_to_preserve_legacy_replay_guard(self):
        self.seal()
        self.guards()
        self.transfer(True)
        with self.assertRaisesRegex(Hold, "LEGACY_REPLAY_GUARD_REQUIRED"):
            journal.release_guards(self.h, self.a, self.p, self.plan, to_archive=True, resume=False)
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())
        self.assertTrue((self.pins / "capacity-1031-cutover.pending").exists())
        self.assertEqual(journal.read_plan(self.a), self.plan)
        self.assertTrue(all((self.archive / name).exists() for name in self.plan))
        self.transfer(False)
        journal.release_guards(self.h, self.a, self.p, self.plan, to_archive=False, resume=False)
        self.assertTrue(all((self.host / name).exists() for name in self.plan))
        self.assertFalse((self.host / marker.HOST_GUARD).exists())
        self.assertFalse((self.pins / marker.PIN_GUARD).exists())

    def test_sigkill_after_host_guard_unlink_allows_explicit_rearm_and_restore(self):
        self.seal()
        self.guards()
        self.transfer(True)
        self.transfer(False)
        pid = os.fork()
        if pid == 0:
            try:
                unlink = journal.os.unlink
                def die(name, *args, **kwargs):
                    result = unlink(name, *args, **kwargs)
                    if name == marker.HOST_GUARD:
                        os.kill(os.getpid(), signal.SIGKILL)
                    return result
                with patch.object(journal.os, "unlink", side_effect=die):
                    journal.release_guards(self.h, self.a, self.p, self.plan, to_archive=False, resume=False)
            finally:
                os._exit(3)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        self.assertFalse((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())
        journal.rearm_host_guard(self.h, self.a, self.p, self.plan, to_archive=False)
        journal.release_guards(self.h, self.a, self.p, self.plan, to_archive=False, resume=True)
        self.assertTrue(all((self.host / name).exists() for name in self.plan))
        self.assertFalse((self.host / marker.HOST_GUARD).exists())
        self.assertFalse((self.pins / marker.PIN_GUARD).exists())
        self.assertTrue((self.pins / "capacity-1031-cutover.pending").exists())

    def test_lost_pin_guard_never_permits_automatic_rearm(self):
        self.seal()
        self.guards()
        self.transfer(True)
        self.transfer(False)
        journal.release_guards(self.h, self.a, self.p, self.plan, to_archive=False, resume=False)
        with self.assertRaises((Hold, FileNotFoundError)):
            journal.rearm_host_guard(self.h, self.a, self.p, self.plan, to_archive=False)
        self.assertFalse((self.host / marker.HOST_GUARD).exists())

    def test_foreign_pending_file_blocks_guard_release(self):
        self.seal()
        self.guards()
        self.transfer(True)
        (self.host / "hermes-h454-foreign_UNEXPECTED-cutover.pending").write_bytes(b"foreign")
        with self.assertRaisesRegex(Hold, "MARKER_SET_DRIFT"):
            journal.release_guards(self.h, self.a, self.p, self.plan, to_archive=True, resume=False)
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())


    def test_plan_changed_after_host_guard_unlink_keeps_pin_guard(self):
        self.seal()
        self.guards()
        self.transfer(True)
        self.transfer(False)
        sync = journal.os.fsync

        def tamper(fd):
            result = sync(fd)
            if fd == self.h and not (self.host / marker.HOST_GUARD).exists():
                (self.archive / journal.PLAN).write_bytes(b"{}\n")
            return result

        with patch.object(journal.os, "fsync", side_effect=tamper), self.assertRaises(Hold):
            journal.release_guards(self.h, self.a, self.p, self.plan, to_archive=False, resume=False)
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())
        self.assertTrue((self.pins / "capacity-1031-cutover.pending").exists())

    def test_aliasing_guard_and_archive_is_refused_before_guard_changes(self):
        self.seal()
        self.guards()
        self.transfer(True)
        with self.assertRaisesRegex(Hold, "MARKER_FILESYSTEM_INVALID"):
            journal.release_guards(self.h, self.a, self.a, self.plan, to_archive=True, resume=False)
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())


    def test_duplicate_or_noncanonical_plan_is_rejected(self):
        self.seal()
        (self.archive / journal.PLAN).write_bytes(
            b'{"schema":1,"schema":1,"scope":"H33_MARKER_FILES","items":{}}\n'
        )
        with self.assertRaisesRegex(Hold, "MARKER_PLAN_DUPLICATE"):
            journal.read_plan(self.a)
        self.assertTrue(all((self.host / name).exists() for name in self.plan))

    def test_nonempty_archive_is_not_overwritten(self):
        files.create(self.a, "foreign", b"keep\n")
        with self.assertRaisesRegex(Hold, "MARKER_ARCHIVE_NOT_EMPTY"):
            self.seal()
        self.assertEqual((self.archive / "foreign").read_bytes(), b"keep\n")
        self.assertFalse((self.archive / journal.PLAN).exists())


    def test_sigkill_halfway_through_29_markers_allows_explicit_full_restore(self):
        for number in range(27):
            name = f"hermes-h454-fixture-{number:02d}-cutover.pending"
            value = f"fixture-{number:02d}\n".encode("ascii")
            files.create(self.h, name, value)
            info = os.stat(name, dir_fd=self.h, follow_symlinks=False)
            self.plan[name] = (hashlib.sha256(value).hexdigest(),
                               (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns))
        self.assertEqual(len(self.plan), 29)
        self.seal()
        self.guards()
        pid = os.fork()
        if pid == 0:
            try:
                move = marker.move_marker
                counter = [0]

                def die_halfway(*args, **kwargs):
                    result = move(*args, **kwargs)
                    counter[0] += 1
                    if counter[0] == 15:
                        os.kill(os.getpid(), signal.SIGKILL)
                    return result

                with patch.object(marker, "move_marker", side_effect=die_halfway):
                    self.transfer(True)
            finally:
                os._exit(3)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        self.assertEqual(sum((self.archive / name).exists() for name in self.plan), 15)
        self.assertTrue((self.host / marker.HOST_GUARD).exists())
        self.assertTrue((self.pins / marker.PIN_GUARD).exists())
        self.transfer(False)
        for name, (_, expected) in self.plan.items():
            self.assertEqual((self.host / name).stat().st_ino, expected[1])
            self.assertFalse((self.archive / name).exists())


if __name__ == "__main__":
    unittest.main()
