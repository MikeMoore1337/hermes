"""Read-only evidence comparison; fixtures never authorize GC or WSS."""
from __future__ import annotations

import hashlib
import os
import signal
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import h33_marker_observation as observation
from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class MarkerObservationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-observation-")
        self.addCleanup(self.tmp.cleanup)
        self.host = Path(self.tmp.name) / "host"
        self.pins = Path(self.tmp.name) / "pins"
        self.host.mkdir(mode=0o700)
        self.pins.mkdir(mode=0o700)
        self.h = os.open(self.host, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.p = os.open(self.pins, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.h)
        self.addCleanup(os.close, self.p)
        self.plan = {}
        for number in range(29):
            name = f"hermes-h454-fixture-{number:02d}-cutover.pending"
            data = f"marker-{number:02d}\n".encode()
            files.create(self.h, name, data)
            self.plan[name] = self.snapshot(self.h, name, data)
        files.create(self.p, observation.CAPACITY, b"CAPACITY_1031\n")
        self.capacity = self.snapshot(self.p, observation.CAPACITY, b"CAPACITY_1031\n")

    @staticmethod
    def snapshot(fd, name, data):
        info = os.stat(name, dir_fd=fd, follow_symlinks=False)
        return (hashlib.sha256(data).hexdigest(),
                (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns))

    def compare(self):
        return observation.compare_intact(self.h, self.p, self.plan, self.capacity)

    def test_exact_snapshot_is_read_only_and_never_admits(self):
        before = {name: (self.host / name).stat().st_ino for name in self.plan}
        self.assertEqual(self.compare(), "MATCHED_NOT_ADMITTED")
        self.assertEqual({name: (self.host / name).stat().st_ino for name in self.plan}, before)
        self.assertTrue((self.pins / observation.CAPACITY).exists())

    def test_unknown_pending_in_either_directory_fails(self):
        files.create(self.h, "hermes-h454-foreign-cutover.pending", b"foreign")
        with self.assertRaisesRegex(Hold, "OBSERVATION_PENDING_DRIFT"):
            self.compare()
        (self.host / "hermes-h454-foreign-cutover.pending").unlink()
        files.create(self.p, "foreign.pending", b"foreign")
        with self.assertRaisesRegex(Hold, "OBSERVATION_PENDING_DRIFT"):
            self.compare()

    def test_comparison_preserves_each_legacy_exclusive_create_guard(self):
        self.assertEqual(self.compare(), "MATCHED_NOT_ADMITTED")
        for name in self.plan:
            with self.subTest(name=name), self.assertRaises(FileExistsError):
                os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600, dir_fd=self.h)

    def test_same_bytes_at_replaced_inode_are_rejected(self):
        name = next(iter(self.plan))
        original = self.host / name
        data = original.read_bytes()
        original.rename(self.host / "held-original")
        files.create(self.h, name, data)
        with self.assertRaises(Hold):
            self.compare()

    def test_same_inode_and_mtime_rewrite_is_rejected_by_ctime(self):
        name = next(iter(self.plan))
        path = self.host / name
        info = path.stat()
        # Some filesystems give adjacent operations the same timestamp tick.
        time.sleep(0.02)
        path.write_bytes(path.read_bytes())
        os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.assertNotEqual(path.stat().st_ctime_ns, info.st_ctime_ns)
        with self.assertRaises(Hold):
            self.compare()

    def test_capacity_replacement_and_foreign_digest_fail_closed(self):
        path = self.pins / observation.CAPACITY
        path.rename(self.pins / "held-capacity")
        files.create(self.p, observation.CAPACITY, b"CAPACITY_1031\n")
        with self.assertRaises(Hold):
            self.compare()
        self.capacity = ("0" * 64, self.capacity[1])
        with self.assertRaisesRegex(Hold, "CAPACITY_EVIDENCE_INVALID"):
            self.compare()

    def test_hardlink_and_symlink_are_rejected(self):
        name = next(iter(self.plan))
        os.link(self.host / name, self.host / "held-link")
        with self.assertRaises(Hold):
            self.compare()
        (self.host / "held-link").unlink()
        (self.host / name).unlink()
        (self.host / name).symlink_to(self.pins / observation.CAPACITY)
        with self.assertRaises(Hold):
            self.compare()

    def test_change_during_full_scan_is_rejected(self):
        original = observation._inspect
        calls = 0
        def mutate(fd, name, item):
            nonlocal calls
            result = original(fd, name, item)
            calls += 1
            if calls == 30:
                files.create(self.p, "foreign.pending", b"foreign")
            return result
        with patch.object(observation, "_inspect", side_effect=mutate):
            with self.assertRaises(Hold):
                self.compare()

    def test_incomplete_or_malformed_plan_fails(self):
        self.plan.pop(next(iter(self.plan)))
        with self.assertRaisesRegex(Hold, "OBSERVATION_PLAN_INVALID"):
            self.compare()

    def test_fingerprints_are_stable_across_order_and_do_not_remove_guards(self):
        first = observation.fingerprint_intact(self.h, self.p, self.plan, self.capacity)
        reversed_plan = dict(reversed(list(self.plan.items())))
        self.assertEqual(observation.fingerprint_intact(self.h, self.p, reversed_plan, self.capacity), first)
        self.assertEqual((len(first.markers_sha256), len(first.capacity_identity_sha256)), (64, 64))
        self.assertEqual(self.compare(), "MATCHED_NOT_ADMITTED")
        self.assertTrue((self.pins / observation.CAPACITY).exists())

    def test_capacity_identity_change_requires_new_fingerprint(self):
        first = observation.fingerprint_intact(self.h, self.p, self.plan, self.capacity)
        path = self.pins / observation.CAPACITY
        old = path.stat()
        time.sleep(0.02)
        path.write_bytes(b"CAPACITY_1031\n")
        os.utime(path, ns=(old.st_atime_ns, old.st_mtime_ns))
        with self.assertRaises(Hold):
            observation.fingerprint_intact(self.h, self.p, self.plan, self.capacity)
        self.capacity = self.snapshot(self.p, observation.CAPACITY, b"CAPACITY_1031\n")
        second = observation.fingerprint_intact(self.h, self.p, self.plan, self.capacity)
        self.assertEqual(first.markers_sha256, second.markers_sha256)
        self.assertNotEqual(first.capacity_identity_sha256, second.capacity_identity_sha256)

    def test_fingerprints_fail_closed_on_new_pending_file(self):
        files.create(self.p, "foreign.pending", b"foreign")
        with self.assertRaisesRegex(Hold, "OBSERVATION_PENDING_DRIFT"):
            observation.fingerprint_intact(self.h, self.p, self.plan, self.capacity)

    def test_concurrent_forked_observers_retain_the_complete_marker_set(self):
        # Both children inherit the same open descriptors.  Their scans must
        # not share a readdir cursor and mistake existing files for absent ones.
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        children = []
        try:
            for _ in range(2):
                pid = os.fork()
                if pid == 0:
                    os.close(ready_r)
                    os.close(go_w)
                    try:
                        os.write(ready_w, b"1")
                        if os.read(go_r, 1) != b"G":
                            os._exit(2)
                        for _ in range(5):
                            if self.compare() != "MATCHED_NOT_ADMITTED":
                                os._exit(2)
                        os._exit(0)
                    except BaseException:
                        os._exit(1)
                children.append(pid)
            os.close(ready_w)
            ready_w = -1
            ready = b""
            while len(ready) < 2:
                chunk = os.read(ready_r, 2 - len(ready))
                if not chunk:
                    self.fail("synthetic observer exited before the barrier")
                ready += chunk
            os.write(go_w, b"GG")
            statuses = [os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) for pid in children]
            children.clear()
            self.assertEqual(statuses, [0, 0])
            self.assertEqual(self.compare(), "MATCHED_NOT_ADMITTED")
        finally:
            for pid in children:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
            for fd in (ready_r, ready_w, go_r, go_w):
                if fd >= 0:
                    os.close(fd)


if __name__ == "__main__":
    unittest.main()
