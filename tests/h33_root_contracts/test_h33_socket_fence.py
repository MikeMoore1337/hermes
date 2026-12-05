"""Isolated tmpfs socket fixture; never points at a Docker daemon."""
from __future__ import annotations

import os
import signal
import socket
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import h33_socket_fence as fence
from scripts.h33_wss_transaction import Hold


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only socket contract")
class SocketFenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-socket-test-", dir="/run")
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.public, self.private = root / "public", root / "private"
        self.public.mkdir(mode=0o700)
        self.private.mkdir(mode=0o700)
        self.h = os.open(self.public, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.a = os.open(self.private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.h)
        self.addCleanup(os.close, self.a)
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(self.server.close)
        self.server.bind(str(self.public / fence.PUBLIC))
        os.chmod(self.public / fence.PUBLIC, 0o660)
        self.server.listen(8)
        s = (self.public / fence.PUBLIC).stat()
        self.identity = fence.SocketIdentity(s.st_dev, s.st_ino, s.st_uid, s.st_gid, s.st_mode & 0o777)

    def connect(self, path):
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client.connect(str(path))
        peer, _ = self.server.accept()
        return client, peer

    def test_existing_connection_survives_and_new_default_connections_fail(self):
        old, old_peer = self.connect(self.public / fence.PUBLIC)
        self.addCleanup(old.close)
        self.addCleanup(old_peer.close)
        watchdog = fence.start_watchdog(self.h, self.a, self.identity)
        fence.fence(watchdog)
        old.sendall(b"a")
        self.assertEqual(old_peer.recv(1), b"a")
        unavailable = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(unavailable.close)
        with self.assertRaises(FileNotFoundError):
            unavailable.connect(str(self.public / fence.PUBLIC))
        private, private_peer = self.connect(self.private / fence.HELD)
        private.sendall(b"b")
        self.assertEqual(private_peer.recv(1), b"b")
        private.close()
        private_peer.close()
        fence.finish_watchdog(watchdog)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)
        self.assertFalse((self.private / fence.HELD).exists())
        self.assertEqual((self.private / fence.WATCHDOG_OK).read_bytes(), b"RESTORED\n")

    def test_sigkill_fenced_parent_causes_child_to_restore_socket(self):
        read_fd, write_fd = os.pipe()
        self.addCleanup(os.close, read_fd)
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                watchdog = fence.start_watchdog(self.h, self.a, self.identity)
                fence.fence(watchdog)
                os.write(write_fd, b"1")
                os.kill(os.getpid(), signal.SIGKILL)
            finally:
                os._exit(3)
        os.close(write_fd)
        self.assertEqual(os.read(read_fd, 1), b"1")
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not (self.private / fence.WATCHDOG_OK).exists():
            time.sleep(0.01)
        self.assertTrue((self.private / fence.WATCHDOG_OK).exists())
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)
        self.assertFalse((self.private / fence.HELD).exists())
        client, peer = self.connect(self.public / fence.PUBLIC)
        client.close()
        peer.close()

    def test_foreign_public_socket_is_never_overwritten(self):
        watchdog = fence.start_watchdog(self.h, self.a, self.identity)
        fence.fence(watchdog)
        foreign = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        foreign.bind(str(self.public / fence.PUBLIC))
        foreign.listen(1)
        foreign_inode = (self.public / fence.PUBLIC).stat().st_ino
        with self.assertRaisesRegex(Hold, "SOCKET_IDENTITY_DRIFT"):
            fence.restore(self.h, self.a, self.identity)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, foreign_inode)
        foreign.close()
        (self.public / fence.PUBLIC).unlink()
        fence.finish_watchdog(watchdog)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)

    def test_failure_after_link_preserves_original_and_allows_explicit_restore(self):
        watchdog = fence.start_watchdog(self.h, self.a, self.identity)
        unlink = fence.os.unlink
        def fail(name, *args, **kwargs):
            if name == fence.PUBLIC:
                raise OSError("synthetic failure before public unlink")
            return unlink(name, *args, **kwargs)
        with patch.object(fence.os, "unlink", side_effect=fail), self.assertRaises(OSError):
            fence.fence(watchdog)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, (self.private / fence.HELD).stat().st_ino)
        fence.finish_watchdog(watchdog)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)
        self.assertFalse((self.private / fence.HELD).exists())

    def test_dead_watchdog_blocks_fence_before_any_socket_change(self):
        watchdog = fence.start_watchdog(self.h, self.a, self.identity)
        os.kill(watchdog.pid, signal.SIGKILL)
        os.waitpid(watchdog.pid, 0)
        with self.assertRaisesRegex(Hold, "SOCKET_WATCHDOG_NOT_ALIVE"):
            fence.fence(watchdog)
        os.close(watchdog.control_fd)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)
        self.assertFalse((self.private / fence.HELD).exists())

    def test_changed_socket_identity_and_preexisting_alias_are_refused(self):
        os.link(self.public / fence.PUBLIC, self.private / "foreign-alias")
        with self.assertRaisesRegex(Hold, "SOCKET_INITIAL_STATE"):
            fence.start_watchdog(self.h, self.a, self.identity)
        (self.private / "foreign-alias").unlink()
        wrong = fence.SocketIdentity(self.identity.device, self.identity.inode + 1,
                                     self.identity.uid, self.identity.gid, self.identity.mode)
        with self.assertRaisesRegex(Hold, "SOCKET_IDENTITY_DRIFT"):
            fence.start_watchdog(self.h, self.a, wrong)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)


    def test_dead_watchdog_after_fence_still_restores_public_socket(self):
        watchdog = fence.start_watchdog(self.h, self.a, self.identity)
        fence.fence(watchdog)
        os.kill(watchdog.pid, signal.SIGKILL)
        os.waitpid(watchdog.pid, 0)
        with self.assertRaises(Hold):
            fence.finish_watchdog(watchdog)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)
        self.assertFalse((self.private / fence.HELD).exists())


    def test_sigkill_at_each_pathname_boundary_restores_the_original_socket(self):
        for boundary in ("before_link", "after_link", "before_unlink", "after_unlink", "after_public_fsync"):
            with self.subTest(boundary=boundary), tempfile.TemporaryDirectory(prefix="h33-fence-boundary-", dir="/run") as d:
                root = Path(d)
                public, private = root / "public", root / "private"
                public.mkdir(mode=0o700)
                private.mkdir(mode=0o700)
                public_fd = os.open(public, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                private_fd = os.open(private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    server.bind(str(public / fence.PUBLIC))
                    os.chmod(public / fence.PUBLIC, 0o660)
                    server.listen(4)
                    info = (public / fence.PUBLIC).stat()
                    expected = fence.SocketIdentity(info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode & 0o777)
                    read_fd, write_fd = os.pipe()
                    pid = os.fork()
                    if pid == 0:
                        try:
                            os.close(read_fd)
                            watchdog = fence.start_watchdog(public_fd, private_fd, expected)
                            link, unlink, sync = fence.os.link, fence.os.unlink, fence.os.fsync

                            def linked(*args, _boundary=boundary, _link=link, **kwargs):
                                if _boundary == "before_link":
                                    os.kill(os.getpid(), signal.SIGKILL)
                                result = _link(*args, **kwargs)
                                if _boundary == "after_link":
                                    os.kill(os.getpid(), signal.SIGKILL)
                                return result

                            def unlinked(name, *args, _boundary=boundary, _unlink=unlink, **kwargs):
                                if name == fence.PUBLIC and _boundary == "before_unlink":
                                    os.kill(os.getpid(), signal.SIGKILL)
                                result = _unlink(name, *args, **kwargs)
                                if name == fence.PUBLIC and _boundary == "after_unlink":
                                    os.kill(os.getpid(), signal.SIGKILL)
                                return result

                            def synced(fd, _sync=sync, _public_fd=public_fd, _boundary=boundary):
                                result = _sync(fd)
                                if fd == _public_fd and _boundary == "after_public_fsync":
                                    os.kill(os.getpid(), signal.SIGKILL)
                                return result

                            os.write(write_fd, b"1")
                            with patch.object(fence.os, "link", side_effect=linked), \
                                 patch.object(fence.os, "unlink", side_effect=unlinked), \
                                 patch.object(fence.os, "fsync", side_effect=synced):
                                fence.fence(watchdog)
                        finally:
                            os._exit(3)
                    os.close(write_fd)
                    try:
                        self.assertEqual(os.read(read_fd, 1), b"1")
                    finally:
                        os.close(read_fd)
                    _, status = os.waitpid(pid, 0)
                    self.assertTrue(os.WIFSIGNALED(status))
                    self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
                    deadline = time.monotonic() + 5
                    while time.monotonic() < deadline and not (private / fence.WATCHDOG_OK).exists():
                        time.sleep(0.01)
                    self.assertTrue((private / fence.WATCHDOG_OK).exists())
                    self.assertEqual((public / fence.PUBLIC).stat().st_ino, expected.inode)
                    self.assertFalse((private / fence.HELD).exists())
                finally:
                    server.close()
                    os.close(public_fd)
                    os.close(private_fd)

    def test_watchdog_never_overwrites_a_replacement_socket(self):
        watchdog = fence.start_watchdog(self.h, self.a, self.identity)
        fence.fence(watchdog)
        foreign = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        foreign.bind(str(self.public / fence.PUBLIC))
        foreign.listen(1)
        foreign_inode = (self.public / fence.PUBLIC).stat().st_ino
        os.write(watchdog.control_fd, b"D")
        os.close(watchdog.control_fd)
        _, status = os.waitpid(watchdog.pid, 0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status), 2)
        self.assertTrue((self.private / fence.WATCHDOG_HOLD).exists())
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, foreign_inode)
        self.assertEqual((self.private / fence.HELD).stat().st_ino, self.identity.inode)
        foreign.close()
        (self.public / fence.PUBLIC).unlink()
        fence.restore(self.h, self.a, self.identity)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)


    def assert_watchdog_terminates_stalled_worker(self, *, close_control):
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                watchdog = fence.start_watchdog(self.h, self.a, self.identity, max_seconds=1)
                fence.fence(watchdog)
                if close_control:
                    os.close(watchdog.control_fd)
                os.write(write_fd, b"1")
                time.sleep(10)
            finally:
                os._exit(3)
        os.close(write_fd)
        try:
            self.assertEqual(os.read(read_fd, 1), b"1")
        finally:
            os.close(read_fd)
        deadline = time.monotonic() + 6
        status = None
        while time.monotonic() < deadline:
            done, current = os.waitpid(pid, os.WNOHANG)
            if done:
                status = current
                break
            time.sleep(0.01)
        if status is None:
            os.kill(pid, signal.SIGKILL)
            os.waitpid(pid, 0)
            self.fail("watchdog did not terminate the stalled owner")
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not (self.private / fence.WATCHDOG_OK).exists():
            time.sleep(0.01)
        self.assertTrue((self.private / fence.WATCHDOG_OK).exists())
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)
        self.assertFalse((self.private / fence.HELD).exists())

    def test_deadline_kills_stalled_owner_before_socket_restore(self):
        self.assert_watchdog_terminates_stalled_worker(close_control=False)

    def test_unexpected_pipe_eof_kills_owner_before_socket_restore(self):
        self.assert_watchdog_terminates_stalled_worker(close_control=True)

    def test_invalid_deadline_does_not_change_socket(self):
        for value in (0, 31, True):
            with self.subTest(value=value), self.assertRaisesRegex(Hold, "SOCKET_DEADLINE_INVALID"):
                fence.start_watchdog(self.h, self.a, self.identity, max_seconds=value)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)


    def test_watchdog_operates_with_high_numbered_pipe_fds(self):
        import resource

        soft, _ = resource.getrlimit(resource.RLIMIT_NOFILE)
        if soft < 1100:
            self.skipTest("insufficient file descriptor limit for high-fd fixture")
        opened = []
        try:
            while not opened or opened[-1] < 1050:
                opened.append(os.open("/dev/null", os.O_RDONLY))
            watchdog = fence.start_watchdog(self.h, self.a, self.identity)
            self.assertGreater(watchdog.control_fd, 1024)
            fence.fence(watchdog)
            fence.finish_watchdog(watchdog)
            self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)
        finally:
            for fd in opened:
                os.close(fd)


    def test_watchdog_does_not_inherit_unrelated_pipe_descriptors(self):
        read_fd, write_fd = os.pipe()
        try:
            watchdog = fence.start_watchdog(self.h, self.a, self.identity)
            os.close(write_fd)
            write_fd = -1
            self.assertEqual(os.read(read_fd, 1), b"")
            fence.finish_watchdog(watchdog)
        finally:
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)

    def test_watchdog_startup_failure_does_not_kill_owner(self):
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                owner = os.getpid()
                poll = fence._poll_ready

                def no_ready_in_owner(descriptors, timeout_ms):
                    if os.getpid() == owner:
                        return set()
                    return poll(descriptors, timeout_ms)

                with patch.object(fence, "_poll_ready", side_effect=no_ready_in_owner):
                    try:
                        fence.start_watchdog(self.h, self.a, self.identity)
                    except Hold:
                        os.write(write_fd, b"1")
                        time.sleep(0.1)
                        os._exit(0)
            finally:
                os._exit(3)
        os.close(write_fd)
        try:
            self.assertEqual(os.read(read_fd, 1), b"1")
        finally:
            os.close(read_fd)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFEXITED(status))
        self.assertEqual(os.WEXITSTATUS(status), 0)
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)


    def test_sigkill_during_29_marker_moves_restores_socket_and_keeps_guards(self):
        import hashlib

        from scripts import h33_marker_files as marker
        from scripts import h33_marker_journal as journal
        from scripts import h33_wss_files as files

        root = Path(self.tmp.name)
        marker_host, archive, pins = (root / n for n in ("markers", "archive", "pins"))
        for path in (marker_host, archive, pins):
            path.mkdir(mode=0o700)
        marker_fd, archive_fd, pins_fd = (os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                                         for path in (marker_host, archive, pins))
        for fd in (marker_fd, archive_fd, pins_fd):
            self.addCleanup(os.close, fd)
        files.create(pins_fd, "capacity-1031-cutover.pending", b"CAPACITY_1031\n")
        plan = {}
        for number in range(29):
            name = f"hermes-h454-fixture-{number:02d}-cutover.pending"
            data = f"marker-{number:02d}\n".encode("ascii")
            files.create(marker_fd, name, data)
            info = os.stat(name, dir_fd=marker_fd, follow_symlinks=False)
            plan[name] = (hashlib.sha256(data).hexdigest(),
                          (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns))
        journal.seal_plan(archive_fd, plan)
        journal.acquire_guards(marker_fd, archive_fd, pins_fd, plan, resume=False)
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                watchdog = fence.start_watchdog(self.h, self.a, self.identity, max_seconds=20)
                fence.fence(watchdog)
                original = marker.move_marker
                count = [0]

                def die_halfway(*args, **kwargs):
                    result = original(*args, **kwargs)
                    count[0] += 1
                    if count[0] == 15:
                        os.write(write_fd, b"1")
                        os.kill(os.getpid(), signal.SIGKILL)
                    return result

                with patch.object(marker, "move_marker", side_effect=die_halfway):
                    journal.transfer(marker_fd, archive_fd, pins_fd, plan, to_archive=True)
            finally:
                os._exit(3)
        os.close(write_fd)
        try:
            self.assertEqual(os.read(read_fd, 1), b"1")
        finally:
            os.close(read_fd)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not (self.private / fence.WATCHDOG_OK).exists():
            time.sleep(0.01)
        self.assertTrue((self.private / fence.WATCHDOG_OK).exists())
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)
        self.assertEqual(sum((archive / name).exists() for name in plan), 15)
        self.assertTrue((marker_host / marker.HOST_GUARD).exists())
        self.assertTrue((pins / marker.PIN_GUARD).exists())
        self.assertTrue((pins / "capacity-1031-cutover.pending").exists())
        journal.transfer(marker_fd, archive_fd, pins_fd, plan, to_archive=False)
        journal.release_guards(marker_fd, archive_fd, pins_fd, plan, to_archive=False, resume=False)
        for name, (_, expected) in plan.items():
            self.assertEqual((marker_host / name).stat().st_ino, expected[1])
            self.assertFalse((archive / name).exists())
        self.assertTrue((pins / "capacity-1031-cutover.pending").exists())


    def test_owner_process_group_kill_does_not_kill_recovery_child(self):
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid == 0:
            try:
                os.close(read_fd)
                os.setsid()
                watchdog = fence.start_watchdog(self.h, self.a, self.identity, max_seconds=10)
                fence.fence(watchdog)
                os.write(write_fd, b"1")
                time.sleep(10)
            finally:
                os._exit(3)
        os.close(write_fd)
        try:
            self.assertEqual(os.read(read_fd, 1), b"1")
        finally:
            os.close(read_fd)
        os.killpg(pid, signal.SIGKILL)
        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        deadline = time.monotonic() + 5
        while time.monotonic() < deadline and not (self.private / fence.WATCHDOG_OK).exists():
            time.sleep(0.01)
        self.assertTrue((self.private / fence.WATCHDOG_OK).exists())
        self.assertEqual((self.public / fence.PUBLIC).stat().st_ino, self.identity.inode)


if __name__ == "__main__":
    unittest.main()
