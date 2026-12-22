import unittest
from unittest.mock import Mock, patch
from scripts import h371_docker_host as host


class HostTests(unittest.TestCase):
    def test_reserve(self):
        with patch.object(host.os, "statvfs") as fs:
            fs.return_value = Mock(f_bavail=5 << 18, f_frsize=4096)
            with self.assertRaisesRegex(ValueError, "DISK_RESERVE"):
                host.reserve()
            fs.return_value.f_bavail += 64 << 8
            host.reserve()

    def test_reconnect(self):
        h = host.DockerHost(Mock(), Mock())
        h.old, h.new = ("a", "b"), ("c", "d")
        h.owner.healthy.return_value = True
        h.owner.online_fingerprints.return_value = ["other"]
        with patch.object(h, "live"), patch.object(host, "check_pair"), patch.object(host.time, "sleep"):
            self.assertFalse(h.verify(h.new, ["original"], 32))
            h.owner.online_fingerprints.return_value = ["original"]
            self.assertTrue(h.verify(h.old, ["original"], 32))
            with self.assertRaises(ValueError):
                h.verify(h.new, ["original"], 31)

    @unittest.skipUnless(host.os.name == "posix", "POSIX journal")
    def test_interrupted_transition(self):
        from contextlib import nullcontext
        from tempfile import TemporaryDirectory
        old, new = ("a"*64, "b"*64), ("c"*64, "d"*64)
        ids = old + new
        names = ["/" + n for n in host.pair.NAMES]
        states = dict(zip(ids, [
            (names[0] + "-h371-rollback", "exited", host.pair.IMAGES[0]),
            (names[1] + "-h371-rollback", "exited", host.pair.IMAGES[1]),
            (names[0], "running", host.IMAGE),
            (names[1] + "-h371-staged", "created", host.pair.IMAGES[1]),
        ]))

        def read(identity):
            name, status, image = states[identity]
            return dict(Id=identity, Name=name, Image=image, State=dict(Status=status))

        pin = host.pair.digest("".join(i + "\n" for i in old).encode())
        with TemporaryDirectory() as tmp, patch.object(host, "os") as system, \
                patch.object(host.pair, "PAIR", pin), patch.object(host, "inspect", read), \
                patch.object(host.pair, "restore_locked") as restore:
            journal = host.pair.PairJournal(tmp, "1"*64)
            system.geteuid.return_value = 0
            journal.checkpoint(old, new, ["original"])
            owner = Mock()
            guard = patch.object(host, "deploy_lock", side_effect=nullcontext)
            guard.start()
            self.addCleanup(guard.stop)
            owner.validate_policy.return_value = True
            h = host.DockerHost(owner, journal)
            with self.assertRaises(ValueError):
                h.recover(old, new, ["different"])
            restore.assert_not_called()
            h.recover(old, new, ["original"])
            restore.assert_called_once_with(h, old, new, ["original"])
            journal.finish("committed")
            with self.assertRaises(ValueError):
                h.recover(old, new, ["original"])
            self.assertEqual(restore.call_count, 1)
