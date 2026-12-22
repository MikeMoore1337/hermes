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
