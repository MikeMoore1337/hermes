"""Disposable Linux CI only. No installation, network service or device credentials."""
from dataclasses import replace
import errno
import os
from pathlib import Path
import socket
import subprocess
import sys
import unittest

from device_fabric import host_worker
from tests import test_host_worker as fixtures


IDENTITY = os.geteuid()
GROUP = Path("/sys/fs/cgroup/system.slice/hermes-hc2.service")


def boundaries():
    """Measure the test unit's actual restrictions in addition to _linux_unit."""
    try:
        if (not 61184 <= IDENTITY <= 65519 or os.geteuid() != IDENTITY or os.getegid() != IDENTITY
                or not os.statvfs(__file__).f_flag & os.ST_RDONLY
                or os.access("/run/docker.sock", os.W_OK)
                or os.access("/run/systemd/private", os.W_OK)):
            return False
        quota, period = map(int, (GROUP / "cpu.max").read_text().split())
        if (not 0 < quota <= period or not 0 < int((GROUP / "pids.max").read_text()) <= 32
                or not 0 < int((GROUP / "memory.max").read_text()) <= 512 * 1024**2):
            return False
        for family in (socket.AF_INET, socket.AF_INET6):
            try:
                with socket.socket(family, socket.SOCK_STREAM):
                    return False
            except OSError as exc:
                if exc.errno not in (errno.EPERM, errno.EAFNOSUPPORT, errno.EACCES):
                    return False
        return True
    except (OSError, ValueError):
        return False


class ServiceTests(fixtures.LinuxWireTests):
    def configure_unit(self):
        # Never install the ordinary unit-test replacement for _linux_unit.
        self.assertTrue(host_worker._linux_unit(IDENTITY, IDENTITY))
        self.assertFalse(host_worker._linux_unit(IDENTITY + 1, IDENTITY))
        self.assertTrue(boundaries())
        self.policy = replace(self.policy, isolation_verified=boundaries)

    def observe(self, expected):
        # A separate interpreter uses no Hermes imports or transport responses.
        script = (
            "import os,sys; from pathlib import Path; "
            "p=Path(sys.argv[1]); st=p.parent.stat(); "
            "assert (st.st_dev, st.st_ino)==tuple(map(int,sys.argv[2:4])); "
            "assert p.read_bytes()==sys.argv[4].encode('ascii')"
        )
        subprocess.run([sys.executable, "-I", "-B", "-S", "-c", script,
                        str(self.marker), str(self.pin.device), str(self.pin.inode), expected],
                       check=True, timeout=5, stdin=subprocess.DEVNULL)

    def test_signed_owner_decisions_and_real_file_and_test_over_frames(self):
        self.observe("before")
        with self.marker.open("rb") as old:
            super().test_signed_owner_decisions_and_real_file_and_test_over_frames()
            self.assertNotEqual(os.fstat(old.fileno()).st_ino, self.marker.stat().st_ino)
            self.assertEqual(old.read(), b"before")
        self.observe("after")

    def test_denial_latches_and_unverified_host_never_opens_connection(self):
        # The base test sets the mock return value. Exercise the real rejection
        # with a wrong OS group before a socket can be opened.
        def unexpected(*args, **kwargs):
            self.fail("unexpected connection")

        with self.assertRaisesRegex(ValueError, "host_unit_denied"):
            host_worker.run_linux(self.link, pin=self.pin, gid=IDENTITY + 1,
                                  policy=self.policy, connect=unexpected)


if __name__ == "__main__":
    if not sys.flags.isolated or not __debug__ or not host_worker._linux_unit(IDENTITY, IDENTITY):
        raise SystemExit("HC2_UNIT_REQUIRED")
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(ServiceTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.testsRun < 4 or result.skipped or not result.wasSuccessful():
        raise SystemExit("HC2_UNIT_TESTS_FAILED")
    print("HC2_SYSTEMD_FIXTURE=PASS")
