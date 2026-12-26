import unittest
from unittest.mock import patch, Mock
from pathlib import Path
from scripts import h371_rotation as r


class Rotation(unittest.TestCase):
    def test_release_uses_git_sha_and_matching_directory(self):
        prefix = "/opt/hermes-agent-owner/releases/main-"
        sha = "a" * 40
        self.assertTrue(r.installed_release(sha, Path(prefix + sha)))
        self.assertFalse(r.installed_release(sha, Path(prefix + "b" * 40)))
        for invalid in ("a" * 64, "a" * 12, "z" * 40):
            self.assertFalse(r.installed_release(invalid, Path(prefix + invalid)))

    def test_missing_state_blocks_before_commands(self):
        with patch.object(r, "present", return_value=False), patch.object(r.gc, "docker") as docker:
            for apply in (True, False):
                with self.assertRaisesRegex(ValueError, "V2_STATE_REQUIRED"):
                    r.execute(0, apply=apply)
            docker.assert_not_called()

    def test_denies_unknown_group(self):
        with self.assertRaisesRegex(ValueError, "GROUP"):
            r.execute(2, apply=True)

    def test_owner_window(self):
        with patch.object(r.time, "time", return_value=5000):
            for start in (True, 1400, 5001):
                with self.assertRaisesRegex(ValueError, "WINDOW_CLOSED"):
                    r.authorize({"start": start}, {}, {}, 0)

    def test_paused_live_pair(self):
        with patch.object(r.gc, "docker", return_value="[1,2,true,true]\n[1,2,false,true]"):
            with self.assertRaisesRegex(ValueError, "LIVE_STATE"):
                r.runtime_pin()

    def test_permission_error_is_not_absence(self):
        with patch.object(Path, "lstat", side_effect=PermissionError):
            with self.assertRaises(PermissionError):
                r.present(r.STATE)

    def test_dry_run_uses_noncreating_lock(self):
        with patch.object(r.os, "geteuid", return_value=0), patch.object(
            r.socket, "gethostname", return_value=r.gc.HOST
        ), patch.object(r.gc, "locked") as lock, patch.object(r, "execute") as execute:
            r.run()
            lock.assert_called_once_with(apply=False)
            execute.assert_called_once_with(0, apply=False)

    def test_disk_reserve(self):
        disk = Mock(f_bavail=5119, f_frsize=1048576)
        with patch.object(r.os, "statvfs", return_value=disk), patch.object(
            r.os, "getloadavg", return_value=(0, 0, 0)
        ), patch.object(Path, "read_text", return_value="MemAvailable: 2000000\nSwapTotal: 0\nSwapFree: 0"):
            with self.assertRaisesRegex(ValueError, "DISK_OUTSIDE_WINDOW"):
                r.resources()
            disk.f_bavail = 11046
            with self.assertRaisesRegex(ValueError, "DISK_OUTSIDE_WINDOW"):
                r.resources(initial=True)
            r.resources()
