import unittest
from unittest.mock import patch, Mock
from pathlib import Path
from scripts import h371_rotation as r


class Rotation(unittest.TestCase):
    def test_second_group_replays_first_approval_and_window(self):
        first = dict(parent="genesis", head="first")
        prior = dict(first, start=1000, generation=1, release="a" * 40, independent_review=True)
        successor = b'{"generation":1}'
        receipt = r.commitment(prior, successor)
        owner = dict(prior, generation=2, parent="first", head="second",
                     previous_commit=r.history.digest(receipt))
        records = {"prepared-1": r.v2.encode(prior), "committed-1": receipt}
        with (patch.object(r, "present", side_effect=lambda path: path.name in records),
              patch.object(r.history, "private_record", side_effect=lambda path: records[path.name])):
            r.verify_previous(owner, first, successor)
            with patch.dict(records, {"prepared-1": b"old", "resumed-1": r.v2.encode(prior)}):
                r.verify_previous(owner, first, successor)
                records["resumed-1"] = b"invalid"
                with self.assertRaisesRegex(ValueError, "PREPARATION_DRIFT"):
                    r.verify_previous(owner, first, successor)
            for bad in (b"", b"{}", r.v2.encode(dict(prior, independent_review=False)),
                        r.v2.encode(dict(prior, release="b" * 40)), r.v2.encode(prior) + b" "):
                with self.subTest(bad=bad), patch.dict(records, {"prepared-1": bad}):
                    with self.assertRaisesRegex(ValueError, "PREPARATION_DRIFT"):
                        r.verify_previous(owner, first, successor)
            # A fresh one-hour approval cannot extend the operation.
            with patch.object(r.time, "time", return_value=4700):
                r.check_window(4700)
                with self.assertRaisesRegex(ValueError, "PREPARATION_DRIFT"):
                    r.verify_previous(dict(owner, start=4700), first, successor)
            with self.assertRaisesRegex(ValueError, "CHAIN_DRIFT"):
                r.verify_previous(dict(owner, previous_commit="0" * 64), first, successor)
            with patch.dict(records, {"committed-1": receipt + b" "}):
                with self.assertRaisesRegex(ValueError, "CHAIN_DRIFT"):
                    r.verify_previous(owner, first, successor)

    def test_window_excludes_exact_deadline(self):
        with patch.object(r.time, "time", side_effect=[1000, 4599.9, 4600]):
            r.check_window(1000)
            r.check_window(1000)
            with self.assertRaisesRegex(ValueError, "WINDOW_CLOSED"):
                r.check_window(1000)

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


class MountOrderTests(unittest.TestCase):
    def test_only_bind_order_is_ignored(self):
        old = dict(id="old", mounts=["bind", "bind"], mount_targets=["/a", "/b"])
        new = dict(old, mount_targets=["/b", "/a"])
        self.assertTrue(r.same_container(new, old))
        for change in (dict(id="new"), dict(mount_targets=["/a", "/a"]),
                       dict(mount_targets=["/b", "/c"]), dict(mounts=["volume", "bind"])):
            self.assertFalse(r.same_container(dict(new, **change), old))
