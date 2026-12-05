"""Exercise durable file operations only inside disposable local directories."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Baseline, Hold, Record


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class DurableFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-file-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.fd)

    def test_create_and_atomic_replacement_persist_exact_bytes(self):
        files.create(self.fd, "pins.json", b"old-pins\n")
        files.replace(self.fd, "pins.json", b"new-pins\n", previous=b"old-pins\n", mode=0o600)
        self.assertEqual(files.read(self.fd, "pins.json", mode=0o600), b"new-pins\n")
        self.assertFalse((self.root / "h33-pins.json.tmp").exists())

    def test_foreign_content_or_colliding_temp_never_overwrites(self):
        files.create(self.fd, "pins.json", b"old\n")
        with self.assertRaisesRegex(Hold, "FILE_PRECONDITION_CHANGED"):
            files.replace(self.fd, "pins.json", b"new\n", previous=b"other\n", mode=0o600)
        files.create(self.fd, "h33-pins.json.tmp", b"foreign\n")
        with self.assertRaises(FileExistsError):
            files.replace(self.fd, "pins.json", b"new\n", previous=b"old\n", mode=0o600)
        self.assertEqual((self.root / "pins.json").read_bytes(), b"old\n")
        self.assertEqual((self.root / "h33-pins.json.tmp").read_bytes(), b"foreign\n")

    def test_symlink_and_hardlink_are_refused(self):
        files.create(self.fd, "pins.json", b"old\n")
        os.link(self.root / "pins.json", self.root / "second-link")
        with self.assertRaisesRegex(Hold, "UNSAFE_FILE"):
            files.read(self.fd, "pins.json", mode=0o600)
        (self.root / "second-link").unlink()
        (self.root / "foreign").symlink_to(self.root / "pins.json")
        with self.assertRaises(OSError):
            files.read(self.fd, "foreign", mode=0o600)
        with self.assertRaises(FileExistsError):
            files.create(self.fd, "foreign", b"new\n")
        self.assertEqual((self.root / "pins.json").read_bytes(), b"old\n")

    def test_interruption_before_atomic_rename_preserves_original(self):
        files.create(self.fd, "pins.json", b"old\n")
        with mock.patch.object(files.os, "replace", side_effect=OSError("synthetic interruption")):
            with self.assertRaises(OSError):
                files.replace(self.fd, "pins.json", b"new\n", previous=b"old\n", mode=0o600)
        self.assertEqual((self.root / "pins.json").read_bytes(), b"old\n")
        self.assertEqual((self.root / "h33-pins.json.tmp").read_bytes(), b"new\n")

    def test_interruption_after_rename_is_ambiguous_and_keeps_new_bytes(self):
        files.create(self.fd, "pins.json", b"old\n")
        actual_fsync = os.fsync
        calls = 0

        def fail_after_rename(fd):
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("synthetic directory fsync failure after rename")
            return actual_fsync(fd)

        with mock.patch.object(files.os, "fsync", side_effect=fail_after_rename):
            with self.assertRaises(OSError):
                files.replace(self.fd, "pins.json", b"new\n", previous=b"old\n", mode=0o600)
        # A caller cannot infer that an exception means the old bytes survived.
        self.assertEqual((self.root / "pins.json").read_bytes(), b"new\n")
        self.assertFalse((self.root / "h33-pins.json.tmp").exists())

    def test_path_escape_and_wrong_mode_are_refused(self):
        with self.assertRaisesRegex(Hold, "UNSAFE_FILE_NAME"):
            files.create(self.fd, "../escape", b"x")
        files.create(self.fd, "proxy.mjs", b"synthetic", mode=0o444)
        with self.assertRaisesRegex(Hold, "UNSAFE_FILE"):
            files.read(self.fd, "proxy.mjs", mode=0o600)

    def test_journal_preserves_exact_candidate_identity_and_rejects_stale_update(self):
        baseline = Baseline(*("a" * 64 for _ in range(6)), 9)
        first = files.write_record(self.fd, Record(baseline, "CREATING_CANDIDATE"), previous=None)
        second = files.write_record(self.fd, Record(baseline, "CANDIDATE_CREATED", "b" * 64), previous=first)
        self.assertEqual(files.parse_record(second).candidate_id, "b" * 64)
        with self.assertRaisesRegex(Hold, "FILE_PRECONDITION_CHANGED"):
            files.write_record(self.fd, Record(baseline, "RECOVERY_BEGIN", "b" * 64), previous=first)
        self.assertEqual(files.read(self.fd, "journal.json", mode=0o600), second)

    def test_journal_rejects_duplicate_keys_and_invalid_phases(self):
        with self.assertRaisesRegex(Hold, "RECORD_DUPLICATE_KEY"):
            files.parse_record(b'{"phase":"PREPARED","phase":"COMPLETE"}')
        baseline = Baseline(*("a" * 64 for _ in range(6)), 9)
        malformed = files.encode_record(Record(baseline, "UNKNOWN_PHASE"))
        with self.assertRaisesRegex(Hold, "RECORD_INVALID"):
            files.parse_record(malformed)


if __name__ == "__main__":
    unittest.main()
