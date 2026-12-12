"""Root-owned synthetic cold-bind file staging; no host or real credentials."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from scripts import h33_cold_bind_files as cold
from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "isolated root-owned filesystem contract")
class ColdBindFilesTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-cold-bind-fixture-")
        self.root = Path(self.tmp.name)
        self.source = self.root / "source"
        self.target = self.root / "target"
        self.source.mkdir(mode=0o700)
        self.target.mkdir(mode=0o700)
        self.source_fd = os.open(self.source, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.target_fd = os.open(self.target, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.ids = tuple(f"{index + 1:064x}" for index in range(24))
        self.escrow = "f" * 64
        self.values = {}
        entries = []
        for index in range(3):
            name = f"source-{index+1:02}.bin"
            source = f"/synthetic/private-{index}"
            value = f"synthetic-private-{index}\n".encode()
            self.values[name] = value
            files.create(self.source_fd, name, value)
            entries.append({"file": name, "source": source,
                            "references": [[self.ids[index*8+j], f"/mount/{j}"] for j in range(8)],
                            "sha256": hashlib.sha256(value).hexdigest(), "size": len(value),
                            "device": 7, "inode": index + 10, "links": 1, "uid": 0, "gid": 0,
                            "mode": 0o444, "mtime_ns": 1700000000123456789 + index,
                            "ctime_ns": 1700000000223456789 + index, "xattrs_base64": {}})
        self.document = {"schema": 1, "source_escrow_sha256": self.escrow, "files": entries}
        raw = (json.dumps(self.document, sort_keys=True, separators=(",", ":")) + "\n").encode()
        files.create(self.source_fd, "manifest.json", raw)
        self.manifest_sha = hashlib.sha256(raw).hexdigest()

    def tearDown(self):
        os.close(self.target_fd)
        os.close(self.source_fd)
        self.tmp.cleanup()

    def stage(self, **overrides):
        options = {"expected_manifest_sha": self.manifest_sha, "expected_escrow_sha": self.escrow,
                   "allowed_ids": self.ids}
        options.update(overrides)
        return cold.stage(self.source_fd, self.target_fd, **options)

    def verify(self):
        return cold.verify_staged(self.source_fd, self.target_fd, expected_manifest_sha=self.manifest_sha,
                                  expected_escrow_sha=self.escrow, allowed_ids=self.ids)

    def test_stage_and_reopen_preserve_data_mode_and_original_mtime(self):
        result = self.stage()
        self.assertEqual(len(result.source_to_name), 3)
        self.assertNotIn("synthetic/private", repr(result))
        for item in self.document["files"]:
            path = self.target / item["file"]
            self.assertEqual(path.read_bytes(), self.values[item["file"]])
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o444)
            self.assertEqual(path.stat().st_mtime_ns, item["mtime_ns"])
            self.assertEqual(stat.S_IMODE((self.source / item["file"]).stat().st_mode), 0o600)
        self.assertEqual(self.verify().source_to_name, result.source_to_name)

    def test_existing_or_partial_target_is_never_overwritten_or_cleaned(self):
        (self.target / "foreign").write_bytes(b"preserve")
        with self.assertRaisesRegex(Hold, "COLD_BIND_TARGET_NOT_EMPTY"):
            self.stage()
        self.assertEqual((self.target / "foreign").read_bytes(), b"preserve")
        self.assertEqual(sorted(path.name for path in self.target.iterdir()), ["foreign"])

    def test_bad_source_or_scope_fails_before_target_write(self):
        with self.assertRaisesRegex(Hold, "COLD_BIND_MANIFEST_DRIFT"):
            self.stage(expected_manifest_sha="0" * 64)
        with self.assertRaisesRegex(Hold, "COLD_BIND_SCOPE_INVALID"):
            self.stage(allowed_ids=self.ids[:-1])
        (self.source / "source-01.bin").write_bytes(b"changed")
        with self.assertRaisesRegex(Hold, "COLD_BIND_CONTENT_DRIFT"):
            self.stage()
        self.assertEqual(list(self.target.iterdir()), [])

    def test_partial_failure_remains_on_hold_and_cannot_repeat_automatically(self):
        original = files.create
        calls = 0
        def fail_second(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("synthetic interruption")
            return original(*args, **kwargs)
        with patch.object(files, "create", side_effect=fail_second), self.assertRaises(OSError):
            self.stage()
        self.assertEqual(sorted(path.name for path in self.target.iterdir()), ["source-01.bin"])
        with self.assertRaisesRegex(Hold, "COLD_BIND_TARGET_NOT_EMPTY"):
            self.stage()
        with self.assertRaisesRegex(Hold, "COLD_BIND_TARGET_INCOMPLETE"):
            self.verify()

    def test_tampered_staged_copy_is_refused(self):
        self.stage()
        target = self.target / "source-02.bin"
        target.chmod(0o600)
        target.write_bytes(b"x" * len(self.values["source-02.bin"]))
        target.chmod(0o444)
        mtime = self.document["files"][1]["mtime_ns"]
        os.utime(target, ns=(mtime, mtime))
        with self.assertRaisesRegex(Hold, "COLD_BIND_TARGET_DRIFT"):
            self.verify()

    def test_duplicate_manifest_key_is_refused(self):
        raw = ('{"schema":1,"schema":1,"source_escrow_sha256":"' + self.escrow + '","files":[]}').encode()
        (self.source / "manifest.json").write_bytes(raw)
        with self.assertRaisesRegex(Hold, "COLD_BIND_DUPLICATE_KEY"):
            self.stage(expected_manifest_sha=hashlib.sha256(raw).hexdigest())
        self.assertEqual(list(self.target.iterdir()), [])

    def test_hardlinked_copy_and_invalid_mtime_are_refused_before_writing(self):
        os.link(self.source / "source-01.bin", self.root / "linked-copy")
        with self.assertRaisesRegex(Hold, "UNSAFE_FILE"):
            self.stage()
        self.assertEqual(list(self.target.iterdir()), [])
        os.unlink(self.root / "linked-copy")
        self.document["files"][0]["mtime_ns"] = 2**63
        raw = (json.dumps(self.document, sort_keys=True, separators=(",", ":")) + "\n").encode()
        (self.source / "manifest.json").write_bytes(raw)
        with self.assertRaisesRegex(Hold, "COLD_BIND_MANIFEST_INVALID"):
            self.stage(expected_manifest_sha=hashlib.sha256(raw).hexdigest())
        self.assertEqual(list(self.target.iterdir()), [])

    def test_foreign_reference_and_unsafe_directory_are_refused(self):
        self.document["files"][0]["references"][0][0] = "e" * 64
        raw = (json.dumps(self.document, sort_keys=True, separators=(",", ":")) + "\n").encode()
        (self.source / "manifest.json").write_bytes(raw)
        with self.assertRaisesRegex(Hold, "COLD_BIND_REFERENCE_INVALID"):
            self.stage(expected_manifest_sha=hashlib.sha256(raw).hexdigest())
        self.assertEqual(list(self.target.iterdir()), [])
        self.target.chmod(0o755)
        with self.assertRaisesRegex(Hold, "COLD_BIND_DIRECTORY_UNSAFE"):
            self.stage(expected_manifest_sha=hashlib.sha256(raw).hexdigest())


if __name__ == "__main__":
    unittest.main()
