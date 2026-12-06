"""Durable journal and marker tests on a disposable root-owned local tree."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import h33_wss_files as files
from scripts import h33_wss_journal as journal
from scripts.h33_wss_transaction import Baseline, Hold, Record


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class JournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-journal-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.fd)
        self.pins, self.old, self.new = b"synthetic old pins", b"synthetic old source", b"synthetic candidate"
        self.baseline = Baseline("a" * 64, "b" * 64, journal.sha256(self.pins), "d" * 64,
                                 journal.sha256(self.old), journal.sha256(self.new), 9)
        self.store = journal.Journal(self.fd)
        files.create(self.fd, journal.CAPACITY_MARKER, journal.CAPACITY)

    def prepare(self):
        self.store.create_evidence(self.baseline, old_pins=self.pins, old_source=self.old,
                                   candidate=self.new, marker=journal.CAPACITY)
        self.store.write_record(Record(self.baseline, "PREPARED"))

    def test_evidence_and_guards_round_trip_without_touching_capacity_marker(self):
        self.prepare()
        self.store.acquire_guards(self.baseline, existing_ok=False)
        self.assertEqual(self.store.read_record().phase, "PREPARED")
        self.assertEqual(self.store.read_evidence(self.baseline)["candidate-proxy.mjs"], self.new)
        self.store.remove_guard(self.baseline, journal.RECONCILER_MARKER)
        self.store.remove_guard(self.baseline, journal.TASK_MARKER)
        self.assertEqual((self.root / "capacity-1031-cutover.pending").read_bytes(), journal.CAPACITY)

    def test_foreign_guard_is_preserved_and_never_accepted(self):
        self.prepare()
        files.create(self.fd, journal.RECONCILER_MARKER, b"foreign")
        with self.assertRaisesRegex(Hold, "FOREIGN_GUARD"):
            self.store.acquire_guards(self.baseline, existing_ok=False)
        self.assertEqual((self.root / journal.RECONCILER_MARKER).read_bytes(), b"foreign")
        self.assertTrue((self.root / journal.TASK_MARKER).exists())
        with self.assertRaisesRegex(Hold, "FOREIGN_GUARD"):
            self.store.acquire_guards(self.baseline, existing_ok=True)

    def test_interruption_between_guards_can_resume_only_exact_guard(self):
        self.prepare()
        real_create = files.create

        def interrupted(fd, name, value, **kw):
            if name == journal.RECONCILER_MARKER:
                raise OSError("synthetic interruption")
            return real_create(fd, name, value, **kw)

        with mock.patch.object(files, "create", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.store.acquire_guards(self.baseline, existing_ok=False)
        self.assertTrue((self.root / journal.TASK_MARKER).exists())
        self.assertFalse((self.root / journal.RECONCILER_MARKER).exists())
        self.store.acquire_guards(self.baseline, existing_ok=True)
        self.assertTrue((self.root / journal.RECONCILER_MARKER).exists())

    def test_transition_and_identity_drift_are_refused(self):
        self.prepare()
        with self.assertRaisesRegex(Hold, "RECORD_TRANSITION_INVALID"):
            self.store.write_record(Record(self.baseline, "COMPLETE", "c" * 64))
        self.store.write_record(Record(self.baseline, "STOPPING_OLD"))
        self.store.write_record(Record(self.baseline, "CHECKPOINTING_OLD"))
        self.store.write_record(Record(self.baseline, "INSTALLING_SOURCE"))
        self.store.write_record(Record(self.baseline, "CREATING_CANDIDATE"))
        with self.assertRaisesRegex(Hold, "CANDIDATE_ID_AMBIGUOUS"):
            self.store.write_record(Record(self.baseline, "RECOVERY_BEGIN"))
        self.store.write_record(Record(self.baseline, "CANDIDATE_CREATED", "c" * 64))
        with self.assertRaisesRegex(Hold, "RECORD_CANDIDATE_DRIFT"):
            self.store.write_record(Record(self.baseline, "RECOVERY_BEGIN", "d" * 64))
        self.assertEqual(self.store.read_record().candidate_id, "c" * 64)

    def test_changed_evidence_blocks_recovery(self):
        self.prepare()
        saved = self.root / journal.EVIDENCE / "old-proxy.mjs"
        saved.write_bytes(b"foreign source")
        with self.assertRaisesRegex(Hold, "EVIDENCE_IDENTITY_DRIFT"):
            self.store.read_record()

    def test_replaced_capacity_marker_with_same_bytes_blocks_recovery(self):
        self.prepare()
        self.store.acquire_guards(self.baseline, existing_ok=False)
        replacement = self.root / "replacement"
        replacement.write_bytes(journal.CAPACITY)
        replacement.chmod(0o600)
        os.replace(replacement, self.root / journal.CAPACITY_MARKER)
        with self.assertRaisesRegex(Hold, "EVIDENCE_IDENTITY_DRIFT"):
            self.store.read_record()
        self.assertTrue((self.root / journal.TASK_MARKER).exists())
        self.assertTrue((self.root / journal.RECONCILER_MARKER).exists())

    def test_capacity_marker_hardlink_blocks_new_evidence(self):
        os.link(self.root / journal.CAPACITY_MARKER, self.root / "extra-link")
        with self.assertRaisesRegex(Hold, "UNSAFE_FILE"):
            self.prepare()
        self.assertFalse((self.root / journal.EVIDENCE).exists())

    def test_capacity_replacement_during_read_is_detected(self):
        self.prepare()
        original_read = files.read

        def replace_after_read(fd, name, **kwargs):
            value = original_read(fd, name, **kwargs)
            if name == journal.CAPACITY_MARKER:
                replacement = self.root / "replacement"
                replacement.write_bytes(journal.CAPACITY)
                replacement.chmod(0o600)
                os.replace(replacement, self.root / journal.CAPACITY_MARKER)
            return value

        with mock.patch.object(files, "read", side_effect=replace_after_read):
            with self.assertRaisesRegex(Hold, "CAPACITY_IDENTITY_DRIFT"):
                self.store.read_record()

    def test_partial_identity_write_is_preserved_and_never_admitted(self):
        original_create = files.create

        def interrupted(fd, name, value, **kwargs):
            if name == "capacity-identity.json":
                raise OSError("synthetic interruption")
            return original_create(fd, name, value, **kwargs)

        with mock.patch.object(files, "create", side_effect=interrupted):
            with self.assertRaisesRegex(OSError, "synthetic interruption"):
                self.prepare()
        self.assertTrue((self.root / journal.EVIDENCE).is_dir())
        self.assertEqual((self.root / journal.CAPACITY_MARKER).read_bytes(), journal.CAPACITY)
        with self.assertRaises(OSError):
            self.store.read_record()
        with self.assertRaises(FileExistsError):
            self.prepare()

    def test_old_evidence_without_identity_is_not_silently_adopted(self):
        self.prepare()
        (self.root / journal.EVIDENCE / "capacity-identity.json").unlink()
        with self.assertRaises(FileNotFoundError):
            self.store.read_record()
        self.assertTrue((self.root / journal.EVIDENCE / "journal.json").is_file())


if __name__ == "__main__":
    unittest.main()
