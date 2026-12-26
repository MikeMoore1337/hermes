"""Synthetic transaction-order tests; no Docker, VPS, secrets, or real network."""
from __future__ import annotations

from contextlib import contextmanager
import unittest

from scripts.h33_wss_transaction import Baseline, Hold, cutover, recover


BASE = Baseline("a" * 64, "b" * 64, "c" * 64, "d" * 64, "e" * 64, "f" * 64, 9)
NEW = "1" * 64


class SimulatedHost:
    def __init__(self, fail_at="", *, fail_after=False):
        self.fail_at = fail_at
        self.fail_after = fail_after
        self.failed = False
        self.journal = None
        self.evidence = False
        self.guard = False
        self.old = "running"
        self.candidate = "absent"
        self.source = "old"
        self.pins = "old"
        self.relay = "running"
        self.history = []

    @contextmanager
    def outer_locks(self):
        self.history.append("outer_lock")
        yield

    @contextmanager
    def pins_lock(self):
        self.history.append("pins_lock")
        yield

    def step(self, name, change=lambda: None):
        self.history.append(name)
        if self.fail_at == name and not self.failed and not self.fail_after:
            self.failed = True
            raise OSError("synthetic failure before operation")
        change()
        if self.fail_at == name and not self.failed and self.fail_after:
            self.failed = True
            raise OSError("synthetic failure after operation")

    def checked_baseline(self): return BASE
    def assert_no_transaction(self):
        if self.evidence or self.journal or self.guard:
            raise Hold("TRANSACTION_EXISTS")
    def persist_evidence(self, baseline):
        self.step("evidence", lambda: setattr(self, "evidence", True))
    def write_record(self, record):
        self.step("journal_" + record.phase, lambda: setattr(self, "journal", record))
    def read_record(self): return self.journal
    def acquire_guard(self, record, *, existing_ok):
        if self.guard and not existing_ok:
            raise Hold("FOREIGN_GUARD")
        self.step("guard", lambda: setattr(self, "guard", True))
    def release_guard(self, record):
        if not self.guard:
            raise Hold("GUARD_MISSING")
        self.step("unguard", lambda: setattr(self, "guard", False))
    def stop_old(self, record): self.step("stop", lambda: setattr(self, "old", "stopped"))
    def checkpoint_old(self, record): self.step("checkpoint", lambda: setattr(self, "old", "checkpoint"))
    def install_source(self, record): self.step("source", lambda: setattr(self, "source", "new"))
    def create_candidate(self, record):
        self.step("create", lambda: setattr(self, "candidate", "created"))
        return NEW
    def install_candidate_pins(self, record): self.step("pins", lambda: setattr(self, "pins", "new"))
    def start_candidate(self, record): self.step("start", lambda: setattr(self, "candidate", "running"))
    def verify_candidate_locked(self, record):
        self.step("verify_candidate")
        if (self.old, self.candidate, self.source, self.pins, self.relay) != (
            "checkpoint", "running", "new", "new", "running"
        ):
            raise Hold("CANDIDATE_INVALID")
    def verify_reconciler(self, record): self.step("reconciler")
    def complete(self, record): self.step("complete")
    def verify_recovery_admission(self, record):
        if record is None or not self.evidence:
            raise Hold("EVIDENCE_MISSING")
        if self.relay != "running":
            raise Hold("RELAY_CHANGED")
    def quarantine_candidate(self, record):
        if record.candidate_id != NEW or self.candidate not in ("created", "running", "quarantined"):
            raise Hold("FOREIGN_CANDIDATE")
        self.step("quarantine", lambda: setattr(self, "candidate", "quarantined"))
    def restore_source_and_pins(self, record):
        def restore():
            self.source, self.pins = "old", "old"
        self.step("restore_files", restore)
    def restore_old_sidecar(self, record): self.step("restore_old", lambda: setattr(self, "old", "running"))
    def verify_old_baseline_locked(self, record):
        self.step("verify_old")
        if (self.old, self.source, self.pins, self.relay) != ("running", "old", "old", "running"):
            raise Hold("OLD_BASELINE_INVALID")
    def finish_recovery(self, record): self.step("finish_recovery")


class TransactionTests(unittest.TestCase):
    def test_complete_preserves_relay_and_checks_reconciler_after_guard(self):
        host = SimulatedHost()
        result = cutover(host, BASE)
        self.assertEqual(result.phase, "COMPLETE")
        self.assertEqual((host.relay, host.old, host.candidate), ("running", "checkpoint", "running"))
        self.assertFalse(host.guard)
        self.assertLess(host.history.index("verify_candidate"), host.history.index("unguard"))
        self.assertLess(host.history.index("unguard"), host.history.index("reconciler"))

    def test_file_and_verification_failures_recover_without_touching_relay(self):
        for operation in ("source", "pins", "verify_candidate", "reconciler"):
            for after in (False, True):
                with self.subTest(operation=operation, after=after):
                    host = SimulatedHost(operation, fail_after=after)
                    with self.assertRaises((OSError, Hold)):
                        cutover(host, BASE)
                    self.assertTrue(host.guard)
                    result = recover(host, host.read_record())
                    self.assertEqual(result.phase, "RECOVERED")
                    self.assertEqual((host.old, host.source, host.pins, host.relay),
                                     ("running", "old", "old", "running"))
                    self.assertFalse(host.guard)

    def test_unacknowledged_docker_operations_never_auto_retry(self):
        for operation in ("stop", "checkpoint", "start"):
            for after in (False, True):
                with self.subTest(operation=operation, after=after):
                    host = SimulatedHost(operation, fail_after=after)
                    with self.assertRaises((OSError, Hold)):
                        cutover(host, BASE)
                    with self.assertRaisesRegex(Hold, "DOCKER_OUTCOME_AMBIGUOUS"):
                        recover(host, host.read_record())
                    self.assertTrue(host.guard)
                    self.assertNotIn("quarantine", host.history)
                    self.assertNotIn("restore_old", host.history)
                    self.assertEqual(host.relay, "running")

    def test_ambiguous_create_never_guesses_or_cleans_unknown_container(self):
        for after in (False, True):
            host = SimulatedHost("create", fail_after=after)
            with self.assertRaises(OSError): cutover(host, BASE)
            with self.assertRaisesRegex(Hold, "CANDIDATE_ID_AMBIGUOUS"):
                recover(host, host.read_record())
            self.assertTrue(host.guard)
            self.assertNotIn("quarantine", host.history)
            self.assertEqual(host.relay, "running")

    def test_foreign_candidate_is_not_quarantined(self):
        host = SimulatedHost("pins")
        with self.assertRaises(OSError): cutover(host, BASE)
        host.journal = type(host.journal)(host.journal.baseline, host.journal.phase, "2" * 64)
        with self.assertRaisesRegex(Hold, "FOREIGN_CANDIDATE"):
            recover(host, host.read_record())
        self.assertTrue(host.guard)
        self.assertEqual(host.candidate, "created")

    def test_recovery_refuses_a_journal_changed_after_review(self):
        host = SimulatedHost("pins")
        with self.assertRaises(OSError): cutover(host, BASE)
        reviewed = host.read_record()
        host.journal = type(reviewed)(reviewed.baseline, "STARTING_CANDIDATE", reviewed.candidate_id)
        with self.assertRaisesRegex(Hold, "RECOVERY_RECORD_CHANGED"):
            recover(host, reviewed)
        self.assertNotIn("quarantine", host.history)
        self.assertEqual(host.relay, "running")


if __name__ == "__main__":
    unittest.main()
