"""Exercise the orchestrator with real local journal files and synthetic Docker."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest

from scripts import h33_wss_journal as journal
from scripts.h33_wss_transaction import Baseline, Hold, cutover, recover
from tests.test_h33_wss_transaction import SimulatedHost


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class DurableFlowTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-durable-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.fd = os.open(Path(self.tmp.name), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.fd)
        self.old_pins, self.old_source, self.new_source = b"old-pins", b"old-source", b"new-source"
        self.baseline = Baseline("a" * 64, "b" * 64, journal.sha256(self.old_pins), "d" * 64,
                                 journal.sha256(self.old_source), journal.sha256(self.new_source), 9)

    def new_host(self, fail_at="", *, fail_after=False):
        outer = self

        class Host(SimulatedHost):
            def __init__(self):
                super().__init__(fail_at, fail_after=fail_after)
                self.store = journal.Journal(outer.fd)

            def checked_baseline(self): return outer.baseline

            def persist_evidence(self, baseline):
                self.store.create_evidence(baseline, old_pins=outer.old_pins, old_source=outer.old_source,
                                           candidate=outer.new_source, marker=journal.CAPACITY)
                self.evidence = True

            def write_record(self, record):
                self.store.write_record(record)
                self.journal = record

            def read_record(self): return self.store.read_record()

            def acquire_guard(self, record, *, existing_ok):
                self.store.acquire_guards(record.baseline, existing_ok=existing_ok)
                self.guard = True

            def release_guard(self, record):
                self.store.remove_guard(record.baseline, journal.RECONCILER_MARKER)
                self.guard = False

            def complete(self, record):
                self.store.remove_guard(record.baseline, journal.TASK_MARKER)

            def verify_recovery_admission(self, record):
                self.store.read_evidence(record.baseline)
                super().verify_recovery_admission(record)

            def finish_recovery(self, record):
                self.store.remove_guard(record.baseline, journal.TASK_MARKER)

        return Host()

    def test_completed_flow_has_durable_record_and_removes_only_own_guards(self):
        host = self.new_host()
        result = cutover(host, self.baseline)
        self.assertEqual(result.phase, "COMPLETE")
        self.assertEqual(host.store.read_record(), result)
        self.assertFalse((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertFalse((Path(self.tmp.name) / journal.RECONCILER_MARKER).exists())
        self.assertEqual(host.relay, "running")

    def test_restart_after_file_phase_failure_uses_durable_candidate_id(self):
        host = self.new_host("pins", fail_after=True)
        with self.assertRaises(OSError): cutover(host, self.baseline)
        saved = journal.Journal(self.fd).read_record()
        self.assertEqual(saved.phase, "INSTALLING_PINS")
        self.assertEqual(saved.candidate_id, "1" * 64)
        # A fresh Journal object models process restart; synthetic Docker state
        # intentionally survives independently, as a daemon would.
        host.store = journal.Journal(self.fd)
        result = recover(host, host.read_record())
        self.assertEqual(result.phase, "RECOVERED")
        self.assertEqual(host.store.read_record(), result)
        self.assertEqual((host.old, host.source, host.pins, host.relay),
                         ("running", "old", "old", "running"))

    def test_lost_docker_response_is_durable_hold_not_a_retry(self):
        host = self.new_host("stop", fail_after=True)
        with self.assertRaises(OSError): cutover(host, self.baseline)
        self.assertEqual(journal.Journal(self.fd).read_record().phase, "STOPPING_OLD")
        with self.assertRaisesRegex(Hold, "DOCKER_OUTCOME_AMBIGUOUS"):
            recover(host, host.read_record())
        self.assertTrue((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertTrue((Path(self.tmp.name) / journal.RECONCILER_MARKER).exists())
        self.assertNotIn("restore_old", host.history)


    def test_interruption_after_complete_record_can_restore_the_exact_old_sidecar(self):
        host = self.new_host()

        def interrupted_complete(record):
            raise OSError("synthetic interruption before task guard removal")

        host.complete = interrupted_complete
        with self.assertRaises(OSError):
            cutover(host, self.baseline)
        saved = journal.Journal(self.fd).read_record()
        self.assertEqual(saved.phase, "COMPLETE")
        self.assertTrue((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertFalse((Path(self.tmp.name) / journal.RECONCILER_MARKER).exists())
        host.store = journal.Journal(self.fd)
        result = recover(host, saved)
        self.assertEqual(result.phase, "RECOVERED")
        self.assertEqual((host.old, host.source, host.pins, host.relay),
                         ("running", "old", "old", "running"))
        self.assertFalse((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertFalse((Path(self.tmp.name) / journal.RECONCILER_MARKER).exists())

    def test_interruption_between_guards_restores_without_touching_relay(self):
        from unittest.mock import patch

        host = self.new_host()
        create = journal.files.create

        def interrupt(directory, name, value, **kwargs):
            if name == journal.RECONCILER_MARKER:
                raise OSError("synthetic interruption between guards")
            return create(directory, name, value, **kwargs)

        with patch.object(journal.files, "create", side_effect=interrupt):
            with self.assertRaises(OSError):
                cutover(host, self.baseline)
        saved = journal.Journal(self.fd).read_record()
        self.assertEqual(saved.phase, "PREPARED")
        self.assertTrue((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertFalse((Path(self.tmp.name) / journal.RECONCILER_MARKER).exists())
        result = recover(host, saved)
        self.assertEqual(result.phase, "RECOVERED")
        self.assertEqual((host.old, host.source, host.pins, host.relay),
                         ("running", "old", "old", "running"))
        self.assertFalse((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertFalse((Path(self.tmp.name) / journal.RECONCILER_MARKER).exists())

    def test_lost_journal_acknowledgement_never_retries_docker_stop(self):
        host = self.new_host()
        write = host.write_record

        def interrupted_write(record):
            write(record)
            if record.phase == "STOPPING_OLD":
                raise OSError("synthetic lost journal acknowledgement")

        host.write_record = interrupted_write
        with self.assertRaises(OSError):
            cutover(host, self.baseline)
        saved = journal.Journal(self.fd).read_record()
        self.assertEqual(saved.phase, "STOPPING_OLD")
        with self.assertRaisesRegex(Hold, "DOCKER_OUTCOME_AMBIGUOUS"):
            recover(host, saved)
        self.assertTrue((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertNotIn("stop", host.history)
        self.assertEqual(host.relay, "running")


    def test_sigkill_after_first_guard_is_recoverable_from_durable_files(self):
        import signal
        from unittest.mock import patch

        pid = os.fork()
        if pid == 0:
            try:
                host = self.new_host()
                create = journal.files.create

                def kill_after_task_guard(directory, name, value, **kwargs):
                    result = create(directory, name, value, **kwargs)
                    if name == journal.TASK_MARKER:
                        os.kill(os.getpid(), signal.SIGKILL)
                    return result

                with patch.object(journal.files, "create", side_effect=kill_after_task_guard):
                    cutover(host, self.baseline)
            finally:
                os._exit(3)

        _, status = os.waitpid(pid, 0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status), signal.SIGKILL)
        saved = journal.Journal(self.fd).read_record()
        self.assertEqual(saved.phase, "PREPARED")
        self.assertTrue((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertFalse((Path(self.tmp.name) / journal.RECONCILER_MARKER).exists())
        host = self.new_host()
        host.evidence = True
        result = recover(host, saved)
        self.assertEqual(result.phase, "RECOVERED")
        self.assertEqual((host.old, host.source, host.pins, host.relay),
                         ("running", "old", "old", "running"))
        self.assertFalse((Path(self.tmp.name) / journal.TASK_MARKER).exists())
        self.assertFalse((Path(self.tmp.name) / journal.RECONCILER_MARKER).exists())


if __name__ == "__main__":
    unittest.main()
