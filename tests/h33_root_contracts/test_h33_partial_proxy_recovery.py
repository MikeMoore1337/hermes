"""Recovery after GC removed a proxy but left its original relay intact."""
import hashlib
import json
import os
from pathlib import Path
import select
import signal
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts import h33_cold_replay_transaction as cold
from scripts import h33_partial_proxy_recovery as partial
from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold
from tests.h33_root_contracts.test_h33_cold_replay_transaction import Backend, scope


class PartialBackend(Backend):
    def __init__(self):
        super().__init__()
        self.relay_unchanged = True
        self.failure = None
        self.after_create = None
        self.allowed_scope = None

    def verify_partial_scope(self, expected):
        if expected != self.allowed_scope:
            raise Hold("SYNTHETIC_PARTIAL_SCOPE_DRIFT")

    def verify_existing_relay(self, expected):
        if not self.relay_unchanged:
            raise Hold("SYNTHETIC_OLD_RELAY_DRIFT")

    def create_partial_proxy(self, expected):
        self.verify_existing_relay(expected)
        self.creates.append("proxy")
        self.proxy = "8" * 64
        if self.after_create is not None:
            self.after_create()
        if self.failure:
            raise TimeoutError("synthetic lost create reply")
        return self.proxy

    def verify_partial_proxy(self, expected, proxy_id):
        self.verify_existing_relay(expected)
        if proxy_id != self.proxy:
            raise Hold("SYNTHETIC_PROXY_DRIFT")


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only durable filesystem contract")
class PartialProxyRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="h33-partial-proxy-")
        root = Path(self.temp.name)
        self.root = root
        self.gc_path, self.journal_path = root / "hermes-rollback-gc", root / "journal"
        self.gc_path.mkdir(mode=0o700)
        self.journal_path.mkdir(mode=0o700)
        self.gc_fd = os.open(self.gc_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.parent_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.fd = os.open(self.journal_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.base = scope()
        self.suffix = "nested-b8d3-rollback"
        self.pending = json.dumps({"schema": 1, "identity": [self.suffix, self.base.old_relay_id,
            self.base.old_proxy_id, self.base.relay_image, self.base.proxy_image]}).encode()
        files.create(self.gc_fd, "pending.json", self.pending)
        info = os.fstat(self.gc_fd)
        parent = os.fstat(self.parent_fd)
        self.partial_scope = partial.PartialScope(self.base, self.suffix, hashlib.sha256(self.pending).hexdigest(),
                                                   info.st_dev, info.st_ino, parent.st_dev, parent.st_ino)
        self.journal = partial.Journal(self.fd, self.gc_fd, self.parent_fd, self.partial_scope)
        self.backend = PartialBackend()
        self.backend.allowed_scope = self.partial_scope

    def tearDown(self):
        os.close(self.fd)
        os.close(self.gc_fd)
        os.close(self.parent_fd)
        self.temp.cleanup()

    def test_existing_relay_is_preserved_and_proxy_is_staged_once(self):
        result = partial.stage(self.backend, self.journal)
        self.assertEqual(result, cold.Record("STAGED", self.base.old_relay_id, "8" * 64))
        self.assertEqual(self.backend.creates, ["proxy"])
        self.assertEqual((self.gc_path / "pending.json").read_bytes(), self.pending)
        reopened = partial.Journal(self.fd, self.gc_fd, self.parent_fd, self.partial_scope)
        self.assertEqual(partial.stage(self.backend, reopened), result)
        self.assertEqual(self.backend.creates, ["proxy"])
        with self.assertRaises(Hold):
            cold.Journal(self.fd, self.base).read()

    def test_lost_reply_is_not_retried_and_requires_proven_settled_create(self):
        self.backend.failure = True
        with self.assertRaisesRegex(Hold, "PARTIAL_CREATE_OUTCOME_AMBIGUOUS"):
            partial.stage(self.backend, self.journal)
        self.assertEqual(self.journal.read(), cold.Record("PROXY_CREATING", self.base.old_relay_id))
        with self.assertRaisesRegex(Hold, "PARTIAL_CREATE_OUTCOME_AMBIGUOUS"):
            partial.stage(self.backend, self.journal)
        with self.assertRaisesRegex(Hold, "SYNTHETIC_CREATE_NOT_SETTLED"):
            partial.reconcile_created(self.backend, self.journal, candidate_id="8" * 64)
        self.backend.settled = True
        for invalid in (self.base.old_relay_id, self.base.old_proxy_id, "8" * 12):
            with self.subTest(candidate=invalid), self.assertRaisesRegex(Hold, "PARTIAL_JOURNAL_ID_INVALID"):
                partial.reconcile_created(self.backend, self.journal, candidate_id=invalid)
        self.assertEqual(partial.reconcile_created(self.backend, self.journal, candidate_id="8" * 64).phase,
                         "PROXY_CREATED")
        self.assertEqual(partial.stage(self.backend, self.journal).phase, "STAGED")
        self.assertEqual(self.backend.creates, ["proxy"])

    def test_pending_marker_capacity_space_or_relay_drift_fails_closed(self):
        cases = (("marker_drift", True, "COLD_MARKER_SCOPE_DRIFT"),
                 ("capacity_drift", True, "COLD_MARKER_SCOPE_DRIFT"),
                 ("free_bytes", 4095, "COLD_STORAGE_RESERVE_UNAVAILABLE"),
                 ("relay_unchanged", False, "SYNTHETIC_OLD_RELAY_DRIFT"))
        for name, value, reason in cases:
            with self.subTest(case=name):
                old = getattr(self.backend, name)
                setattr(self.backend, name, value)
                with self.assertRaisesRegex(Hold, reason):
                    partial.stage(self.backend, self.journal)
                setattr(self.backend, name, old)
        (self.gc_path / "pending.json").write_bytes(self.pending + b" ")
        with self.assertRaisesRegex(Hold, "PARTIAL_GC_INTENT_DRIFT"):
            partial.stage(self.backend, self.journal)
        self.assertEqual(self.backend.creates, [])

    def test_drift_after_create_requires_manual_reconciliation(self):
        self.backend.after_create = lambda: setattr(self.backend, "capacity_drift", True)
        with self.assertRaisesRegex(Hold, "PARTIAL_CREATE_OUTCOME_AMBIGUOUS"):
            partial.stage(self.backend, self.journal)
        self.assertEqual(self.journal.read().phase, "PROXY_CREATING")
        self.backend.settled = True
        with self.assertRaisesRegex(Hold, "COLD_MARKER_SCOPE_DRIFT"):
            partial.reconcile_created(self.backend, self.journal, candidate_id="8" * 64)
        self.assertEqual(self.backend.creates, ["proxy"])

    def test_crash_after_durable_intent_does_not_dispatch_or_retry(self):
        original = files.create
        def interrupted(directory, name, value, **kwargs):
            original(directory, name, value, **kwargs)
            if name == "01.json":
                raise OSError("synthetic interrupted journal write")
        with patch.object(files, "create", side_effect=interrupted):
            with self.assertRaises(OSError):
                partial.stage(self.backend, self.journal)
        self.assertEqual(self.backend.creates, [])
        with self.assertRaisesRegex(Hold, "PARTIAL_CREATE_OUTCOME_AMBIGUOUS"):
            partial.stage(self.backend, self.journal)
        self.assertEqual(self.backend.creates, [])

    def test_gc_intent_and_journal_are_bound_to_exact_scope(self):
        self.assertEqual(partial.expected_names(self.partial_scope),
            ("hermes-brc-relay-h454-nested-b8d3-rollback", "hermes-h454-wss-proxy-h454-nested-b8d3-rollback"))
        bad = partial.PartialScope(self.base, self.suffix, "f" * 64,
            self.partial_scope.gc_state_device, self.partial_scope.gc_state_inode,
            self.partial_scope.gc_parent_device, self.partial_scope.gc_parent_inode)
        with self.assertRaisesRegex(Hold, "PARTIAL_GC_INTENT_DRIFT"):
            partial.Journal(self.fd, self.gc_fd, self.parent_fd, bad)
        protected = partial.PartialScope(self.base, "capacity-1031-rollback", self.partial_scope.gc_pending_sha256,
            self.partial_scope.gc_state_device, self.partial_scope.gc_state_inode,
            self.partial_scope.gc_parent_device, self.partial_scope.gc_parent_inode)
        with self.assertRaisesRegex(Hold, "PARTIAL_SCOPE_INVALID"):
            partial.Journal(self.fd, self.gc_fd, self.parent_fd, protected)

    def test_backend_scope_cannot_differ_from_journal_scope(self):
        value = self.partial_scope
        self.backend.allowed_scope = partial.PartialScope(self.base, "list-7351-rollback", value.gc_pending_sha256,
            value.gc_state_device, value.gc_state_inode, value.gc_parent_device, value.gc_parent_inode)
        with self.assertRaisesRegex(Hold, "SYNTHETIC_PARTIAL_SCOPE_DRIFT"):
            partial.stage(self.backend, self.journal)
        self.assertEqual(self.backend.creates, [])

    def test_replaced_gc_directory_is_not_accepted_via_old_open_fd(self):
        self.gc_path.rename(self.root / "old-gc")
        self.gc_path.mkdir(mode=0o700)
        with self.assertRaisesRegex(Hold, "PARTIAL_GC_DIRECTORY_DRIFT"):
            partial.stage(self.backend, self.journal)
        self.assertEqual(self.backend.creates, [])

    def test_two_processes_cannot_create_twice_from_the_same_durable_intent(self):
        # This tests journal serialization only.  It does not exclude other
        # Docker clients or establish the required host maintenance boundary.
        self.journal.append(None, cold.Record("PREPARED"))
        ready_r, ready_w = os.pipe()
        go_r, go_w = os.pipe()
        calls_r, calls_w = os.pipe()
        diag_r, diag_w = os.pipe()
        children = []
        try:
            for _ in range(2):
                pid = os.fork()
                if pid == 0:
                    os.close(ready_r)
                    os.close(go_w)
                    os.close(calls_r)
                    os.close(diag_r)
                    class RacingBackend(PartialBackend):
                        gated = False
                        def verify_existing_relay(self, expected):
                            super().verify_existing_relay(expected)
                            if not self.gated:
                                self.gated = True
                                os.write(ready_w, b"1")
                                if os.read(go_r, 1) != b"G":
                                    raise RuntimeError("synthetic barrier failed")
                        def create_partial_proxy(self, expected):
                            os.write(calls_w, b"1")
                            return super().create_partial_proxy(expected)
                    backend = RacingBackend()
                    backend.allowed_scope = self.partial_scope
                    try:
                        partial.stage(backend, self.journal)
                        os._exit(0)
                    except (Hold, OSError) as exc:
                        if not backend.gated:
                            os.write(diag_w, str(exc).encode("ascii", errors="replace")[:120])
                            os.write(ready_w, b"E")
                        os._exit(1)
                    except BaseException as exc:
                        if not backend.gated:
                            os.write(diag_w, type(exc).__name__.encode("ascii"))
                            os.write(ready_w, b"E")
                        os._exit(2)
                children.append(pid)
            os.close(ready_w)
            ready_w = -1
            ready = b""
            while len(ready) < 2:
                if not select.select([ready_r], [], [], 5)[0]:
                    self.fail("synthetic concurrent processes did not reach the barrier")
                chunk = os.read(ready_r, 2 - len(ready))
                if not chunk:
                    self.fail("synthetic concurrent process exited before the barrier")
                ready += chunk
            if b"E" in ready:
                self.fail("synthetic pre-barrier hold: " + os.read(diag_r, 120).decode("ascii", errors="replace"))
            os.write(go_w, b"GG")
            codes = []
            deadline = time.monotonic() + 10
            while children and time.monotonic() < deadline:
                for pid in children[:]:
                    done, status = os.waitpid(pid, os.WNOHANG)
                    if done:
                        codes.append(os.waitstatus_to_exitcode(status))
                        children.remove(pid)
                if children:
                    time.sleep(0.01)
            if children:
                self.fail("synthetic concurrent processes did not finish")
            os.close(calls_w)
            calls_w = -1
            self.assertEqual(os.read(calls_r, 3), b"1")
            self.assertEqual(sorted(codes), [0, 1])
            self.assertEqual(self.journal.read().phase, "STAGED")
            self.assertEqual((self.gc_path / "pending.json").read_bytes(), self.pending)
        finally:
            for pid in children:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)
            for fd in (ready_r, ready_w, go_r, go_w, calls_r, calls_w, diag_r, diag_w):
                if fd >= 0:
                    os.close(fd)


if __name__ == "__main__":
    unittest.main()
