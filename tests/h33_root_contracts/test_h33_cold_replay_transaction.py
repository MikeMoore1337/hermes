"""Synthetic, root-owned cold staging and uncertain-response recovery contracts."""
from __future__ import annotations

from contextlib import contextmanager
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import h33_cold_replay_transaction as cold
from scripts.h33_wss_transaction import Hold


def scope():
    return cold.Scope(transaction_id="1" * 64, release_sha="2" * 40,
        old_relay_id="a" * 64, old_proxy_id="b" * 64,
        relay_image="sha256:" + "c" * 64, proxy_image="sha256:" + "d" * 64,
        escrow_sha256="e" * 64, bind_manifest_sha256="f" * 64, inventory_sha256="3" * 64,
        markers_sha256="4" * 64, capacity_identity_sha256="5" * 64, pins_sha256="6" * 64,
        storage_topology_sha256="9" * 64, minimum_free_bytes=4096)


class Backend:
    def __init__(self):
        self.locked = False
        self.admitted = True
        self.saved = True
        self.marker_drift = False
        self.capacity_drift = False
        self.storage_drift = False
        self.free_bytes = 8192
        self.drift_after_relay = None
        self.settled = False
        self.failure = None
        self.relay = None
        self.proxy = None
        self.creates = []
        self.preexisting_ids = set()

    @contextmanager
    def maintenance(self, expected):
        if self.locked:
            raise Hold("SYNTHETIC_CONCURRENT_OPERATOR")
        self.locked = True
        try:
            yield
        finally:
            self.locked = False

    def assert_admission(self, expected):
        if not self.locked or not self.admitted:
            raise Hold("SYNTHETIC_ADMISSION_HOLD")

    def verify_saved(self, expected):
        if not self.saved:
            raise Hold("SYNTHETIC_EVIDENCE_DRIFT")

    def marker_fingerprints(self, expected):
        return ("0" * 64 if self.marker_drift else expected.markers_sha256,
                "0" * 64 if self.capacity_drift else expected.capacity_identity_sha256)

    def storage_observation(self, expected):
        return ("0" * 64 if self.storage_drift else expected.storage_topology_sha256,
                (self.free_bytes, self.free_bytes, self.free_bytes))

    def create_relay(self, expected):
        self.creates.append("relay")
        self.relay = "7" * 64
        if self.drift_after_relay == "markers":
            self.marker_drift = True
        elif self.drift_after_relay == "capacity":
            self.capacity_drift = True
        elif self.drift_after_relay == "space":
            self.free_bytes = 0
        if self.failure == "relay":
            raise TimeoutError("synthetic lost create response")
        return self.relay

    def verify_relay(self, expected, relay_id):
        if relay_id != self.relay or relay_id in self.preexisting_ids:
            raise Hold("SYNTHETIC_RELAY_DRIFT")

    def create_proxy(self, expected, relay_id):
        self.verify_relay(expected, relay_id)
        self.creates.append("proxy")
        self.proxy = "8" * 64
        if self.failure == "proxy":
            raise TimeoutError("synthetic lost create response")
        return self.proxy

    def verify_pair(self, expected, relay_id, proxy_id):
        self.verify_relay(expected, relay_id)
        if proxy_id != self.proxy:
            raise Hold("SYNTHETIC_PROXY_DRIFT")

    def confirm_create_settled(self, expected, kind, relay_id, candidate_id):
        if not self.settled or candidate_id != (self.relay if kind == "relay" else self.proxy):
            raise Hold("SYNTHETIC_CREATE_NOT_SETTLED")


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only durable filesystem contract")
class ColdReplayTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-cold-transaction-")
        self.path = Path(self.tmp.name)
        self.fd = os.open(self.path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.journal = cold.Journal(self.fd, scope())
        self.backend = Backend()

    def tearDown(self):
        os.close(self.fd)
        self.tmp.cleanup()

    def test_stages_once_and_keeps_durable_new_id_mapping(self):
        result = cold.stage(self.backend, self.journal)
        self.assertEqual(result, cold.Record("STAGED", "7" * 64, "8" * 64))
        self.assertEqual(sorted(p.name for p in self.path.iterdir()), [f"{i:02}.json" for i in range(6)])
        reopened = cold.Journal(self.fd, scope())
        self.assertEqual(cold.stage(self.backend, reopened), result)
        self.assertEqual(self.backend.creates, ["relay", "proxy"])

    def test_existing_schema_two_journal_remains_readable(self):
        # This is the on-disk schema written before partial-proxy recovery
        # added a separate journal kind; it must not require migration.
        document = {"schema": 2, "scope": cold.asdict(scope()),
                    "record": {"phase": "PREPARED", "relay_id": "", "proxy_id": ""},
                    "previous_sha256": ""}
        raw = (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        cold.files.create(self.fd, "00.json", raw)
        self.assertEqual(self.journal.read(), cold.Record("PREPARED"))
        self.journal.append(cold.Record("PREPARED"), cold.Record("RELAY_CREATING"))
        self.assertEqual(self.journal.read(), cold.Record("RELAY_CREATING"))

    def test_lost_relay_reply_requires_proven_settled_adoption_before_continuation(self):
        self.backend.failure = "relay"
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        self.assertEqual(self.journal.read().phase, "RELAY_CREATING")
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        with self.assertRaisesRegex(Hold, "SYNTHETIC_CREATE_NOT_SETTLED"):
            cold.reconcile_created(self.backend, self.journal, candidate_id="7" * 64)
        self.assertEqual(self.backend.creates, ["relay"])
        self.backend.settled = True
        with self.assertRaisesRegex(Hold, "SYNTHETIC_CREATE_NOT_SETTLED"):
            cold.reconcile_created(self.backend, self.journal, candidate_id="9" * 64)
        self.assertEqual(cold.reconcile_created(self.backend, self.journal, candidate_id="7" * 64).phase,
                         "RELAY_CREATED")
        self.backend.failure = None
        self.assertEqual(cold.stage(self.backend, self.journal).phase, "STAGED")
        self.assertEqual(self.backend.creates, ["relay", "proxy"])

    def test_lost_proxy_reply_is_not_retried_and_preserves_relay_mapping(self):
        self.backend.failure = "proxy"
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        self.assertEqual(self.journal.read(), cold.Record("PROXY_CREATING", "7" * 64))
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        self.backend.settled = True
        self.assertEqual(cold.reconcile_created(self.backend, self.journal, candidate_id="8" * 64).phase,
                         "PAIR_CREATED")
        self.assertEqual(cold.stage(self.backend, self.journal).phase, "STAGED")
        self.assertEqual(self.backend.creates, ["relay", "proxy"])

    def test_drift_and_foreign_files_hold_without_creates(self):
        self.backend.admitted = False
        with self.assertRaisesRegex(Hold, "SYNTHETIC_ADMISSION_HOLD"):
            cold.stage(self.backend, self.journal)
        self.backend.admitted = True
        self.backend.saved = False
        with self.assertRaisesRegex(Hold, "SYNTHETIC_EVIDENCE_DRIFT"):
            cold.stage(self.backend, self.journal)
        self.backend.saved = True
        self.backend.marker_drift = True
        with self.assertRaisesRegex(Hold, "COLD_MARKER_SCOPE_DRIFT"):
            cold.stage(self.backend, self.journal)
        self.backend.marker_drift = False
        self.backend.capacity_drift = True
        with self.assertRaisesRegex(Hold, "COLD_MARKER_SCOPE_DRIFT"):
            cold.stage(self.backend, self.journal)
        self.backend.capacity_drift = False
        self.backend.storage_drift = True
        with self.assertRaisesRegex(Hold, "COLD_STORAGE_TOPOLOGY_DRIFT"):
            cold.stage(self.backend, self.journal)
        self.backend.storage_drift = False
        self.backend.free_bytes = 4095
        with self.assertRaisesRegex(Hold, "COLD_STORAGE_RESERVE_UNAVAILABLE"):
            cold.stage(self.backend, self.journal)
        self.backend.free_bytes = 8192
        (self.path / "foreign").write_bytes(b"preserve")
        with self.assertRaisesRegex(Hold, "COLD_JOURNAL_FILES_INVALID"):
            cold.stage(self.backend, self.journal)
        self.assertEqual((self.path / "foreign").read_bytes(), b"preserve")
        self.assertEqual(self.backend.creates, [])

    def test_tampered_chain_or_changed_scope_is_never_accepted(self):
        cold.stage(self.backend, self.journal)
        head = self.path / "04.json"
        head.write_bytes(head.read_bytes().replace(b'"PAIR_CREATED"', b'"PAIR_TAMPERED"'))
        with self.assertRaises(Hold):
            self.journal.read()
        other = cold.Scope(**{**cold.asdict(scope()), "pins_sha256":"9" * 64})
        with self.assertRaises(Hold):
            cold.Journal(self.fd, other).read()

    def test_foreign_or_reused_ids_cannot_be_adopted(self):
        self.backend.failure = "relay"
        with self.assertRaises(Hold):
            cold.stage(self.backend, self.journal)
        self.backend.settled = True
        for candidate in (scope().old_relay_id, scope().old_proxy_id, "z" * 64, "7" * 12):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(Hold, "COLD_JOURNAL_ID_INVALID"):
                cold.reconcile_created(self.backend, self.journal, candidate_id=candidate)
        self.assertEqual(self.journal.read().phase, "RELAY_CREATING")

    def test_journal_write_failure_never_dispatches_or_automatically_retries(self):
        original = cold.files.create
        def interrupted(directory, name, value, **kwargs):
            original(directory, name, value, **kwargs)
            if name == "01.json":
                raise OSError("synthetic interruption after durable intent")
        with patch.object(cold.files, "create", side_effect=interrupted):
            with self.assertRaises(OSError):
                cold.stage(self.backend, self.journal)
        self.assertEqual(self.backend.creates, [])
        self.assertEqual(self.journal.read().phase, "RELAY_CREATING")
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        self.assertEqual(self.backend.creates, [])

    def test_marker_change_after_create_prevents_proxy_and_reconciliation(self):
        self.backend.drift_after_relay = "markers"
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        self.assertEqual(self.journal.read().phase, "RELAY_CREATING")
        self.assertEqual(self.backend.creates, ["relay"])
        self.backend.settled = True
        with self.assertRaisesRegex(Hold, "COLD_MARKER_SCOPE_DRIFT"):
            cold.reconcile_created(self.backend, self.journal, candidate_id="7" * 64)

    def test_capacity_change_after_create_prevents_proxy_and_reconciliation(self):
        self.backend.drift_after_relay = "capacity"
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        self.assertEqual(self.journal.read().phase, "RELAY_CREATING")
        self.assertEqual(self.backend.creates, ["relay"])
        self.backend.settled = True
        with self.assertRaisesRegex(Hold, "COLD_MARKER_SCOPE_DRIFT"):
            cold.reconcile_created(self.backend, self.journal, candidate_id="7" * 64)

    def test_marker_change_while_recording_intent_prevents_dispatch(self):
        append = self.journal.append
        def append_then_change(expected, value):
            append(expected, value)
            if value.phase == "RELAY_CREATING":
                self.backend.marker_drift = True
        with patch.object(self.journal, "append", side_effect=append_then_change):
            with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
                cold.stage(self.backend, self.journal)
        self.assertEqual(self.backend.creates, [])
        self.assertEqual(self.journal.read().phase, "RELAY_CREATING")

    def test_preexisting_container_cannot_be_recorded_as_new(self):
        self.backend.preexisting_ids.add("7" * 64)
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        self.assertEqual(self.journal.read().phase, "RELAY_CREATING")
        self.assertEqual(self.backend.creates, ["relay"])

    def test_space_loss_after_create_prevents_proxy_and_reconciliation(self):
        self.backend.drift_after_relay = "space"
        with self.assertRaisesRegex(Hold, "COLD_CREATE_OUTCOME_AMBIGUOUS"):
            cold.stage(self.backend, self.journal)
        self.assertEqual(self.journal.read().phase, "RELAY_CREATING")
        self.assertEqual(self.backend.creates, ["relay"])
        self.backend.settled = True
        with self.assertRaisesRegex(Hold, "COLD_STORAGE_RESERVE_UNAVAILABLE"):
            cold.reconcile_created(self.backend, self.journal, candidate_id="7" * 64)

    def test_old_journal_schema_is_not_automatically_migrated(self):
        cold.stage(self.backend, self.journal)
        first = self.path / "00.json"
        first.write_bytes(first.read_bytes().replace(b'"schema":2', b'"schema":1'))
        with self.assertRaisesRegex(Hold, "COLD_JOURNAL_DRIFT"):
            self.journal.read()


if __name__ == "__main__":
    unittest.main()
