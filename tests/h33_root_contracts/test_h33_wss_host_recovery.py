"""Local-only tests for identity-guarded WSS host recovery primitives."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import json
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from scripts import h33_wss_files as files
from scripts import h33_wss_host as host
from scripts import h33_wss_journal as journal
from scripts.h33_wss_transaction import Baseline, Hold, Record


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class StorageFilesystemTests(unittest.TestCase):
    def test_real_directory_facts_and_symlink_are_checked(self):
        with tempfile.TemporaryDirectory(prefix="h33-storage-fixture-") as temporary:
            path = Path(temporary)
            # /tmp is intentionally shared; production also verifies every parent.
            with mock.patch.object(host.release, "_directory"):
                result = host._storage_target(path)
                self.assertEqual(result["device"], path.stat().st_dev)
                self.assertEqual(result["inode"], path.stat().st_ino)
                self.assertGreater(result["available_bytes"], 0)
                link = path / "link"
                link.symlink_to(path, target_is_directory=True)
                with self.assertRaises(OSError):
                    host._storage_target(link)
                path.chmod(0o777)
                try:
                    with self.assertRaisesRegex(Hold, "STORAGE_DIRECTORY_UNSAFE"):
                        host._storage_target(path)
                finally:
                    path.chmod(0o700)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        self.root = Path("/synthetic-h33")
        self.relay = "a" * 64
        self.new = "b" * 64
        self.image = "sha256:" + "c" * 64
        self.pin_hash = "d" * 64
        labels = {"com.hermes.h454.role": "wss-proxy", "com.hermes.h454.request": "e" * 64}
        self.old = {"Config": {"Hostname": "f" * 12, "Env": ["SYNTHETIC=one"], "Labels": labels},
                    "HostConfig": {"NetworkMode": "container:" + self.relay, "OomKillDisable": None,
                                   "Mounts": [{"Target": "/run/h454-wss/proxy.mjs",
                                               "Source": str(self.root / host.CURRENT_SOURCE)}]}}
        self.candidate = {"Id": self.new, "Image": self.image, "Name": "/" + host.gc.PROXY,
                          "Config": copy.deepcopy(self.old["Config"]),
                          "HostConfig": copy.deepcopy(self.old["HostConfig"])}
        self.candidate["Config"]["Hostname"] = self.relay[:12]
        self.candidate["Config"]["Labels"]["com.hermes.h33.recovery"] = self.pin_hash
        self.candidate["HostConfig"]["Mounts"][0]["Source"] = str(self.root / "h33-active" / "proxy.mjs")
        self.candidate["HostConfig"]["OomKillDisable"] = False
        self.record = Record(Baseline("1" * 64, "2" * 64, "3" * 64, "4" * 64,
                                      "5" * 64, "6" * 64, 9), "CANDIDATE_CREATED", self.new)
        self.stack = [
            mock.patch.object(host, "RELAY", self.relay),
            mock.patch.object(host, "SIDECAR_IMAGE", self.image),
            mock.patch.object(host, "PINS_SHA256", self.pin_hash),
            mock.patch.object(host.gc, "PIN_ROOT", self.root),
            mock.patch.object(host, "_old_container", return_value=self.old),
            mock.patch.object(host.wss, "_inspect", side_effect=lambda *args: copy.deepcopy(self.candidate)),
        ]
        for patcher in self.stack:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_only_exact_candidate_with_expected_configuration_is_accepted(self):
        self.assertEqual(host._candidate(self.record, allow_names=(host.gc.PROXY,))["Id"], self.new)

    def test_foreign_label_hostname_environment_and_mount_are_refused(self):
        changes = (
            ("FOREIGN_CANDIDATE", lambda c: c["Config"]["Labels"].update({"com.hermes.h33.recovery": "foreign"})),
            ("CANDIDATE_HOSTNAME", lambda c: c["Config"].update(Hostname="unrelated")),
            ("CANDIDATE_CONFIG_DRIFT", lambda c: c["Config"]["Env"].append("NODE_OPTIONS=synthetic")),
            ("CANDIDATE_MOUNTS_DRIFT", lambda c: c["HostConfig"]["Mounts"][0].update(Source="/foreign")),
            ("CANDIDATE_OOM_POLICY_DRIFT", lambda c: c["HostConfig"].update(OomKillDisable=True)),
            ("CANDIDATE_HOST_CONFIG_DRIFT", lambda c: c["HostConfig"].update(Privileged=True)),
        )
        original = copy.deepcopy(self.candidate)
        for reason, change in changes:
            with self.subTest(reason=reason):
                self.candidate = copy.deepcopy(original)
                change(self.candidate)
                with self.assertRaisesRegex(Hold, reason):
                    host._candidate(self.record, allow_names=(host.gc.PROXY,))


class GarbageCollectionAdmissionTests(unittest.TestCase):
    def test_existing_or_symlinked_opt_in_is_refused(self):
        with tempfile.TemporaryDirectory(prefix="h33-gc-admission-") as tmp:
            receipt, policy = Path(tmp) / "receipt", Path(tmp) / "policy"
            with mock.patch.object(host.h01_gc, "ARCHIVE_RECEIPT", receipt), \
                 mock.patch.object(host.gc, "POLICY", policy), \
                 mock.patch.object(host.gc, "ACTIVE_POLICY", Path(tmp) / "active"):
                host._assert_gc_remains_closed()
                receipt.write_bytes(b"foreign")
                with self.assertRaisesRegex(Hold, "GC_OPT_IN_DRIFT"):
                    host._assert_gc_remains_closed()
                receipt.unlink()
                policy.symlink_to(Path(tmp) / "missing")
                with self.assertRaises((Hold, OSError)):
                    host._assert_gc_remains_closed()

    def test_exact_paired_policy_allows_receipt_without_legacy_fallback(self):
        with tempfile.TemporaryDirectory(prefix="h33-gc-paired-") as tmp:
            receipt, policy, active = (Path(tmp) / name for name in ("receipt", "policy", "active"))
            receipt.write_bytes(b"synthetic")
            with mock.patch.object(host.h01_gc, "ARCHIVE_RECEIPT", receipt), \
                 mock.patch.object(host.gc, "POLICY", policy), \
                 mock.patch.object(host.gc, "ACTIVE_POLICY", active), \
                 mock.patch.object(host.gc, "load_policy", return_value=host.gc.EXPECTED_POLICY):
                host._assert_gc_remains_closed()


class ReconcilerReadOnlyTests(unittest.TestCase):
    def test_stopped_sidecar_is_refused_before_marker_or_docker_start(self):
        scope = {"events": [], "running": False, "Hold": Hold}
        exec("def _snapshot(*args):\n"
             "    return {}, {'State': {'Running': running}}\n"
             "def reconcile(config):\n"
             "    relay, sidecar = _snapshot(config)\n"
             "    if not sidecar['State']['Running']:\n"
             "        events.append('marker_created')\n"
             "        events.append('docker_start')\n"
             "        return 'RESTARTED'\n"
             "    return 'READY'\n", scope)
        namespace = SimpleNamespace(reconcile=scope["reconcile"], Hold=Hold)
        original = scope["_snapshot"]
        with self.assertRaisesRegex(Hold, "SIDECAR_NOT_RUNNING"):
            host._read_only_reconcile(namespace, "synthetic")
        self.assertEqual(scope["events"], [])
        self.assertIs(scope["_snapshot"], original)
        scope["running"] = True
        self.assertEqual(host._read_only_reconcile(namespace, "synthetic"), "READY")
        self.assertIs(scope["_snapshot"], original)

    def test_guard_is_not_released_after_failed_final_verification(self):
        record = Record(Baseline(*("a" * 64 for _ in range(6)), 9), "RELEASING_GUARD", "b" * 64)
        adapter = host.HostBackend()
        with mock.patch.object(host, "_relay_unchanged"), \
             mock.patch.object(adapter, "verify_candidate_locked", side_effect=Hold("CANDIDATE_NOT_RUNNING")), \
             mock.patch.object(journal.Journal, "remove_guard") as remove:
            with self.assertRaisesRegex(Hold, "CANDIDATE_NOT_RUNNING"):
                adapter.release_guard(record)
            remove.assert_not_called()


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class AnchorPreservationTests(unittest.TestCase):
    def test_candidate_uses_new_directory_and_never_replaces_original_anchor(self):
        with tempfile.TemporaryDirectory(prefix="h33-anchor-fixture-") as temp:
            root = Path(temp)
            fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                old_pins, old_source, candidate = b"old-pins", b"old-source", b"candidate-source"
                baseline = Baseline("a" * 64, "b" * 64, journal.sha256(old_pins), "d" * 64,
                                    journal.sha256(old_source), journal.sha256(candidate), 9)
                files.create(fd, "pins.json", old_pins)
                files.create(fd, "proxy.mjs", old_source, mode=0o444)
                files.create(fd, journal.CAPACITY_MARKER, journal.CAPACITY)
                journal.Journal(fd).create_evidence(baseline, old_pins=old_pins, old_source=old_source,
                                                    candidate=candidate, marker=journal.CAPACITY)

                @contextmanager
                def fixture_root():
                    yield fd
                with mock.patch.object(host.gc, "PIN_ROOT", root), \
                     mock.patch.object(host, "_root_directory", fixture_root), \
                     mock.patch.object(host, "_relay_unchanged"), \
                     mock.patch.object(host, "_old_container"):
                    host.HostBackend().install_source(Record(baseline, "INSTALLING_SOURCE"))
                self.assertEqual((root / "pins.json").read_bytes(), old_pins)
                self.assertEqual((root / "proxy.mjs").read_bytes(), old_source)
                self.assertEqual((root / "h33-active" / "proxy.mjs").read_bytes(), candidate)
                self.assertEqual((root / "h33-active" / "prepare.pending").read_bytes(),
                                 journal.guard_value(baseline))
            finally:
                os.close(fd)


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class FileRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-recovery-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.fd)
        self.old_source, self.new_source = b"old-source", b"new-source"
        original_pins = {"version": 1, "relay_id": "a" * 64, "relay_name": "fixture-relay",
                         "relay_image": "sha256:" + "b" * 64, "network_id": "d" * 64,
                         "network_name": "fixture-network", "relay_ipv4": "172.29.0.2",
                         "gateway_ipv4": "172.29.0.1", "sidecar_id": "e" * 64,
                         "sidecar_name": "fixture-sidecar", "sidecar_image": "sha256:" + "f" * 64,
                         "profile_sha256": "0" * 64, "proxy_sha256": journal.sha256(self.old_source),
                         "ca_sha256": "1" * 64, "certificate_sha256": "2" * 64,
                         "key_sha256": "3" * 64, "tls_directory": str(self.root / "tls")}
        self.new_relay, self.new_relay_image = "4" * 64, "sha256:" + "5" * 64
        self.new_sidecar, self.new_image = "c" * 64, "sha256:" + "6" * 64
        self.new_profile = "7" * 64
        candidate_pins = dict(original_pins, relay_id=self.new_relay, relay_image=self.new_relay_image,
                              sidecar_id=self.new_sidecar, sidecar_image=self.new_image,
                              proxy_sha256=journal.sha256(self.new_source), profile_sha256=self.new_profile)
        self.old_pins = json.dumps(original_pins).encode("ascii")
        self.new_pins = json.dumps(candidate_pins).encode("ascii")
        self.baseline = Baseline("a" * 64, "b" * 64, journal.sha256(self.old_pins), "d" * 64,
                                 journal.sha256(self.old_source), journal.sha256(self.new_source), 9)
        self.record = Record(self.baseline, "RECOVERY_BEGIN", "c" * 64)
        self.store = journal.Journal(self.fd)
        files.create(self.fd, journal.CAPACITY_MARKER, journal.CAPACITY)
        self.store.create_evidence(self.baseline, old_pins=self.old_pins, old_source=self.old_source,
                                   candidate=self.new_source, marker=journal.CAPACITY)
        files.create(self.fd, "pins.json", self.old_pins)
        files.create(self.fd, "proxy.mjs", self.old_source, mode=0o444)
        self.active = self.root / "h33-active"
        self.active.mkdir(mode=0o700)
        self.active_fd = os.open(self.active, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.addCleanup(os.close, self.active_fd)
        files.create(self.active_fd, "pins.json", self.new_pins)
        files.create(self.active_fd, "proxy.mjs", self.new_source, mode=0o444)
        self.config = self.root / "config"
        self.config.mkdir(mode=0o700)
        self.policy = self.config / "active.json"
        evidence = journal._open_directory(self.fd, journal.EVIDENCE)
        try:
            files.create(evidence, "candidate-pins.json", self.new_pins)
        finally:
            os.close(evidence)

        @contextmanager
        def fixture_root():
            yield self.fd
        self.root_patch = mock.patch.object(host, "_root_directory", fixture_root)
        self.relay_patch = mock.patch.object(host, "_relay_unchanged")
        self.root_patch.start(); self.addCleanup(self.root_patch.stop)
        self.relay_patch.start(); self.addCleanup(self.relay_patch.stop)
        patchers = [mock.patch.object(host, "RELAY", self.new_relay),
                    mock.patch.object(host, "RELAY_IMAGE", self.new_relay_image),
                    mock.patch.object(host, "SIDECAR_IMAGE", self.new_image),
                    mock.patch.object(host, "CURRENT_SOURCE_SHA256", journal.sha256(self.new_source)),
                    mock.patch.object(host.gc, "PIN_ROOT", self.root),
                    mock.patch.object(host.gc, "ACTIVE_POLICY", self.policy),
                    mock.patch.object(host, "_candidate", return_value={}),
                    mock.patch.object(host.wss, "profile_sha256", return_value=self.new_profile)]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_restores_only_the_sealed_original_and_is_idempotent(self):
        adapter = host.HostBackend()
        adapter.restore_source_and_pins(self.record)
        adapter.restore_source_and_pins(self.record)
        self.assertEqual((self.root / "pins.json").read_bytes(), self.old_pins)
        self.assertEqual((self.root / "proxy.mjs").read_bytes(), self.old_source)
        self.assertEqual((self.active / "proxy.mjs").read_bytes(), self.new_source)

    def test_completion_requires_exact_candidate_pins_and_preserves_task_guard(self):
        record = Record(self.baseline, "COMPLETE", self.new_sidecar)
        files.create(self.fd, journal.TASK_MARKER, journal.guard_value(self.baseline))
        evidence = self.root / journal.EVIDENCE / "candidate-pins.json"
        evidence.write_bytes(b"foreign")
        adapter = host.HostBackend()
        with mock.patch.object(host, "_candidate", return_value={"State": {"Running": True}}), \
             mock.patch.object(host.stage1.legacy, "healthy", return_value=True), \
             mock.patch.object(host.gc, "validate_active_pins"), \
             mock.patch.object(journal.Journal, "read_record", return_value=record):
            with self.assertRaisesRegex(Hold, "CANDIDATE_PINS_EVIDENCE_DRIFT"):
                adapter.complete(record)
        self.assertFalse(self.policy.exists())
        self.assertTrue((self.root / journal.TASK_MARKER).exists())
        self.assertIsNone(adapter.active_fd)

    def test_equal_bytes_at_replaced_active_pin_inode_are_refused(self):
        record = Record(self.baseline, "COMPLETE", self.new_sidecar)
        locked = os.open(self.active / "pins.json", os.O_RDONLY | os.O_NOFOLLOW)
        try:
            host._assert_candidate_pin_evidence(self.fd, self.active_fd, locked, record)
            replacement = self.active / "replacement"
            replacement.write_bytes(self.new_pins)
            replacement.chmod(0o600)
            os.replace(replacement, self.active / "pins.json")
            with self.assertRaisesRegex(Hold, "ACTIVE_PIN_LOCK_RACE"):
                host._assert_candidate_pin_evidence(self.fd, self.active_fd, locked, record)
        finally:
            os.close(locked)

    def test_capacity_replacement_during_completion_retains_task_guard(self):
        record = Record(self.baseline, "COMPLETE", self.new_sidecar)
        files.create(self.fd, journal.TASK_MARKER, journal.guard_value(self.baseline))
        evidence = journal._open_directory(self.fd, journal.EVIDENCE)
        try:
            files.create(evidence, "journal.json", files.encode_record(record))
        finally:
            os.close(evidence)
        verify_pins = host._assert_candidate_pin_evidence
        calls = []

        def replace_marker_after_second_check(*args):
            verify_pins(*args)
            calls.append(1)
            if len(calls) == 2:
                replacement = self.root / "replacement"
                replacement.write_bytes(journal.CAPACITY)
                replacement.chmod(0o600)
                os.replace(replacement, self.root / journal.CAPACITY_MARKER)

        adapter = host.HostBackend()
        with mock.patch.object(host, "_candidate", return_value={"State": {"Running": True}}), \
             mock.patch.object(host.stage1.legacy, "healthy", return_value=True), \
             mock.patch.object(host.gc, "validate_active_pins"), \
             mock.patch.object(host, "_assert_gc_remains_closed"), \
             mock.patch.object(host.gc, "active_pins_path", return_value=self.active / "pins.json"), \
             mock.patch.object(host, "_assert_candidate_pin_evidence", side_effect=replace_marker_after_second_check):
            with self.assertRaisesRegex(Hold, "EVIDENCE_IDENTITY_DRIFT"):
                adapter.complete(record)
        self.assertTrue((self.root / journal.TASK_MARKER).exists())
        self.assertIsNone(adapter.active_fd)

    def test_foreign_pins_refuse_before_changing_proxy(self):
        (self.active / "pins.json").write_bytes(b"foreign")
        with self.assertRaisesRegex(Hold, "FOREIGN_PINS"):
            host.HostBackend().restore_source_and_pins(self.record)
        self.assertEqual((self.root / "proxy.mjs").read_bytes(), self.old_source)
        self.assertEqual((self.active / "pins.json").read_bytes(), b"foreign")

    def test_matching_but_tampered_live_and_saved_candidate_pins_are_refused(self):
        altered = json.loads(self.new_pins)
        altered["gateway_ipv4"] = "172.29.0.3"
        foreign = json.dumps(altered).encode("ascii")
        (self.active / "pins.json").write_bytes(foreign)
        (self.root / journal.EVIDENCE / "candidate-pins.json").write_bytes(foreign)
        with self.assertRaisesRegex(Hold, "FOREIGN_PINS"):
            host.HostBackend().restore_source_and_pins(self.record)
        self.assertEqual((self.root / "proxy.mjs").read_bytes(), self.old_source)
        self.assertEqual((self.active / "pins.json").read_bytes(), foreign)

    def test_selector_removal_interruption_preserves_anchors_and_is_retryable(self):
        expected = (json.dumps(host.gc.EXPECTED_ACTIVE_POLICY, sort_keys=True,
                               separators=(",", ":")) + "\n").encode("ascii")
        self.policy.write_bytes(expected)
        self.policy.chmod(0o600)
        with mock.patch.object(host.os, "unlink", side_effect=OSError("synthetic interruption")):
            with self.assertRaises(OSError):
                host.HostBackend().restore_source_and_pins(self.record)
        self.assertEqual((self.root / "proxy.mjs").read_bytes(), self.old_source)
        self.assertEqual((self.root / "pins.json").read_bytes(), self.old_pins)
        self.assertTrue(self.policy.exists())
        host.HostBackend().restore_source_and_pins(self.record)
        host.HostBackend().restore_source_and_pins(self.record)
        self.assertFalse(self.policy.exists())

    def test_stranded_temporary_file_prevents_reporting_recovery(self):
        (self.root / "h33-pins.json.tmp").symlink_to(self.root / "missing")
        with self.assertRaisesRegex(Hold, "TEMPORARY_FILE_REVIEW_REQUIRED"):
            host._no_unresolved_temporary_files(self.fd)
        self.assertTrue((self.root / "h33-pins.json.tmp").is_symlink())


if __name__ == "__main__":
    unittest.main()
