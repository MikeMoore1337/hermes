"""Synthetic active-pins selection: no Docker daemon or production data."""
from __future__ import annotations

import json
import hashlib
import fcntl
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import h454_paired_rollback_gc as gc


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class ActivePinsSelectionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-gc-active-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.pin_root = self.root / "pins"
        self.approvals = self.root / "approvals"
        self.config = self.root / "config"
        for directory in (self.pin_root, self.approvals, self.config):
            directory.mkdir(mode=0o700)
        self.policy = self.config / "active.json"
        self.old = {"relay_id": "a" * 64, "sidecar_id": "b" * 64,
                    "relay_image": "sha256:" + "c" * 64}
        self.active = {"relay_id": "d" * 64, "sidecar_id": "e" * 64,
                       "relay_image": "sha256:" + "f" * 64}
        self.write(self.pin_root / "pins.json", self.old)
        for patcher in (mock.patch.object(gc, "PIN_ROOT", self.pin_root),
                        mock.patch.object(gc, "APPROVAL_ROOT", self.approvals),
                        mock.patch.object(gc, "HOST_STATE_ROOT", self.root),
                        mock.patch.object(gc, "ACTIVE_POLICY", self.policy)):
            patcher.start()
            self.addCleanup(patcher.stop)

    @staticmethod
    def write(path: Path, value: dict):
        path.write_text(json.dumps(value), encoding="ascii")
        path.chmod(0o600)

    def opt_in(self):
        active_dir = self.pin_root / "h33-active"
        active_dir.mkdir(mode=0o700)
        self.write(active_dir / "pins.json", self.active)
        self.write(self.policy, gc.EXPECTED_ACTIVE_POLICY)
        return active_dir

    def test_absent_opt_in_keeps_original_behavior(self):
        current, refs = gc.protected_refs()
        self.assertEqual(current, self.old)
        self.assertIn(self.old["relay_id"], refs)

    def test_capacity_recovery_anchors_remain_protected_without_json_references(self):
        _, refs = gc.protected_refs()
        self.assertTrue({
            "20fcf6c6ef731007f4cfc0a6c0f347a577f24e3ee5c33a024aa750a635c5f643",
            "3e02498f680c1fc0bcbd67d09f3bbfcc00c1d98e63d473762bf280e4f902074a",
            "9cea654a31b0f545e834d2e953c368f05bd11f9676c1a49e7b1f9696fe3f6086",
            "132261b83e1ac8bf22cbd6540213684ec00d5ad4500b7e2cc473f1eb2e99bef9",
            "6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754",
            "hermes-brc-relay-h454-personal-1035-rollback",
            "hermes-h454-wss-proxy-h454-personal-1035-rollback",
            "hermes-h454-wss-proxy-capacity-1031-rollback",
        } <= refs)
        renamed = {"id": "3e02498f680c1fc0bcbd67d09f3bbfcc00c1d98e63d473762bf280e4f902074a",
                   "name": "renamed", "status": "exited", "running": False,
                   "restarting": False, "restart": "no", "labels": {},
                   "readonly": True, "mounts": ["bind"]}
        self.assertFalse(gc.retired(renamed, refs))
        with mock.patch.object(gc, "docker", side_effect=AssertionError("protected image queried")):
            self.assertFalse(gc.maybe_remove_image(
                "sha256:132261b83e1ac8bf22cbd6540213684ec00d5ad4500b7e2cc473f1eb2e99bef9", {}, refs))

    def test_current_cutover_anchors_are_retained_even_if_history_rotates(self):
        _, refs = gc.protected_refs()
        relay = "e00187077a642a7cfd82e9ed38c731870a8cce936014dc074c4616e3188d8fcf"
        proxy = "858ce8dd12ae723919ab9a4668e2b037f512a1f7da25ebdabd4ec4d3dea92687"
        self.assertTrue({relay, proxy,
            "6daf5e6acb6c68d42f5fe59362ae6d6efe95a70a616778e605cf5267258ff024",
            "6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754",
            "hermes-brc-relay-h454-personal-stage2b-859657c0-rollback",
            "hermes-h454-wss-proxy-h454-personal-stage2b-859657c0-rollback"} <= refs)
        self.assertFalse(gc.in_scope("personal-stage2b-859657c0-rollback"))
        for cid in (relay, proxy):
            renamed = {"id": cid, "name": "renamed", "status": "exited", "running": False,
                       "restarting": False, "restart": "no", "labels": {},
                       "readonly": True, "mounts": ["bind"]}
            with self.subTest(cid=cid):
                self.assertFalse(gc.retired(renamed, refs))
        with mock.patch.object(gc, "docker", side_effect=AssertionError("protected image queried")):
            for digest in ("6daf5e6acb6c68d42f5fe59362ae6d6efe95a70a616778e605cf5267258ff024",
                           "6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754"):
                self.assertFalse(gc.maybe_remove_image("sha256:" + digest, {}, refs))

    def test_host_cutover_marker_or_symlink_blocks_before_selecting_refs(self):
        marker = self.root / "hermes-h454-personal-1035-cutover.pending"
        marker.write_bytes(b"synthetic")
        with self.assertRaisesRegex(gc.Blocked, "HOST_CUTOVER_PENDING"):
            gc.protected_refs()
        marker.unlink()
        marker.symlink_to(self.root / "missing")
        with self.assertRaisesRegex(gc.Blocked, "HOST_CUTOVER_PENDING"):
            gc.protected_refs()

    def test_unrelated_host_marker_does_not_expand_scope(self):
        (self.root / "hermes-other-service.pending").write_bytes(b"synthetic")
        self.assertEqual(gc.protected_refs()[0], self.old)

    def test_marker_created_during_directory_scan_fails_closed(self):
        listdir = os.listdir
        def create_after_snapshot(fd):
            names = listdir(fd)
            (self.root / "hermes-h454-new-cutover.pending").write_bytes(b"synthetic")
            return names
        with mock.patch.object(gc.os, "listdir", side_effect=create_after_snapshot):
            with self.assertRaisesRegex(gc.Blocked, "HOST_PENDING_ROOT_CHANGED"):
                gc.protected_refs()

    def test_unreadable_or_symlinked_host_pending_root_fails_closed(self):
        with mock.patch.object(gc.os, "listdir", side_effect=PermissionError("synthetic")):
            with self.assertRaisesRegex(gc.Blocked, "HOST_PENDING_UNREADABLE"):
                gc.protected_refs()
        link = self.root / "linked-root"
        link.symlink_to(self.root, target_is_directory=True)
        with mock.patch.object(gc, "HOST_STATE_ROOT", link):
            with self.assertRaises(gc.Blocked):
                gc.protected_refs()

    def test_opt_in_selects_verified_active_and_preserves_old_references(self):
        active_dir = self.opt_in()
        with mock.patch.object(gc, "validate_active_pins", return_value=self.active) as validate:
            current, refs = gc.protected_refs()
        self.assertEqual(current, self.active)
        self.assertTrue({self.old["relay_id"], self.old["sidecar_id"], self.active["relay_id"]} <= refs)
        validate.assert_called_once_with(active_dir / "pins.json")

    def test_opt_in_never_falls_back_on_missing_or_changed_active_pins(self):
        active_dir = self.opt_in()
        (active_dir / "pins.json").unlink()
        with self.assertRaises((gc.Blocked, OSError)):
            gc.protected_refs()
        self.write(active_dir / "pins.json", self.active)
        with mock.patch.object(gc, "validate_active_pins", return_value=self.old):
            with self.assertRaisesRegex(gc.Blocked, "ACTIVE_PINS_CHANGED"):
                gc.protected_refs()

    def test_invalid_or_symlinked_opt_in_and_pending_never_fall_back(self):
        active_dir = self.opt_in()
        self.write(self.policy, {"schema": True, "scope": "h33-wss-active-v1"})
        with self.assertRaisesRegex(gc.Blocked, "ACTIVE_POLICY_INVALID"):
            gc.protected_refs()
        self.policy.unlink()
        self.policy.symlink_to(self.root / "missing")
        with self.assertRaises((gc.Blocked, OSError)):
            gc.protected_refs()
        self.policy.unlink()
        self.write(self.policy, gc.EXPECTED_ACTIVE_POLICY)
        (active_dir / "prepare.pending").write_bytes(b"pending")
        with self.assertRaisesRegex(gc.Blocked, "ACTIVE_ROLLOUT_PENDING"):
            gc.protected_refs()

    def test_gc_holds_both_original_and_active_pin_locks(self):
        active = self.opt_in()
        with mock.patch.object(gc, "LOCK", self.root / "absent-upgrade.lock"):
            with gc.locked(apply=False):
                for path in (self.pin_root / "pins.json", active / "pins.json"):
                    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW)
                    try:
                        with self.assertRaises(BlockingIOError):
                            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    finally:
                        os.close(fd)


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class ActivePinRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-active-runtime-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.active = self.root / "active"
        self.tls = self.root / "tls"
        self.active.mkdir(mode=0o700)
        self.tls.mkdir(mode=0o700)
        self.data = {"proxy.mjs": b"fixture-proxy", "ca.crt": b"fixture-ca",
                     "relay.crt": b"fixture-cert", "relay.key": b"fixture-key"}
        for name, value in self.data.items():
            path = (self.active if name == "proxy.mjs" else self.tls) / name
            path.write_bytes(value)
            if name == "relay.key":
                os.chown(path, 0, 65534)
            path.chmod(0o440 if name == "relay.key" else 0o444)
        digest = lambda name: hashlib.sha256(self.data[name]).hexdigest()
        self.pins = {"version": 1, "relay_id": "a" * 64, "relay_name": gc.RELAY,
                     "relay_image": "sha256:" + "b" * 64, "network_id": "c" * 64,
                     "network_name": "fixture", "relay_ipv4": "172.29.0.2",
                     "gateway_ipv4": "172.29.0.1", "sidecar_id": "d" * 64,
                     "sidecar_name": gc.PROXY, "sidecar_image": "sha256:" + "e" * 64,
                     "profile_sha256": "f" * 64, "proxy_sha256": digest("proxy.mjs"),
                     "ca_sha256": digest("ca.crt"), "certificate_sha256": digest("relay.crt"),
                     "key_sha256": digest("relay.key"), "tls_directory": str(self.tls)}
        self.path = self.active / "pins.json"
        self.path.write_text(json.dumps(self.pins), encoding="ascii")
        self.path.chmod(0o600)
        self.mounts = [{"Source": str(path), "Destination": "/run/h454-wss/" + name}
                       for name, path in (("proxy.mjs", self.active / "proxy.mjs"),
                                          ("relay.crt", self.tls / "relay.crt"),
                                          ("relay.key", self.tls / "relay.key"))]
        self.sidecar = {"State": {"Running": True, "Restarting": False, "Pid": 12345}, "Mounts": self.mounts}
        self.real_stat = os.stat
        self.mismatch = False

        def stat_fixture(path, *args, **kwargs):
            if isinstance(path, str) and path.startswith("/proc/12345/root/run/h454-wss/"):
                name = path.rsplit("/", 1)[-1]
                if self.mismatch and name == "proxy.mjs":
                    return self.real_stat(self.tls / "relay.crt")
                return self.real_stat((self.active if name == "proxy.mjs" else self.tls) / name)
            return self.real_stat(path, *args, **kwargs)

        patchers = [mock.patch.object(gc.wss, "_snapshot", side_effect=lambda *args: ({}, self.sidecar)),
                    mock.patch.object(gc.wss, "_namespace"), mock.patch.object(gc.wss, "_tls"),
                    mock.patch.object(gc.os, "stat", side_effect=stat_fixture)]
        for patcher in patchers:
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_running_pinned_files_and_mounts_are_verified_without_start(self):
        self.assertEqual(gc.validate_active_pins(self.path), self.pins)
        gc.wss._tls.assert_called_once()

    def test_stopped_sidecar_or_changed_inode_is_refused(self):
        self.sidecar["State"]["Running"] = False
        with self.assertRaisesRegex(gc.Blocked, "ACTIVE_WSS_NOT_RUNNING"):
            gc.validate_active_pins(self.path)
        self.sidecar["State"]["Running"] = True
        self.mismatch = True
        with self.assertRaisesRegex(gc.Blocked, "ACTIVE_MOUNT_DRIFT"):
            gc.validate_active_pins(self.path)

    def test_changed_proxy_bytes_are_refused(self):
        (self.active / "proxy.mjs").chmod(0o644)
        (self.active / "proxy.mjs").write_bytes(b"foreign")
        (self.active / "proxy.mjs").chmod(0o444)
        with self.assertRaisesRegex(gc.Blocked, "ACTIVE_FILE_DRIFT"):
            gc.validate_active_pins(self.path)


if __name__ == "__main__":
    unittest.main()
