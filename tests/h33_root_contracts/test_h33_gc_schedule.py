"""Root-owned scheduling contracts using a synthetic in-memory Docker inventory."""
from contextlib import ExitStack, contextmanager, nullcontext
from datetime import datetime, timedelta, timezone
import fcntl
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import h01_docker_gc_safe as h01
from scripts import h454_paired_rollback_gc as gc
from scripts.h33_wss_transaction import Hold
from tests.test_h454_paired_rollback_gc import recovery_fixture


def container(name, number, *, running=False, network="bridge", age=4):
    return {
        "name": name, "id": f"{number:064x}", "image": f"sha256:{number + 100:064x}",
        "status": "running" if running else "exited", "running": running, "restarting": False,
        "finished": (datetime.now(timezone.utc) - timedelta(days=age)).isoformat(),
        "restart": "unless-stopped", "network": network, "pid": "", "ipc": "",
        "volumes": [], "links": [], "mounts": ["bind", "bind"],
        "mount_targets": ["/state", "/run/h454/workspace-registry.json"],
        "labels": {}, "readonly": True, "health": None,
    }


@unittest.skipUnless(os.geteuid() == 0, "root filesystem contract")
class GCScheduleTests(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.root = Path(work.name).resolve()
        self.lock = self.root / "deploy.lock"
        self.lock.touch(mode=0o600)
        self.approval = self.root / "batch.json"
        self.state = self.root / "state"
        self.now = 200
        self.commands = []
        self.expire_after_proxy = False

        relay = container(gc.RELAY, 900, running=True)
        proxy = container(gc.PROXY, 901, running=True, network="container:" + relay["id"])
        self.inventory = {item["name"]: item for item in (relay, proxy)}
        self.inventory.update(recovery_fixture())
        self.pins = {"relay_name": gc.RELAY, "sidecar_name": gc.PROXY,
                     "relay_id": relay["id"], "sidecar_id": proxy["id"],
                     "relay_image": relay["image"], "sidecar_image": proxy["image"]}
        for i in range(1, 6):
            suffix = f"personal-scheduled-{i}-rollback"
            old = container(gc.RELAY + "-h454-" + suffix, i, age=i + 3)
            side = container(gc.PROXY + "-h454-" + suffix, i + 10, age=i + 3,
                             network="container:" + old["id"])
            self.inventory.update({item["name"]: item for item in (old, side)})
        selected, _ = gc.plan(self.inventory, self.pins, set(), datetime.now(timezone.utc))
        self.selected = gc.pair_identity(selected[0])
        self.unapproved = gc.pair_identity(selected[1])
        self.write_approval()

        stack = ExitStack()
        self.addCleanup(stack.close)
        for module, name, value in (
            (h01, "DEPLOY_LOCK", self.lock), (h01, "SCHEDULED_APPROVAL", self.approval),
            (gc, "STATE", self.state),
        ):
            stack.enter_context(patch.object(module, name, value))
        stack.enter_context(patch.object(h01.time, "time", side_effect=lambda: self.now))
        stack.enter_context(patch.object(h01.socket, "gethostname", return_value=h01.TARGET_HOST))
        self.release = stack.enter_context(patch.object(h01.release, "verify"))
        stack.enter_context(patch.object(h01, "protected_identity", return_value=("VERIFIED", "sha256:" + "f" * 64)))
        self.host_pending = stack.enter_context(patch.object(gc, "require_no_host_cutover_pending"))
        self.policy = stack.enter_context(patch.object(gc, "load_policy", return_value=gc.EXPECTED_POLICY))
        refs = set(gc.CAPACITY_RECOVERY_ANCHORS | gc.CURRENT_CUTOVER_ANCHORS)
        self.pins_check = stack.enter_context(patch.object(gc, "protected_refs", return_value=(self.pins, refs)))
        stack.enter_context(patch.object(gc, "inventory", side_effect=lambda: dict(self.inventory)))
        self.paired_lock = stack.enter_context(patch.object(gc, "locked", side_effect=lambda **_: nullcontext()))
        stack.enter_context(patch.object(gc, "docker", side_effect=self.docker))
        stack.enter_context(patch.object(gc, "maybe_remove_image", return_value=False))

    def write_approval(self, **overrides):
        document = {"schema": 1, "release_sha": "a" * 40, "not_before": 100, "expires": 300,
                    "approved_pairs": [self.selected]}
        document.update(overrides)
        self.approval.write_text(json.dumps(document), encoding="ascii")
        self.approval.chmod(0o600)

    def docker(self, *args, **kwargs):
        self.assertEqual(args[:2], ("container", "rm"))
        self.assertEqual(len(args), 3)
        self.assertTrue((self.state / "pending.json").is_file())
        self.assertEqual(len(list(self.state.glob("*.attempted"))), 1)
        self.commands.append(args[2])
        name, obj = next((name, obj) for name, obj in self.inventory.items() if obj["id"] == args[2])
        self.assertFalse(obj["running"])
        del self.inventory[name]
        if self.expire_after_proxy:
            self.now = 300

    def test_existing_job_runs_only_exact_batch_once_and_then_plans(self):
        result = h01.run_scheduled_gc()
        self.assertEqual(result["status"], "GC_PASS")
        self.assertEqual(result["paired_gc"]["removed_pairs"], 1)
        self.assertEqual(self.commands, [self.selected[2], self.selected[1]])
        self.assertTrue(set(self.unapproved[1:3]).issubset({obj["id"] for obj in self.inventory.values()}))
        result = h01.run_scheduled_gc()
        self.assertEqual((result["status"], result["schedule_approval"]), ("DRY_RUN", "already_attempted"))
        self.assertEqual(self.commands, [self.selected[2], self.selected[1]])
        self.assertEqual(self.release.call_count, 2)

    def test_expiry_between_removals_leaves_interruption_protection(self):
        self.expire_after_proxy = True
        with self.assertRaisesRegex(h01.GCBlocked, "scheduled_approval_outside_window"):
            h01.run_scheduled_gc()
        self.assertEqual(self.commands, [self.selected[2]])
        self.assertTrue((self.state / "pending.json").is_file())
        with self.assertRaisesRegex(h01.GCBlocked, "paired_gc_previous_gc_interrupted"):
            h01.run_scheduled_gc()
        self.assertEqual(self.commands, [self.selected[2]])

    def test_pending_journal_appearing_at_lock_acquisition_blocks_claim(self):
        @contextmanager
        def lock_with_interruption(**kwargs):
            self.state.mkdir(mode=0o700)
            (self.state / "pending.json").touch(mode=0o600)
            yield
        self.paired_lock.side_effect = lock_with_interruption
        with self.assertRaisesRegex(h01.GCBlocked, "paired_gc_previous_gc_interrupted"):
            h01.run_scheduled_gc()
        self.assertEqual(self.commands, [])
        self.assertEqual(list(self.state.glob("*.attempted")), [])

    def test_stale_identity_and_pending_markers_stop_before_claim(self):
        self.write_approval(approved_pairs=[(self.selected[0], "b" * 64, *self.selected[2:])])
        with self.assertRaisesRegex(h01.GCBlocked, "paired_gc_approval_scope_drift"):
            h01.run_scheduled_gc()
        self.write_approval()
        self.host_pending.side_effect = gc.Blocked("HOST_CUTOVER_PENDING")
        with self.assertRaisesRegex(h01.GCBlocked, "paired_gc_host_cutover_pending"):
            h01.run_scheduled_gc()
        self.host_pending.side_effect = None
        self.pins_check.side_effect = gc.Blocked("ROLLOUT_PENDING")
        with self.assertRaisesRegex(h01.GCBlocked, "paired_gc_rollout_pending"):
            h01.run_scheduled_gc()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.commands, [])

    def test_future_and_expired_approvals_only_run_paired_preview(self):
        self.now = 99
        self.assertEqual(h01.run_scheduled_gc()["schedule_approval"], "not_yet_valid")
        self.now = 300
        self.assertEqual(h01.run_scheduled_gc()["schedule_approval"], "expired")
        self.approval = self.root / "absent.json"
        with patch.object(h01, "SCHEDULED_APPROVAL", self.approval):
            self.assertEqual(h01.run_scheduled_gc()["schedule_approval"], "absent")
            self.policy.return_value = None
            with patch.object(gc, "active_pins_path", return_value=None):
                with self.assertRaisesRegex(h01.GCBlocked, "scheduled_paired_policy_required"):
                    h01.run_scheduled_gc()
        self.release.assert_not_called()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.commands, [])

    def test_lock_contention_release_drift_and_unsafe_approval_refuse(self):
        with self.lock.open("rb") as held_lock:
            fcntl.flock(held_lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaisesRegex(h01.GCBlocked, "scheduled_approval_or_lock_unavailable"):
                h01.run_scheduled_gc()
        self.release.side_effect = Hold("INSTALLED_RELEASE_CHANGED")
        with self.assertRaisesRegex(h01.GCBlocked, "scheduled_approval_or_lock_unavailable"):
            h01.run_scheduled_gc()
        self.release.reset_mock()
        self.approval.chmod(0o644)
        with self.assertRaisesRegex(h01.GCBlocked, "scheduled_approval_or_lock_unavailable"):
            h01.run_scheduled_gc()
        self.release.assert_not_called()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.commands, [])
