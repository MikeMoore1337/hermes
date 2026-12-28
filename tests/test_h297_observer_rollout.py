"""Synthetic-only observer cutover, recovery and release admission."""
from copy import deepcopy
from datetime import datetime, timezone
import io
import json
import tarfile
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import h297_observer_rollout as op
from scripts.h297_observer_rollout import plan, tx, host, gc, pair, legacy, v2
from tests import test_h853_pair as fixture


class ObserverAdmission(unittest.TestCase):
    def test_compiled_observer_must_be_the_pinned_regular_file(self):
        buf = io.BytesIO()
        data = b"x"*op.OBSERVER_BYTES
        with tarfile.open(fileobj=buf, mode="w") as archive:
            obj = tarfile.TarInfo(Path(op.OBSERVER).name)
            obj.size = len(data)
            archive.addfile(obj, io.BytesIO(data))
        with patch.object(host, "docker", return_value=buf.getvalue()) as docker:
            with self.assertRaisesRegex(ValueError, "OBSERVER_DRIFT"):
                op.check_observer(fixture.NEW[0])
            with patch.object(op, "OBSERVER_SHA", pair.digest(data)):
                op.check_observer(fixture.NEW[0])
            docker.assert_called_with("cp", fixture.NEW[0] + ":" + op.OBSERVER, "-")

    def test_review_ledger_remains_unapproved_and_bound(self):
        ledger = Path(__file__).resolve().parents[1] / "docs/security/h853-625ce2b8-cve-dispositions.json"
        data = json.loads(ledger.read_bytes())
        self.assertEqual(pair.digest(ledger.read_bytes()), op.LEDGER)
        self.assertCountEqual([row["id"] for row in data["cves"]], op.RISK)
        self.assertEqual(data["owner_approval"], "NOT_GRANTED")
        self.assertNotEqual(data["evidence"]["image_id"], op.CONFIG)

    def test_decision_is_private_scoped_and_time_limited(self):
        doc = dict(scope="h297-observer-only", release="3"*40, start_utc=10000, source=op.SOURCE,
                   config=op.CONFIG, archive=op.ARCHIVE, runtime=op.CONFIG, predecessor=op.COMMITTED,
                   inventory=op.INVENTORY, baseline=op.RUNTIME, wss=plan.PROXY_SHA,
                   reconnect_seconds=900, report=op.REPORT, ledger=op.LEDGER,
                   accepted_residual_cves=list(op.RISK), security_qa_approved=True,
                   authorize_switch_and_rollback=True)
        with (patch.object(gc, "private_json", return_value=doc) as load,
              patch.object(op.rotation, "installed_release", return_value=True),
              patch.object(tx, "RELEASE") as release,
              patch.object(op.time, "time", return_value=10001) as now):
            release.read_text.return_value = doc["release"]
            self.assertEqual(op.decision(op.CONFIG), v2.fingerprint(doc))
            load.assert_called_once_with(op.OWNER, mode=0o600)
            for change in (dict(runtime=plan.MANIFEST), dict(reconnect_seconds=120),
                           dict(authorize_switch_and_rollback=1), dict(accepted_residual_cves=[]),
                           dict(source=plan.OCI_SOURCE), dict(allow_enrollment=True), dict(report="0"*64)):
                with patch.dict(doc, change), self.assertRaisesRegex(ValueError, "OWNER_DECISION"):
                    op.decision(op.CONFIG)
            for when in (9999, 11200, 20000):
                now.return_value = when
                with self.assertRaisesRegex(ValueError, "WINDOW_CLOSED"):
                    op.decision(op.CONFIG)
            op.decision(op.CONFIG, recovery=True)
            release.read_text.return_value = "0"*40
            with self.assertRaisesRegex(ValueError, "RELEASE_DRIFT"):
                op.decision(op.CONFIG, recovery=True)

    def test_observer_must_republish_all_eleven_after_switch(self):
        def stamp(t):
            return datetime.fromtimestamp(t, timezone.utc).isoformat()
        packet = dict(schema=1, observed_at=stamp(120), workspaces=[{}]*5,
                      devices=[dict(status="online")]*3, personal_devices=[dict(status="online")]*3,
                      native_devices=[dict(name=name, status=status) for name, status in (
                          ("H454 Windows native read-only", "online"),
                          ("H454 Hermes VPS native read-only", "online"),
                          ("H454 YFC VPS native read-only", "online"),
                          ("H15 Windows native read-only", "paused"),
                          ("H454 Windows SCM read-only", "offline"))])
        with (patch.object(op, "bridge_snapshot") as read, patch.object(op.time, "sleep"),
              patch.object(op.time, "monotonic", side_effect=[0, 1, 2, 3, 4, 5, 6])):
            read.side_effect = [op.SnapshotRejected("snapshot_stale_or_future"),
                                dict(packet, observed_at=stamp(90)),
                                dict(packet, native_devices=packet["native_devices"][:-1]),
                                dict(packet, personal_devices=[]), packet]
            op.wait_observation(100)
            self.assertEqual(read.call_count, 5)
        with (patch.object(op.time, "monotonic", side_effect=[0, 1, 121]),
              patch.object(op.time, "sleep"), patch.object(op, "bridge_snapshot", return_value=packet)):
            packet["native_devices"][-1]["status"] = "online"
            with self.assertRaisesRegex(ValueError, "OBSERVER_NOT_RECOVERED"):
                op.wait_observation(100)

    def test_previous_receipt_and_runtime_cannot_be_substituted(self):
        with (patch.object(gc, "private_dir"), patch.object(pair, "private_record", return_value=b"{}"),
              self.assertRaisesRegex(ValueError, "PREVIOUS_COMMIT")):
            op.predecessor()
        with (patch.object(op.rotation, "present", return_value=False), patch.object(plan, "capacity"),
              patch.object(op, "predecessor"), patch.object(plan, "artifacts"),
              patch.object(op.rotation, "collect", return_value=({},)),
              patch.object(op.rotation, "runtime_pin", return_value=op.RUNTIME),
              self.assertRaisesRegex(ValueError, "INVENTORY_DRIFT")):
            op.baseline()

    def test_staging_uses_two_stopped_objects_with_pinned_wss_and_no_launch(self):
        journal = Mock()
        record = dict(old=fixture.OLD, approval=fixture.APPROVAL, image=op.CONFIG)
        labels = {"com.hermes.h454.request": "a"*64, "com.hermes.h454.role": "wss-proxy"}
        with (patch.object(host, "inspect", return_value=dict(Config=dict(Labels=labels))),
              patch.object(tx.owner, "create", side_effect=fixture.NEW) as create):
            self.assertEqual(op.stage(record, journal), list(fixture.NEW))
        first, second = [call.args[0] for call in create.call_args_list]
        for args, name in zip((first, second), pair.NAMES):
            self.assertEqual(args[0], "create")
            self.assertIn("--pull=never", args)
            self.assertIn(tx.LABEL + "=" + fixture.APPROVAL, args)
            self.assertIn(name + op.STAGED, args)
        self.assertEqual(first[-1], op.CONFIG)
        self.assertIn("container:" + fixture.NEW[0], second)
        self.assertIn(pair.IMAGES[1], second)
        self.assertIn(f"type=bind,src={plan.PROXY},dst=/run/h454-wss/proxy.mjs,readonly", second)


class ObserverTransition(unittest.TestCase):
    docker = fixture.Switch.docker

    def setUp(self):
        fixture.Switch.setUp(self)
        self.objects[fixture.OLD[0]]["Image"] = plan.MANIFEST
        self.objects[fixture.NEW[0]]["Image"] = op.CONFIG
        for i in fixture.NEW:
            obj = self.objects[i]
            obj["Name"] = obj["Name"].replace("-h853-staged", op.STAGED)
        self.start = deepcopy(self.objects)
        self.frames = {}
        self.reader = Mock()
        self.reader.online_fingerprints.return_value = fixture.SESSIONS
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        backup = folder / "relay-new.sqlite3"
        backup.write_bytes(b"synthetic")
        prior = dict(new=list(fixture.OLD), clients=list(fixture.SESSIONS), backup="old.sqlite3")

        def publish(k, data):
            self.assertNotIn(k, self.frames)
            self.frames[k] = data

        def stage(record, journal):
            for name, identity in zip(("relay", "proxy"), fixture.NEW):
                publish(name, identity.encode())
            return list(fixture.NEW)

        pair.private_record.side_effect = lambda p: self.frames[p.name]
        op.rotation.present.side_effect = lambda p: p.name in self.frames
        self.enterContext(patch.object(op, "STATE", folder / "test"))
        self.enterContext(patch.object(op, "predecessor", return_value=prior))
        self.enterContext(patch.object(op, "baseline", return_value=prior))
        self.enterContext(patch.object(op, "decision", return_value=fixture.APPROVAL))
        self.enterContext(patch.object(op, "candidate", return_value=op.CONFIG))
        self.enterContext(patch.object(op, "stage", side_effect=stage))
        self.enterContext(patch.object(op, "check_observer"))
        self.wait = self.enterContext(patch.object(op, "wait_observation"))
        self.enterContext(patch.object(op.rotation, "runtime_pin", return_value=op.RUNTIME))
        self.enterContext(patch.object(legacy, "snapshot", return_value=backup))
        self.enterContext(patch.object(gc, "private_dir"))
        self.enterContext(patch.object(gc, "private_json", side_effect=lambda p, **kw: json.loads(self.frames[p.name])))
        self.enterContext(patch.object(pair.PairJournal, "_append", side_effect=publish))

    def test_commit_after_observer_and_two_reconnects(self):
        op.apply(self.reader)
        self.assertEqual(self.frames["committed"], self.frames["prepared"])
        self.assertEqual(len(self.events), 8)
        self.wait.assert_called_once()
        self.assertEqual(self.probe.call_count, 2)
        self.assertEqual(self.probe.call_args_list[0].kwargs, {"budget": 900})
        self.assertEqual(self.probe.call_args_list[1].kwargs, {})
        with self.assertRaisesRegex(ValueError, "TERMINAL_RECEIPT"):
            op.recover(self.reader)

    def test_failure_after_each_docker_action_restores_previous_pair(self):
        for i in range(1, 9):
            with self.subTest(step=i):
                self.objects = deepcopy(self.start)
                self.frames.clear()
                self.events.clear()
                self.failure = i
                with self.assertRaisesRegex(OSError, "interrupted"):
                    op.apply(self.reader)
                self.assertEqual(self.frames["restored"], self.frames["prepared"])
                for identity in fixture.OLD:
                    self.assertEqual(self.objects[identity], self.start[identity])
                for identity in fixture.NEW:
                    self.assertEqual(self.objects[identity]["Name"], self.start[identity]["Name"])
                    self.assertIn(self.objects[identity]["State"]["Status"], ("created", "exited"))
                self.probe.assert_called_with(self.reader, list(fixture.OLD), list(fixture.SESSIONS),
                                              plan.MANIFEST, budget=900)
                op.STATE.rmdir()

    def test_expired_bridge_or_restart_loop_preserves_prior_pair(self):
        def failed(since):
            self.objects[fixture.NEW[0]]["State"]["Status"] = "restarting"
            raise ValueError("OBSERVER_NOT_RECOVERED")
        self.wait.side_effect = failed
        with self.assertRaisesRegex(ValueError, "OBSERVER_NOT_RECOVERED"):
            op.apply(self.reader)
        self.assertEqual(self.frames["restored"], self.frames["prepared"])
        self.assertNotIn("committed", self.frames)
        for identity in fixture.OLD:
            self.assertEqual(self.objects[identity], self.start[identity])

    def test_changed_membership_stops_before_first_stop(self):
        self.reader.online_fingerprints.side_effect = [fixture.SESSIONS, ()]
        with self.assertRaisesRegex(ValueError, "PRE_SWITCH_DRIFT"):
            op.apply(self.reader)
        self.assertFalse(self.events)
        self.assertNotIn("prepared", self.frames)

    def test_tampered_staging_label_blocks_apply(self):
        self.objects[fixture.NEW[1]]["Config"]["Labels"][tx.LABEL] = "0"*64
        with self.assertRaisesRegex(ValueError, "TRANSACTION_LABEL"):
            op.apply(self.reader)
        self.assertFalse(self.events)
