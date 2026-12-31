"""No system calls to Docker or MCP. Use the existing pair simulator and synthetic receipts."""
from copy import deepcopy
from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from scripts import h297_owner_client as client
from scripts import h297_staged_window as op
from scripts.h297_staged_window import first, gc, host, legacy, pair, plan, tx, v2
from tests import test_h297_observer_rollout as base
from tests import test_h853_pair as fixture


class Window(unittest.TestCase):
    def setUp(self):
        folder = Path(self.enterContext(tempfile.TemporaryDirectory()))
        for obj, key, value in ((first, "STATE", folder / "first"), (op, "STATE", folder / "next"),
                                (op, "OWNER", folder / "next/decision"), (first, "OWNER", folder / "old"),
                                (legacy, "BACKUPS", folder)):
            self.enterContext(patch.object(obj, key, value))
        first.STATE.mkdir()
        original = dict(release=op.ORIGINAL, start_utc=1798473960, scope="h297-observer-only",
                        runtime=first.MANIFEST)
        first.OWNER.write_bytes(v2.encode(original))
        self.rec = dict(old=list(fixture.OLD), clients=list(fixture.SESSIONS), image=first.MANIFEST,
                        approval=v2.fingerprint(original), backup="relay-first.sqlite3",
                        backup_sha=pair.digest(b"old"))
        (folder / self.rec["backup"]).write_bytes(b"old")
        (first.STATE / "intent").write_bytes(v2.encode(self.rec))
        for name, value in zip(("relay", "proxy"), fixture.NEW):
            (first.STATE / name).write_text(value)
        self.enterContext(patch.object(op, "INTENT", v2.fingerprint(self.rec)))
        self.enterContext(patch.object(first, "predecessor", return_value=dict(new=list(fixture.OLD),
                                                                             clients=list(fixture.SESSIONS))))
        self.enterContext(patch.object(gc, "private_dir"))
        self.enterContext(patch.object(gc, "private_json", side_effect=lambda p, **kw: json.loads(p.read_bytes())))
        self.enterContext(patch.object(pair, "private_record", side_effect=lambda p: p.read_bytes()))
        self.enterContext(patch.object(op, "check_backup"))
        self.enterContext(patch.object(op, "release_gate"))
        self.release = "f"*40

    def test_only_exact_original_three_receipts(self):
        self.assertEqual(op.source(), dict(self.rec, new=list(fixture.NEW)))
        (first.STATE / "prepared").touch()
        with self.assertRaisesRegex(ValueError, "FIRST_STATE"):
            op.source()
        (first.STATE / "prepared").unlink()
        (first.STATE / "intent").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "INTENT_DRIFT"):
            op.source()

    def test_original_owner_and_independent_pair_ids(self):
        (first.STATE / "relay").write_text(fixture.OLD[0])
        with self.assertRaisesRegex(ValueError, "INVALID_CONTAINER_IDS"):
            op.source()
        first.OWNER.write_bytes(v2.encode(dict(json.loads(first.OWNER.read_bytes()), extra=True)))
        with self.assertRaisesRegex(ValueError, "FIRST_DECISION"):
            op.source()

    def test_second_decision_does_not_inherit_the_first_window(self):
        record = op.source()
        op.STATE.mkdir()
        doc = op.document(self.release, record, 1000)
        op.OWNER.write_bytes(v2.encode(doc))
        with patch.object(op.time, "time", return_value=2199.9):
            self.assertEqual(op.decision(self.release, record), v2.fingerprint(doc))
        with patch.object(op.time, "time", return_value=2200):
            with self.assertRaisesRegex(ValueError, "WINDOW_CLOSED"):
                op.decision(self.release, record)
            op.decision(self.release, record, recovery=True)
        for delta in (dict(accepted_residual_cves=[]), dict(authorize_switch_and_rollback=1),
                      dict(release=op.ORIGINAL), dict(start_utc=True), dict(first_binding="0"*64)):
            op.OWNER.write_bytes(v2.encode(dict(doc, **delta)))
            with self.assertRaisesRegex(ValueError, "DECISION_DRIFT"):
                op.decision(self.release, record, recovery=True)

    def test_plan_and_noninteractive_authorization_cannot_create_decisions(self):
        with (patch.object(plan, "owner_host"), patch.object(gc, "locked"), patch.object(op, "delivery"),
              patch.object(op, "ready"), patch.object(plan, "capacity", return_value=7 << 30),
              patch.object(op.sys, "stdin") as stream, patch.object(legacy, "snapshot") as backup):
            stream.isatty.return_value = False
            self.assertEqual(op.execute("--plan", self.release)["status"], "H297_READY")
            with self.assertRaisesRegex(ValueError, "OWNER_TTY"):
                op.execute("--authorize", self.release)
            self.assertFalse(op.STATE.exists())
            backup.assert_not_called()

    def test_changed_inventory_blocks_even_if_runtime_matches(self):
        with (patch.object(plan, "capacity"), patch.object(plan, "artifacts"),
              patch.object(op.rotation, "runtime_pin", return_value=first.RUNTIME),
              patch.object(op.rotation, "collect", return_value=({},)),
              patch.object(first, "verify") as verify):
            with self.assertRaisesRegex(ValueError, "INVENTORY_DRIFT"):
                op.ready(op.source())
            verify.assert_not_called()


    def _committed(self, release):
        record = op.source()
        op.STATE.mkdir()
        doc = op.document(release, record, 1000)
        op.OWNER.write_bytes(v2.encode(doc))
        saved = dict(record, window=v2.fingerprint(doc), backup="relay-another.sqlite3")
        for name in ("prepared", "committed"):
            (op.STATE / name).write_bytes(v2.encode(saved))
        return record

    def test_committed_audit_after_source_delivery(self):
        record = self._committed(op.WINDOW_RELEASE)
        objects = {}
        for name, active, spare in zip(pair.NAMES, record["new"], record["old"], strict=True):
            objects[name] = dict(Id=active, State=dict(Status="running"))
            objects[name + first.PARKED] = dict(Id=spare, State=dict(Status="exited"))
        with (patch.object(plan, "owner_host"), patch.object(gc, "locked") as lock,
              patch.object(plan, "artifacts"), patch.object(first, "verify") as verify,
              patch.object(host, "inspect", side_effect=objects.__getitem__),
              patch.object(plan, "probe_wss", return_value=True) as probe,
              patch.object(legacy, "devices", return_value=9),
              patch.object(op, "observation", return_value=123),
              patch.object(plan, "capacity", return_value=6 << 30),
              patch.object(tx, "connected_owner") as owner):
            result = op.execute("--audit", self.release)
            self.assertEqual(result["status"], "H297_COMMITTED")
            lock.assert_called_once_with(apply=False)
            owner.assert_not_called()
            verify.assert_called_once()
            probe.assert_called_once_with(tuple(record["new"]))
            self.assertTrue(all(c.args == (self.release,) for c in op.release_gate.call_args_list))
            op.release_gate.assert_called_with(self.release)
            probe.return_value = False
            with self.assertRaisesRegex(ValueError, "TERMINAL_HEALTH"):
                op.status(self.release)
            objects[pair.NAMES[1] + first.PARKED]["State"]["Status"] = "running"
            with self.assertRaisesRegex(ValueError, "TERMINAL_PAIR"):
                op.status(self.release)
            with self.assertRaisesRegex(ValueError, "DECISION_DRIFT"):
                op.audit(self.release)

    def test_unapproved_or_changed_historical_decision_rejected(self):
        self._committed("a" * 40)
        with self.assertRaisesRegex(ValueError, "DECISION_DRIFT"):
            op.status(self.release)
        doc = json.loads(op.OWNER.read_bytes())
        doc["release"] = op.WINDOW_RELEASE
        op.OWNER.write_bytes(v2.encode(doc))
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_DRIFT"):
            op.status(self.release)

    def test_history_never_authorizes_recovery_switch_or_incomplete_state(self):
        record = self._committed(op.WINDOW_RELEASE)
        for recovery in (True, False):
            with self.assertRaisesRegex(ValueError, "DECISION_DRIFT"):
                op.decision(self.release, record, recovery=recovery)
        (op.STATE / "committed").rename(op.STATE / "restored")
        for name in ("restored", "prepared"):
            with self.assertRaisesRegex(ValueError, "DECISION_DRIFT"):
                op.status(self.release)
            (op.STATE / name).unlink()
        with self.assertRaisesRegex(ValueError, "DECISION_DRIFT"):
            op.status(self.release)

    def test_incomplete_states_have_read_only_diagnostics(self):
        with (patch.object(plan, "owner_host"), patch.object(gc, "locked") as lock,
              patch.object(tx, "connected_owner") as owner, patch.object(op, "delivery") as delivery):
            self.assertEqual(op.execute("--audit", self.release)["status"], "H297_UNUSED")
            record = op.source()
            op.STATE.mkdir()
            doc = op.document(self.release, record, 1000)
            op.OWNER.write_bytes(v2.encode(doc))
            self.assertEqual(op.execute("--audit", self.release)["status"], "H297_DECISION_ONLY")
            saved = dict(record, window=v2.fingerprint(doc), backup="relay-another.sqlite3")
            (op.STATE / "prepared").write_bytes(v2.encode(saved))
            self.assertEqual(op.execute("--audit", self.release)["status"], "H297_PREPARED")
            (op.STATE / "prepared").write_text("{}")
            with self.assertRaises(KeyError):
                op.execute("--audit", self.release)
            lock.assert_called_with(apply=False)
            owner.assert_not_called()
            delivery.assert_not_called()


class InstalledSource(unittest.TestCase):
    def test_delivery_validates_both_receipts_rollback_and_all_seven_units(self):
        release = "f"*40
        root = Path(self.enterContext(tempfile.TemporaryDirectory())).resolve()
        src, ui = root / "src", root / "ui"
        backup = src / (".backup-" + release[:12] + "-stamp")
        (backup / "scripts").mkdir(parents=True)
        for sha in (release, op.ORIGINAL):
            (ui / "releases" / ("main-" + sha)).mkdir(parents=True)
            folder = src / ("main-" + sha)
            folder.mkdir()
            receipt = folder / ".deployment-receipt.txt"
            receipt.write_text(f"SHA={sha}\nRESIDENT_ACTIVATED=no\nGC_MODE=owner_disabled_pinned\n"
                               f"ARCHIVE_SHA256={'b'*64}\nBACKUP={backup}\n"
                               f"PREVIOUS_UI={ui}/releases/main-{op.ORIGINAL}\n")
        active = "main-" + release
        (ui / "current").symlink_to(ui / "releases" / active)
        script = src / active / "scripts" / "test.py"
        stat = Mock(st_uid=0, st_mode=0o100400, st_nlink=1, st_size=400)
        with (patch.object(op, "__file__", str(script)),
              patch.object(op, "Path", side_effect=lambda p: ui if p == "/opt/hermes-control-center" else Path(p)),
              patch.object(Path, "lstat", return_value=stat),
              patch.object(op.subprocess, "run", return_value=Mock(returncode=0, stdout=b"active\n"*7)) as units):
            op.delivery(release)
            self.assertEqual(len(units.call_args.args[0]), 9)
            units.return_value.stdout = b"active\n"*6 + b"inactive\n"
            with self.assertRaisesRegex(ValueError, "UNITS"):
                op.delivery(release)
            receipt.write_text(receipt.read_text().replace("owner_disabled_pinned", "source"))
            with self.assertRaisesRegex(ValueError, "ROLLBACK_DRIFT"):
                op.delivery(release)
            stat.st_mode = 0o100600
            with self.assertRaisesRegex(ValueError, "RECEIPT_MODE"):
                op.delivery(release)


class Protocol(unittest.TestCase):
    def test_cold_return_uses_one_real_ready_frame_even_if_fragmented(self):
        output = io.BytesIO()
        receiver = Mock()
        receiver.proc.stdin = output
        client.Channel.write(receiver, "READY")
        line = output.getvalue()
        self.assertEqual(line, b'"READY"\n')
        owner = Mock()
        owner.online_fingerprints.return_value = fixture.SESSIONS
        for split in range(1, len(line)):
            transport = op.ReconnectedOwner(owner)
            with (patch.object(op.os, "read", side_effect=[line[:split], line[split:]]) as read,
                  patch.object(op.select, "select", return_value=([0], [], [])), patch("builtins.print") as show):
                for _ in range(2):
                    self.assertEqual(transport.online_fingerprints(), fixture.SESSIONS)
                show.assert_called_once_with("H297_CONNECT_MCP", flush=True)
                self.assertEqual(read.call_count, 2)

    def test_missing_stale_or_extra_frames_cannot_trigger_a_sample(self):
        for chunk in (b"", b'"READY"\\n', b'"READY"\n{}\n', b'"START"\n', None):
            owner = Mock()
            with (patch.object(op.os, "read", return_value=chunk),
                  patch.object(op.select, "select", return_value=([0] if chunk is not None else [], [], [])),
                  patch("builtins.print"), self.assertRaisesRegex(ValueError, "CLIENT_NOT_READY")):
                op.ReconnectedOwner(owner).online_fingerprints()
            owner.online_fingerprints.assert_not_called()

    def test_observation_uses_exact_validated_frame(self):
        rows = [dict(name=name, status=status) for name, status in (
            ("H454 Windows native read-only", "online"), ("H454 Hermes VPS native read-only", "online"),
            ("H454 YFC VPS native read-only", "online"), ("H15 Windows native read-only", "paused"),
            ("H454 Windows SCM read-only", "offline"))]
        view = dict(schema=1, observed_at=datetime.fromtimestamp(101, timezone.utc).isoformat(),
                    devices=[dict(status="online")]*3, personal_devices=[dict(status="online")]*3,
                    native_devices=rows, workspaces=[{}]*5)
        with patch.object(first, "bridge_snapshot", side_effect=[view, AssertionError("reread")]):
            self.assertEqual(op.observation(100), 101)
        with (patch.object(first, "bridge_snapshot", return_value=dict(view, device_id="private")),
              self.assertRaisesRegex(ValueError, "SNAPSHOT_DRIFT")):
            op.observation(100)


class Reuse(unittest.TestCase):
    def setUp(self):
        c = self.case = base.ObserverTransition("test_commit_after_observer_and_two_reconnects")
        self.addCleanup(c.doCleanups)
        c.setUp()
        self.reader = c.reader
        self.release = "c"*40
        self.record = dict(old=list(fixture.OLD), new=list(fixture.NEW), image=first.CONFIG,
                           clients=list(fixture.SESSIONS), approval=fixture.APPROVAL, backup="initial.sqlite3")
        self.enterContext(patch.object(op, "source", return_value=self.record))
        self.enterContext(patch.object(op, "decision", return_value="9"*64))
        self.enterContext(patch.object(op, "ready", side_effect=lambda rec: first.verify(rec, staged=True)))
        self.enterContext(patch.object(op, "check_backup"))
        self.enterContext(patch.object(op, "STATE", first.STATE))
        self.enterContext(patch.object(op, "audit", return_value={"status": "H297_COMMITTED"}))
        self.observed = self.enterContext(patch.object(op, "observation", side_effect=lambda t: t + 5))
        op.STATE.mkdir()
        (op.STATE / "decision").touch()

        def persist(k, data):
            with (op.STATE / k).open("xb") as f:
                f.write(data)
            c.frames[k] = data
        pair.PairJournal._append.side_effect = persist

    def test_two_samples_then_one_terminal_receipt(self):
        initial = deepcopy(self.record)
        result = op.switch(self.release, self.reader)
        self.assertEqual(result["status"], "H297_COMMITTED")
        self.assertEqual(self.case.frames["prepared"], self.case.frames["committed"])
        self.assertEqual(len(self.case.events), 8)
        self.assertEqual(self.record, initial)
        self.assertGreater(self.observed.call_args_list[1].args[0], result["observations"][0])
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_STATE"):
            op.recover(self.release, self.reader)
        with self.assertRaisesRegex(ValueError, "EXISTING_TRANSACTION"):
            op.switch(self.release, self.reader)

    def test_uncertain_audit_never_reverses_a_committed_pair(self):
        op.audit.side_effect = ValueError("TERMINAL_HEALTH")
        with self.assertRaisesRegex(ValueError, "COMMITTED_AUDIT_REQUIRED"):
            op.switch(self.release, self.reader)
        self.assertEqual(set(self.case.frames), {"prepared", "committed"})
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_STATE"):
            op.recover(self.release, self.reader)
        self.assertEqual(len(self.case.events), 8)

    def test_private_channel_loss_before_prepared_preserves_candidates(self):
        self.reader.online_fingerprints.side_effect = [fixture.SESSIONS, TimeoutError()]
        with self.assertRaises(TimeoutError):
            op.switch(self.release, self.reader)
        self.assertFalse(self.case.frames or self.case.events)
        self.assertEqual(self.case.objects, self.case.start)
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_STATE"):
            op.recover(self.release, self.reader)

    def test_all_eight_interrupted_actions_restore_original_ids(self):
        for step in range(1, 9):
            with self.subTest(step=step):
                self.case.failure = step
                self.assertEqual(op.switch(self.release, self.reader)["status"], "H297_RESTORED")
                self.assertEqual(self.case.frames["restored"], self.case.frames["prepared"])
                for key in fixture.OLD:
                    self.assertEqual(self.case.objects[key], self.case.start[key])
                for name in ("restored", "prepared"):
                    (op.STATE / name).unlink()
                self.case.frames.clear()
                self.case.events.clear()
                self.case.objects = deepcopy(self.case.start)

    def test_second_stale_snapshot_rolls_back(self):
        self.observed.side_effect = [123, ValueError("OBSERVER_NOT_RECOVERED")]
        self.assertEqual(op.switch(self.release, self.reader)["status"], "H297_RESTORED")
        self.assertNotIn("committed", self.case.frames)
        self.case.guard.assert_called_with(json.loads(self.case.frames["prepared"]), recovery=True)

    def test_lost_confirmation_after_return_only_rechecks_on_recovery(self):
        self.case.probe.side_effect = [TimeoutError(), TimeoutError(), None]
        with self.assertRaises(TimeoutError):
            op.switch(self.release, self.reader)
        events = self.case.events.copy()
        self.assertEqual(len(events), 16)
        op.recover(self.release, self.reader)
        self.assertEqual(self.case.events, events)
        self.assertEqual(self.case.frames["restored"], self.case.frames["prepared"])

    def test_auth_drift_never_forces_a_return(self):
        self.case.guard.side_effect = [None, ValueError("AUTH_DRIFT")]
        self.case.probe.side_effect = TimeoutError()
        with self.assertRaisesRegex(ValueError, "AUTH_DRIFT"):
            op.switch(self.release, self.reader)
        self.assertEqual(set(self.case.frames), {"prepared"})
        self.assertEqual(len(self.case.events), 8)
        self.case.frames["prepared"] = v2.encode(dict(json.loads(self.case.frames["prepared"]), window="wrong"))
        with self.assertRaisesRegex(ValueError, "CHECKPOINT_DRIFT"):
            op.recover(self.release, self.reader)
        self.assertEqual(len(self.case.events), 8)
