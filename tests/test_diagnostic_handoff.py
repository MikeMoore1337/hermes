"""Package 03 publisher -> trusted journal fixture -> snapshot -> protected Inbox.

Only temporary sources. No host journal, owner database, service or network.
"""
from datetime import timedelta
from functools import partial
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

from control_center import diagnostic_handoff as reader, diagnostic_release as releases, snapshot
from control_center.diagnostic_data import timestamp
from control_center.diagnostic_history import history
from control_center.operator_inbox import read_owner_inbox
from ops_watch import collector, diagnostic_evidence as publisher
from ops_watch.delivery_contract import claim_one, confirm_one
from ops_watch.state_store import persist
from tests.diagnostics_cases import NOW, SHA, stamp, ticks, write_case


def private(path, text):
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)


def envelope(message, age=0, **changes):
    entry = dict(MESSAGE=message, _UID="0", _TRANSPORT="stdout",
                 _SYSTEMD_UNIT="hermes-ops-watch.service",
                 __REALTIME_TIMESTAMP=str(int((NOW.timestamp()-age)*1_000_000)))
    entry.update(changes)
    return json.dumps(entry).encode() + b"\n"


def journal(raw):
    def run(argv, **kwargs):
        assert argv == ["/usr/bin/journalctl", "--quiet", "--no-pager", "--boot=0", "-n", "1",
                        "--output=json", "--output-fields=MESSAGE,_UID,_SYSTEMD_UNIT,_TRANSPORT",
                        "_UID=0", "_SYSTEMD_UNIT=hermes-ops-watch.service", "_TRANSPORT=stdout"]
        assert kwargs["timeout"] == 3 and not kwargs.get("shell")
        return subprocess.CompletedProcess(argv, 0, stdout=raw)
    return run


class HandoffTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.ops = self.root / "private-ops"
        self.ops.mkdir(mode=0o700)
        self.marker = self.root / "private-deploy" / "last-success.sha"
        self.marker.parent.mkdir(mode=0o700)
        private(self.marker, SHA + "\n")
        self.ui = self.root / "ui" / "releases"
        self.sources = self.root / "sources"
        self.previous = self.ui / ("main-" + "d"*40)
        self.current = self.ui / ("main-" + SHA)
        self.link = self.ui.parent / "current"
        self.backup = self.sources / (".backup-" + SHA[:12] + "-20261228T120000Z")
        for path in (self.previous, self.current, self.backup / "scripts"):
            path.mkdir(parents=True)
        self.link.symlink_to(self.current, target_is_directory=True)
        for sha in (SHA, "d"*40):
            directory = self.sources / ("main-" + sha)
            directory.mkdir()
            private(directory / ".deployment-receipt.txt",
                    f"SHA={sha}\nARCHIVE_SHA256={'2'*64}\nPREVIOUS_UI={self.previous}\n"
                    f"BACKUP={self.backup}\nRESIDENT_ACTIVATED=no\nGC_MODE=source\n")
            (directory / ".deployment-receipt.txt").chmod(0o400)
        self.release = partial(releases.collect_release, ui=self.ui, releases=self.sources,
                               root=self.root / "pair", audit=self.root / "absent",
                               restore_audit=self.root / "restore")

    def record(self, age, *codes, desktop_paused=False):
        rows = [dict(code=code, fingerprint="ops:" + code) for code in codes]
        when = timestamp(stamp(age))
        persist(self.ops, rows, lambda: [], observed=when, desktop_paused=desktop_paused)
        heartbeat = self.ops / "findings.json"
        private(heartbeat, json.dumps(rows))
        os.utime(heartbeat, (when.timestamp(), when.timestamp()))

    def publish(self, age=0, successful=True, *, desktop_paused=False):
        return publisher.handoff(self.ops, timestamp(stamp(age)), marker=self.marker,
                                 successful=successful, desktop_paused=desktop_paused)

    def decode(self, text):
        return reader.read_handoff(NOW, journal(envelope(text)))

    def test_planned_pause_separates_held_opening_from_active_and_recovered_history(self):
        stale, other = "quota_desktop_stale", "quota_github_auth"
        self.record(600, stale)
        self.record(540)
        self.record(460, stale)
        for ident in (1, 2, 3):
            claim = claim_one(self.ops, now=timestamp(stamp(440)))
            confirm_one(self.ops, event_id=ident, lease_token=claim["lease_token"],
                        telegram_message_id=9000+ident, now=timestamp(stamp(430)))
        # A pause assertion alone cannot override the collector's active heartbeat.
        self.assertIsNone(self.decode(self.publish(desktop_paused=True))[0])
        self.record(30, other, desktop_paused=True)
        self.assertIsNone(self.decode(self.publish())[0])
        line = self.publish(desktop_paused=True)
        self.assertNotIn(stale, line)
        self.assertNotIn(claim["lease_token"], line)
        facts, marker = self.decode(line)
        self.assertEqual(marker.sha, SHA)
        self.assertEqual((facts["active"], facts["paused_desktop"]), ([other], [stale]))
        self.assertEqual([row["phase"] for row in facts["events"]], ["new", "resolved", "new", "new"])
        web = self.root / "panel"
        web.mkdir()
        write_case(web, "healthy")
        path = web / "diagnostics.json"
        private(path, json.dumps(dict(json.loads(path.read_bytes()), ops=facts)))
        panel = read_owner_inbox(snapshot_path=web / "overview.json", brc_snapshot_path=web / "brc.json",
                                 infrastructure_dir=web, now=NOW)["diagnostics"]
        self.assertEqual([issue["key"] for issue in panel["issues"]], ["ops:quota_github_auth:4"])
        ops = panel["sources"]["ops"]
        self.assertTrue(ops["complete"])
        self.assertEqual((ops["active"], ops["resolved"], ops["desktop_quota"]), (1, 1, "planned_off"))
        held, = ops["paused_episodes"]
        self.assertEqual((held["code"], held["opening"], held["acknowledged_at"]), (stale, 3, stamp(430)))
        self.assertIsNone(held["recovered_at"])
        self.assertIsNone(held["recovery_ack_at"])
        self.assertEqual(ops["episodes"][1]["recovered_at"], stamp(540))
        expired = history({"ops": facts}, NOW+timedelta(seconds=870))["ops"]
        self.assertEqual(expired["freshness"], "stale")
        self.assertNotIn("desktop_quota", expired)
        self.assertNotIn("paused_episodes", expired)
        self.record(10, stale, other)
        resumed = history({"ops": self.decode(self.publish())[0]}, NOW)["ops"]
        self.assertEqual((resumed["active"], resumed["resolved"]), (2, 1))
        self.assertEqual(next(e for e in resumed["episodes"] if e["opening"] == 3), held)

    def old_traffic(self, *codes):
        for i in range(50):
            self.record(99000-i, *codes, *(["ci_failed"] if i%2 == 0 else []))

    def test_long_lived_active_and_paused_openings_reach_inbox_without_fake_history_gap(self):
        tls, stale = "device_tls_expired", "quota_desktop_stale"
        self.record(100000, tls, stale)
        for ident in (1, 2):
            item = claim_one(self.ops, now=timestamp(stamp(99990)))
            confirm_one(self.ops, event_id=ident, lease_token=item["lease_token"],
                        telegram_message_id=7000+ident, now=timestamp(stamp(99980)))
        self.old_traffic(tls, stale)
        self.record(5, tls, desktop_paused=True)
        db = self.ops / "incidents.sqlite3"
        before = db.read_bytes()
        line = self.publish(desktop_paused=True)
        self.assertEqual(self.publish(desktop_paused=True), line)
        self.assertEqual(db.read_bytes(), before)
        self.assertLessEqual(len(line.encode()), 4000)
        self.assertNotIn(item["lease_token"], line)
        facts, _ = self.decode(line)
        ids = [row["id"] for row in facts["events"]]
        self.assertEqual(ids, [1, 2, *range(5, 53)])
        web = self.root / "panel"
        web.mkdir()
        write_case(web, "healthy")
        path = web / "diagnostics.json"
        private(path, json.dumps(dict(json.loads(path.read_bytes()), ops=facts)))
        panel = read_owner_inbox(snapshot_path=web / "overview.json", brc_snapshot_path=web / "brc.json",
                                 infrastructure_dir=web, now=NOW)["diagnostics"]
        self.assertEqual([i["key"] for i in panel["issues"]], ["ops:device_tls_expired:1"])
        ops = panel["sources"]["ops"]
        self.assertEqual((ops["active"], ops["resolved"], ops["complete"]), (1, 0, True))
        self.assertEqual(ops["desktop_quota"], "planned_off")
        for episode, ident, code in ((ops["episodes"][0], 1, tls), (ops["paused_episodes"][0], 2, stale)):
            self.assertEqual((episode["opening"], episode["code"]), (ident, code))
            self.assertEqual(episode["opened_at"], stamp(100000))
            self.assertEqual(episode["acknowledged_at"], stamp(99980))
            self.assertIsNone(episode["recovered_at"])
            self.assertIsNone(episode["recovery_ack_at"])

    def test_missing_paused_opening_never_creates_a_recovery_or_hides_other_gaps(self):
        stale = "quota_desktop_stale"
        # A legacy import can have canonical codes with no opening anywhere.
        legacy = [dict(code=c, fingerprint="ops:"+c) for c in (stale, "device_tls_expired")]
        persist(self.ops, legacy, lambda: legacy, observed=timestamp(stamp(100000)))
        self.old_traffic(stale, "device_tls_expired")
        self.record(5, "device_tls_expired", desktop_paused=True)
        facts, _ = self.decode(self.publish(desktop_paused=True))
        self.assertEqual(len(facts["events"]), 50)
        ops = history({"ops": facts}, NOW)["ops"]
        self.assertEqual((ops["active"], ops["resolved"], ops["complete"]), (1, 0, False))
        self.assertEqual([e["code"] for e in ops["episodes"]], ["device_tls_expired"])
        held, = ops["paused_episodes"]
        self.assertEqual(held["code"], stale)
        self.assertIsNone(held["opening"])
        self.assertIsNone(held["recovered_at"])

    def test_pause_must_be_disjoint_and_desktop_only_at_both_boundaries(self):
        self.record(10, desktop_paused=True)
        line = self.publish(desktop_paused=True)
        facts, _ = self.decode(line)
        self.assertEqual(facts["paused_desktop"], [])
        self.assertEqual(history({"ops": facts}, NOW)["ops"]["desktop_quota"], "planned_off")
        record = json.loads(line)
        stale = "quota_desktop_stale"
        wire = reader.CODES.index(stale)+1
        other = "quota_github_stale"
        for invalid, expanded in ((True, True), (None, None), ([True], [False]), ([0], ["unknown"]),
                                  ([wire]*2, [stale]*2), ([reader.CODES.index(other)+1], [other])):
            record["ops"]["paused_desktop"] = invalid
            self.assertEqual(self.decode(json.dumps(record)), (None, reader.Marker(SHA, NOW)))
            self.assertIsNone(history({"ops": dict(facts, paused_desktop=expanded)}, NOW)["ops"]["active"])
        record["ops"].update(active=[wire], paused_desktop=[wire])
        self.assertIsNone(self.decode(json.dumps(record))[0])
        self.assertIsNone(history({"ops": dict(facts, active=[stale])}, NOW)["ops"]["active"])

    def test_initial_import_during_pause_keeps_legacy_codes_and_never_queues_recovery(self):
        codes = sorted(publisher.DESKTOP_QUOTA_CODES)
        legacy = [dict(code=code, fingerprint="ops:" + code) for code in codes]
        result = persist(self.ops, [], lambda: legacy, observed=NOW, desktop_paused=True)
        self.assertEqual(result, ({"raised": [], "resolved": []}, [], 0))
        self.record(0, desktop_paused=True)
        facts, _ = self.decode(self.publish(desktop_paused=True))
        self.assertEqual((facts["active"], facts["events"], facts["paused_desktop"]), ([], [], codes))
        with self.assertRaisesRegex(ValueError, "invalid_desktop_pause"):
            persist(self.ops, legacy, lambda: [], observed=NOW, desktop_paused=True)
        self.record(0, *codes)
        resumed, _ = self.decode(self.publish())
        self.assertEqual((resumed["active"], resumed["events"]), (codes, []))
        self.assertNotIn("paused_desktop", resumed)

    def test_main_publishes_only_the_successful_collectors_pause_decision(self):
        with patch.object(collector, "_ops_alert_timer_status", return_value={}), \
                patch.object(collector, "_ops_alert_service_status", return_value={}), \
                patch.object(collector.os, "umask"), patch.object(collector.sys, "stdout", io.StringIO()), \
                patch.object(collector, "once", return_value={"desktop_quota": "planned_off"}) as run, \
                patch.object(collector, "_publish_diagnostics") as send:
            self.assertEqual(collector.main(), 0)
            send.assert_called_once_with(True, desktop_paused=True)
            run.side_effect = PermissionError()
            self.assertEqual(collector.main(), 2)
            send.assert_called_with(False)

    def test_outbox_to_panel_without_private_directory_access_or_raw_details(self):
        self.record(420, "drain_failures")
        claimed = claim_one(self.ops, now=timestamp(stamp(410)))
        confirm_one(self.ops, event_id=claimed["event_id"], lease_token=claimed["lease_token"],
                    telegram_message_id=987654321, now=timestamp(stamp(400)))
        self.record(360)
        self.record(320, "drain_failures")
        db = self.ops / "incidents.sqlite3"
        before = db.read_bytes()
        line = self.publish()
        self.assertEqual(self.publish(), line)
        self.assertEqual(db.read_bytes(), before)
        for secret in (claimed["lease_token"], "987654321", "fingerprint", "lease", "telegram",
                       "drain_failures", "BACKUP", "PREVIOUS_UI", str(self.root)):
            self.assertNotIn(secret, line)
        # Both inputs disappear entirely from the collector's view after publication.
        self.ops.rename(self.root / "closed-ops")
        self.marker.parent.rename(self.root / "closed-deploy")
        web = self.root / "panel"
        web.mkdir()
        write_case(web, "healthy")
        with patch.object(snapshot, "dt") as dt, \
                patch.object(snapshot, "read_handoff", partial(reader.read_handoff, runner=journal(envelope(line)))), \
                patch.object(snapshot, "collect_release", self.release), \
                patch("control_center.diagnostic_history.journal",
                      return_value=dict(observed_at=stamp(), runs=ticks(), incomplete=False)), \
                patch("control_center.diagnostic_history.reservations", return_value={"1": "pass"}):
            dt.datetime.now.return_value = NOW
            evidence = snapshot._diagnostic_snapshot({})
        private(web / "diagnostics.json", json.dumps(evidence))
        panel = read_owner_inbox(snapshot_path=web / "overview.json", brc_snapshot_path=web / "brc.json",
                                 infrastructure_dir=web, now=NOW)["diagnostics"]
        ops = panel["sources"]["ops"]
        self.assertEqual((ops["active"], ops["resolved"]), (1, 1))
        active, recovered = ops["episodes"]
        self.assertEqual((active["opening"], recovered["opening"]), (3, 1))
        self.assertEqual(recovered["acknowledged_at"], stamp(400))
        self.assertEqual(recovered["recovered_at"], stamp(360))
        self.assertEqual(recovered["analysis"], "pass")
        self.assertIsNone(active["acknowledged_at"])
        release = panel["sources"]["release"]
        self.assertEqual(release["source_sha"], SHA)
        self.assertTrue(release["previous_available"])
        self.assertIsNone(release["restore_verified"])
        self.assertIsNone(release["brc"])
        self.assertIsNone(release["wss"])
        self.assertNotIn(str(self.root), json.dumps(panel))

    def test_restore_proof_requires_both_revisions_a_valid_backup_and_a_stable_link(self):
        _, marker = self.decode(self.publish())
        proof = dict(schema="hermes-release-restore-v1", source_sha=SHA, previous_sha="d"*40,
                     observed_at=stamp(600), restore_verified=True, private_detail="PRIVATE")
        path = self.root / "restore"

        def read():
            return releases.release(self.release(NOW, marker=marker), NOW)

        for change in (dict(source_sha="e"*40), dict(previous_sha="e"*40), dict(restore_verified=1),
                       dict(schema="h297-runtime-v1"), dict(observed_at="yesterday")):
            with self.subTest(change=change):
                private(path, json.dumps(dict(proof, **change)))
                self.assertIsNone(read()["restore_verified"])
        private(path, json.dumps(proof))
        saved = self.release(NOW, marker=marker)
        self.assertNotIn("PRIVATE", json.dumps(saved))
        self.assertTrue(read()["restore_verified"])
        (self.backup / "scripts").rmdir()
        self.assertIsNone(read()["restore_verified"])
        (self.backup / "scripts").mkdir()
        with patch.object(releases, "_read_restore", side_effect=self.switch_during_read):
            self.assertIsNone(read()["source_sha"])

    def test_current_link_receipts_and_backup_are_checked_again_every_time(self):
        _, marker = self.decode(self.publish())
        def read():
            return self.release(NOW, marker=marker)
        self.assertTrue(read()["previous_available"])
        (self.backup / "scripts").rmdir()
        self.assertFalse(read()["previous_available"])
        (self.backup / "scripts").mkdir()
        old = self.sources / self.previous.name / ".deployment-receipt.txt"
        old.chmod(0o600)
        private(old, "not a receipt")
        old.chmod(0o400)
        self.assertIsNone(read()["previous_available"])
        self.assertEqual(read()["source_sha"], SHA)
        self.link.unlink()
        self.link.symlink_to(self.previous, target_is_directory=True)
        self.assertIsNone(read()["source_sha"])
        self.link.unlink()
        self.link.symlink_to(self.current, target_is_directory=True)
        with patch.object(releases, "_previous", side_effect=self.switch_during_read):
            self.assertIsNone(read()["source_sha"])

    def switch_during_read(self, *args):
        self.link.unlink()
        self.link.symlink_to(self.previous, target_is_directory=True)
        return True

    def test_writable_receipts_do_not_confirm_current_or_previous(self):
        _, marker = self.decode(self.publish())
        old = self.sources / self.previous.name / ".deployment-receipt.txt"
        current = self.sources / self.current.name / ".deployment-receipt.txt"
        for mode in (0o600, 0o644):
            old.chmod(mode)
            self.assertIsNone(self.release(NOW, marker=marker)["previous_available"])
            old.chmod(0o440)
            current.chmod(mode)
            self.assertIsNone(self.release(NOW, marker=marker)["source_sha"])
            current.chmod(0o444)
            self.assertTrue(self.release(NOW, marker=marker)["previous_available"])

    def test_receipt_must_be_strictly_smaller_than_4096_bytes(self):
        _, marker = self.decode(self.publish())
        current = self.sources / self.current.name / ".deployment-receipt.txt"
        prefix = current.read_bytes().rstrip(b"\n") + b"\nPADDING="
        for size, expected in ((4095, SHA), (4096, None)):
            current.chmod(0o600)
            current.write_bytes(prefix.ljust(size, b"x"))
            current.chmod(0o400)
            self.assertEqual(self.release(NOW, marker=marker)["source_sha"], expected)

    def test_expired_ack_is_suppressed_without_losing_opening(self):
        import sqlite3
        from contextlib import closing
        self.record(1000, "drain_failures")
        claim = claim_one(self.ops, now=timestamp(stamp(900)))
        expires = timestamp(claim["lease_until"])
        confirm_one(self.ops, event_id=claim["event_id"], lease_token=claim["lease_token"],
                    telegram_message_id=56789, now=expires)
        self.record(5, "drain_failures")
        on_time, _ = self.decode(self.publish())
        self.assertEqual(timestamp(on_time["events"][0]["ack"]), expires)
        with closing(sqlite3.connect(self.ops / "incidents.sqlite3")) as db, db:
            db.execute("UPDATE delivery_receipts SET acknowledged_at=? WHERE event_id=?",
                       ((expires+timedelta(microseconds=1)).isoformat(), claim["event_id"]))
        late, _ = self.decode(self.publish())
        self.assertEqual(late["events"], [dict(on_time["events"][0], ack=None)])

    def test_unknown_is_independent_and_stale_is_never_refreshed(self):
        self.record(901)
        ops, marker = self.decode(self.publish())
        self.assertIsNone(history({"ops": ops}, NOW)["ops"]["active"])
        self.assertEqual(marker.sha, SHA)
        self.assertIsNone(self.decode(self.publish(successful=False))[0])
        self.record(1)
        self.marker.unlink()
        self.marker.symlink_to(self.ops / "findings.json")
        ops, marker = self.decode(self.publish())
        self.assertIsNone(marker)
        self.assertEqual(history({"ops": ops}, NOW)["ops"]["active"], 0)
        self.marker.unlink()
        private(self.marker, SHA + "\n" + "0")
        self.assertIsNone(self.decode(self.publish())[1])
        private(self.marker, SHA)
        self.marker.chmod(0o644)
        self.assertIsNone(self.decode(self.publish())[1])
        self.marker.chmod(0o600)
        (self.ops / "findings.json").chmod(0o644)
        self.assertEqual(self.decode(self.publish()), (None, reader.Marker(SHA, NOW)))

    def test_expiry_takes_earlier_of_marker_and_snapshot_deadlines(self):
        raw = envelope(self.publish(899), 899)
        _, marker = reader.read_handoff(NOW, journal(raw))
        facts = self.release(NOW, marker=marker)
        self.assertEqual(releases.release(facts, NOW)["source_sha"], SHA)
        self.assertIsNone(releases.release(facts, NOW+timedelta(seconds=1))["source_sha"])
        self.assertIsNone(self.release(NOW+timedelta(seconds=1), marker=marker)["source_sha"])
        self.assertEqual(reader.read_handoff(NOW+timedelta(seconds=1), journal(raw)), (None, None))
        _, latest = self.decode(self.publish())
        fresh = self.release(NOW, marker=latest)
        self.assertIsNone(releases.release(fresh, NOW+timedelta(seconds=180))["source_sha"])
        fresh.pop("marker_observed_at")
        incomplete = releases.release(fresh, NOW)
        self.assertIsNone(incomplete["source_sha"])
        self.assertIsNone(incomplete["previous_available"])

    def test_foreign_malformed_delayed_or_partial_journal_is_refused(self):
        line = self.publish()
        valid = envelope(line)
        for raw in (b"", valid*2, b"x"*16385, envelope("bad"), envelope("x"*4001),
                    envelope(line, _UID="1"), envelope(line, _SYSTEMD_UNIT="other.service"),
                    envelope(line, _TRANSPORT="journal"), envelope(line, -1), envelope(line, 1),
                    envelope(line, MESSAGE=None), envelope(self.publish(31)),
                    envelope(line.replace('{"schema"', '{"schema":null,"schema"')),
                    envelope(self.publish(900), 900), envelope(self.publish(-1))):
            with self.subTest(length=len(raw)):
                self.assertEqual(reader.read_handoff(NOW, journal(raw)), (None, None))
        for error in (PermissionError, subprocess.TimeoutExpired("journalctl", 3)):
            self.assertEqual(reader.read_handoff(NOW, Mock(side_effect=error)), (None, None))

    def test_untrusted_fields_never_reach_the_sidecar(self):
        self.record(5, "drain_failures")
        record = json.loads(self.publish())
        for patch_ in (dict(vocabulary="other"), dict(active=[True]), dict(more=1), dict(extra="PRIVATE"),
                       dict(active=[1, 1]), dict(events=[[1, 0, 1, None]]),
                       dict(events=[[1, 1, 42, 41]]), dict(events=[[1, 1, 1, None]]*2),
                       dict(events=[[1, 1, 1, None]]*51), dict(observed_at=stamp(-1))):
            ops, marker = self.decode(json.dumps(dict(record, ops={**record["ops"], **patch_})))
            self.assertIsNone(ops)
            self.assertEqual(marker.sha, SHA)
        self.assertIsNone(self.decode(json.dumps(dict(record, source_sha="main")))[1])

    def test_maximum_frame_fits_one_journal_field_and_vocabulary_matches(self):
        self.assertEqual(publisher.CODES, reader.CODES)
        self.assertEqual(publisher.DESKTOP_QUOTA_CODES, reader.DESKTOP_QUOTA_CODES)
        self.assertEqual(publisher.LIMIT, reader.LIMIT)
        events = [dict(id=2**63-51+i, code=publisher.CODES[-1], phase="resolved", at=stamp(10),
                       ack=stamp(1)) for i in range(50)]
        ops = dict(observed_at=stamp(), events=events, active=publisher.CODES, more=True)
        with patch.object(publisher, "incidents", return_value=ops):
            line = self.publish()
        self.assertLessEqual(len(line.encode()), 4000)
        self.assertEqual(self.decode(line)[0], ops)
        ops.update(active=sorted(set(publisher.CODES) - publisher.DESKTOP_QUOTA_CODES),
                   paused_desktop=sorted(publisher.DESKTOP_QUOTA_CODES))
        with patch.object(publisher, "incidents", return_value=ops):
            line = self.publish(desktop_paused=True)
        self.assertLessEqual(len(line.encode()), 4000)
        self.assertEqual(self.decode(line)[0], ops)

    def test_publisher_requires_journal_stream_and_preserves_cli_result(self):
        output = io.StringIO()
        output.fileno = lambda: 1
        stream = os.fstat(1)
        with patch.object(collector.sys, "stdout", output), patch.dict(os.environ, JOURNAL_STREAM="not-journal"), \
                patch.object(publisher, "handoff", return_value="reduced") as send:
            collector._publish_diagnostics(True)
            send.assert_not_called()
            os.environ["JOURNAL_STREAM"] = f"{stream.st_dev}:{stream.st_ino}"
            with patch.dict(os.environ, HERMES_CC_DIAGNOSTICS="0"):
                collector._publish_diagnostics(True)
                send.assert_not_called()
            collector._publish_diagnostics(False)
            send.assert_called_once()
            self.assertFalse(send.call_args.kwargs["successful"])
            send.side_effect = PermissionError("PRIVATE")
            collector._publish_diagnostics(True)
        self.assertEqual(output.getvalue(), "reduced\n")
