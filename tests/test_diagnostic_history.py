"""Real temporary SQLite and the H-01 wire format, without any agent invocation."""
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
import subprocess
import tempfile
import unittest

from control_center import diagnostic_history as diag
from control_center.diagnostic_data import timestamp
from ops_watch import incident_preview
from ops_watch.diagnostic_evidence import incidents
from scripts.h01_installed_parity_readonly import probe
from tests.diagnostics_cases import NOW, stamp, ticks


def journal(runs):
    def runner(argv, **kwargs):
        assert "_SYSTEMD_UNIT=hermes-h01-ops-agent.service" in argv and not kwargs.get("shell")
        assert kwargs["timeout"] == 3 and "_UID=0" in argv
        output = b"\n".join(json.dumps({"MESSAGE": json.dumps(row)}).encode() for row in runs)
        return subprocess.CompletedProcess(argv, 0, output)
    return diag.journal(NOW, runner)


class HistoryTests(unittest.TestCase):
    def test_calendar_slots_and_exact_lower_inclusive_upper_exclusive_window(self):
        rows = ticks()
        rows += [dict(observed_at=stamp(age), status="BLOCKED") for age in (0, 86401)]
        result = diag.history({"journal": journal(rows)}, NOW)["h01"]
        self.assertEqual((result["window_start"], result["window_end"]), (stamp(86400), stamp()))
        self.assertEqual((result["expected"], result["actual"], result["no_event"]), (40, 40, 34))
        self.assertEqual(result["skipped"], {"load_above_operating_limit": 6})
        self.assertEqual((result["useful"], result["errors"], result["complete"]), (0, 0, True))
        self.assertIsNone(result["last_useful_cycle"])

    def test_empty_missing_stale_short_and_duplicated_are_not_full(self):
        empty = journal([])
        stale = dict(empty, observed_at=stamp(180))
        for data, state, age in ((None, "unknown", "missing"), (empty, "empty", "fresh"),
                                 (stale, "unknown", "stale")):
            row = diag.history({"journal": data}, NOW)["h01"]
            self.assertEqual((row["status"], row["freshness"], row["actual"], row["useful"]),
                             (state, age, None, None))
        for rows in (ticks()[1:], ticks()[1:] + ticks()[1:2], ticks() + [{"status": "secret"}]):
            self.assertFalse(diag.history({"journal": journal(rows)}, NOW)["h01"]["complete"])
        failed = dict(observed_at=stamp(120), status="BLOCKED", reason="DO_NOT_COPY")
        partial = diag.history({"journal": journal([failed])}, NOW)["h01"]
        self.assertEqual((partial["errors"], partial["actual"], partial["status"]), (1, 1, "error"))
        self.assertNotIn("DO_NOT_COPY", json.dumps(partial))

    def test_full_timer_does_not_clear_failed_or_unconfirmed_analysis(self):
        for status, expected in (("EVENT_FAILED_NO_RETRY", "error"),
                                 ("EVENT_HISTORY_INSUFFICIENT", "partial"),
                                 ("EVENT_RESERVED_UNCONFIRMED", "partial")):
            rows = [dict(tick, status=status, event_id=5) for tick in ticks()]
            result = diag.history({"journal": journal(rows)}, NOW)["h01"]
            self.assertEqual((result["actual"], result["status"]), (40, expected))
            self.assertEqual(result["failed_episodes"], int(status == "EVENT_FAILED_NO_RETRY"))

    def test_no_pass_without_reservation_and_opening(self):
        candidate = dict(observed_at=stamp(1), status="PASS", event_id=1, result="PRIVATE")
        data = journal([candidate])
        self.assertNotIn("PRIVATE", json.dumps(data))
        for proof in ({}, {"1": "pass"}):
            result = diag.history({"journal": data, "reservations": proof}, NOW)["h01"]
            self.assertEqual((result["useful"], result["unconfirmed"], result["complete"]), (0, 1, False))

    def test_closed_vocabulary_stays_in_sync(self):
        self.assertEqual(diag.TITLES, incident_preview.TITLES)
        self.assertEqual(diag.CRITICAL, incident_preview.CRITICAL)


class IncidentTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.db = self.root / "incidents.sqlite3"
        self.state = self.root / "state.json"

    def record(self, age, *codes):
        from ops_watch.state_store import persist
        rows = [dict(code=code, fingerprint="ops:" + code) for code in codes]
        when = timestamp(stamp(age))
        persist(self.root, rows, lambda: [], observed=when)
        p = self.root / "findings.json"
        p.write_text(json.dumps(rows))
        p.chmod(0o600)
        os.utime(p, (when.timestamp(), when.timestamp()))

    def ack(self, age, expected):
        from ops_watch.delivery_contract import claim_one, confirm_one
        now = timestamp(stamp(age))
        item = claim_one(self.root, now=now)
        self.assertEqual(item["event_id"], expected)
        confirm_one(self.root, event_id=expected, lease_token=item["lease_token"],
                    telegram_message_id=987650 + expected, now=now)

    def test_quiet_stale_and_unavailable(self):
        self.assertRaises(OSError, incidents, self.root, NOW)
        self.assertFalse(self.db.exists())
        for age, expected in ((901, None), (1, 0)):
            self.record(age)
            row = diag.history({"ops": incidents(self.root, NOW)}, NOW)["ops"]
            self.assertEqual(row["active"], expected)
            self.assertEqual(row["complete"], expected == 0)

    def test_two_openings_partial_recovery_ack_reopen_and_utc_rollover(self):
        first, second = "drain_failures", "outbox_backlog"
        self.record(420, first)
        self.ack(400, 1)
        self.record(350, first, second)
        self.ack(345, 2)
        self.record(300, first)
        self.ack(290, 3)
        runs = journal([dict(status="PASS", event_id=2, observed_at=stamp(330))])
        for status, useful, outcome in (("RESERVED_NO_RETRY", 0, "reserved"),
                                        ("agent_process_nonzero", 0, "failed"), ("PASS", 1, "pass")):
            self.state.write_text(json.dumps(dict(utc_date="2026-12-28", calls=1, last_event_id=2,
                                                  last_status=status)))
            self.state.chmod(0o600)
            before = self.db.read_bytes()
            data = dict(journal=runs, ops=incidents(self.root, NOW), reservations=diag.reservations(self.root))
            result = diag.history(data, NOW)
            self.assertEqual(result, diag.history(data, NOW))
            self.assertEqual(before, self.db.read_bytes())
            self.assertEqual((result["ops"]["active"], result["ops"]["resolved"]), (1, 1))
            self.assertEqual(result["h01"]["useful"], useful)
            resolved, active = result["ops"]["episodes"]
            self.assertEqual((resolved["opening"], resolved["analysis"], resolved["acknowledged_at"],
                              resolved["recovered_at"], resolved["recovery_ack_at"]),
                             (2, outcome, stamp(345), stamp(300), stamp(290)))
            self.assertIsNone(active["reserved"])
            self.assertNotIn("98765", json.dumps(result))
        self.assertEqual(result["h01"]["last_useful_cycle"], stamp(330))
        marker = self.root / "missing"
        reference = probe(self.root, marker, self.state)
        self.assertEqual(reference["reservation_summary"]["last_status_kind"], "PASS_RECORDED")
        self.assertEqual(reference["useful_incident_model_turn"], "NOT_VERIFIED")
        self.record(220)
        self.assertEqual(diag.history({"ops": incidents(self.root, NOW)}, NOW)["ops"]["active"], 0)
        self.record(100, second)
        data["ops"] = incidents(self.root, NOW)
        episodes = diag.history(data, NOW)["ops"]["episodes"]
        self.assertEqual([e["opening"] for e in episodes], [2, 1, 5])
        self.assertEqual(episodes[-1]["analysis"], "unknown")

    def test_old_truncation_and_duplicate_ack_have_distinct_effects(self):
        self.record(100000, "drain_failures")
        self.record(99000)
        with closing(sqlite3.connect(self.db)) as db, db:
            for _ in range(25):
                db.execute("INSERT INTO events(fingerprint,phase,severity,title,action,created_at) "
                           "SELECT fingerprint,phase,severity,title,action,created_at FROM events WHERE id<=2")
        self.record(1)
        self.assertFalse(incidents(self.root, NOW)["more"])

    def test_same_message_cannot_acknowledge_opening_and_recovery(self):
        self.record(300, "drain_failures")
        self.ack(290, 1)
        self.record(100)
        self.ack(90, 2)
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE delivery_receipts SET telegram_message_id=987651 WHERE event_id=2")
        event = diag.history({"ops": incidents(self.root, NOW)}, NOW)["ops"]["episodes"][0]
        self.assertIsNotNone(event["acknowledged_at"])
        self.assertIsNone(event["recovery_ack_at"])

    def test_opening_before_tail_pairs_only_with_its_real_recovery_at_day_boundary(self):
        code = "drain_failures"
        self.record(120000, code)
        self.record(119900)
        self.record(119800, code)
        for ident in (1, 2, 3):
            self.ack(119790, ident)
        for i in range(50):
            self.record(100000-i, code, *(["ci_failed"] if i%2 == 0 else []))
            self.ack(99999-i, i+4)
        self.record(86400)
        self.ack(86390, 54)
        self.record(5, code)
        data = incidents(self.root, NOW)
        self.assertEqual(len(data["events"]), 50)
        self.assertNotIn(1, [row["id"] for row in data["events"]])
        report = diag.history(dict(ops=data, reservations={"3": "pass"}), NOW)["ops"]
        self.assertEqual((report["complete"], report["active"], report["resolved"]), (True, 1, 1))
        recovered, current = report["episodes"]
        self.assertEqual((recovered["opening"], recovered["analysis"]), (3, "pass"))
        self.assertEqual(recovered["acknowledged_at"], stamp(119790))
        self.assertEqual(recovered["recovered_at"], stamp(86400))
        self.assertEqual(recovered["recovery_ack_at"], stamp(86390))
        self.assertEqual(current["opening"], 55)
        self.assertIsNone(current["acknowledged_at"])
        self.assertIsNone(current["recovered_at"])

    def test_never_skip_an_intervening_resolution_or_pick_between_duplicate_openings(self):
        code = "device_tls_expired"
        self.record(120000, code)
        self.record(119000)
        # A missing transition must not attach the first opening to a later recovery.
        with closing(sqlite3.connect(self.db)) as db, db:
            db.execute("UPDATE state SET findings_json=?",
                       (json.dumps([dict(code=code, fingerprint="ops:"+code)]),))
        for i in range(50):
            self.record(100000-i, code, *(["ci_failed"] if i%2 == 0 else []))
        self.record(5)
        for previous, at in (("resolved", stamp(119000)), ("new", stamp(119000)), ("new", "invalid")):
            with self.subTest(previous=previous, at=at):
                with closing(sqlite3.connect(self.db)) as db, db:
                    db.execute("UPDATE events SET phase=?,created_at=? WHERE id=2", (previous, at))
                data = incidents(self.root, NOW)
                self.assertEqual([r["id"] for r in data["events"] if r["code"] == code], [53])
                ops = diag.history({"ops": data}, NOW)["ops"]
                self.assertFalse(ops["complete"])
                self.assertEqual((ops["resolved"], ops["episodes"]), (0, []))

    def test_existing_outbox_gains_index_without_rewriting_history_and_reads_distant_opening(self):
        code = "device_tls_expired"
        self.record(120000, code)
        self.ack(119990, 1)

        def contents(db):
            return [db.execute("SELECT * FROM " + name).fetchall()
                    for name in ("state", "events", "delivery_receipts")]

        with closing(sqlite3.connect(self.db)) as db, db:
            # Simulate the prior schema on this test's private SQLite file.
            db.execute("DROP INDEX events_fingerprint_id")
            before = contents(db)
        self.record(10, code)
        self.record(5, code)
        with closing(sqlite3.connect(self.db)) as db, db:
            self.assertEqual(contents(db), before)
            self.assertEqual([r[2] for r in db.execute("PRAGMA index_info(events_fingerprint_id)")],
                             ["fingerprint", "id"])
            # A linear search for the first event would exceed the reader's
            # existing SQLite instruction budget. Keep the 50-row wire limit.
            db.execute("""WITH RECURSIVE seq(n) AS
                          (VALUES(1) UNION ALL SELECT n+1 FROM seq WHERE n<60000)
                          INSERT INTO events(fingerprint,phase,severity,title,action,created_at)
                          SELECT 'ops:ci_failed',CASE n%2 WHEN 1 THEN 'new' ELSE 'resolved' END,
                                 'warning','','',? FROM seq""", (stamp(100000),))
        data = incidents(self.root, NOW)
        self.assertEqual(len(data["events"]), 50)
        ops = diag.history({"ops": data}, NOW)["ops"]
        self.assertEqual((ops["complete"], ops["resolved"]), (True, 0))
        self.assertEqual(ops["episodes"][0]["opening"], 1)
        self.assertEqual(ops["episodes"][0]["acknowledged_at"], stamp(119990))

    def test_full_day_never_evicts_recent_rows_to_backfill_old_openings(self):
        code = "device_tls_expired"
        self.record(100000, code)
        for i in range(51):
            self.record(60-i, code, *(["ci_failed"] if i%2 == 0 else []))
            if i < 49:
                continue
            data = incidents(self.root, NOW)
            self.assertEqual([e["id"] for e in data["events"]], list(range(i-47, i+3)))
            self.assertEqual(data["more"], i == 50)
            ops = diag.history({"ops": data}, NOW)["ops"]
            self.assertFalse(ops["complete"])
            tls = next(row for row in ops["episodes"] if row["code"] == code)
            self.assertIsNone(tls["opening"])
            self.assertIsNone(tls["recovered_at"])

    def test_older_outcome_must_match_the_current_reservation(self):
        self.state.write_text(json.dumps(dict(utc_date="2026-12-28", calls=1, last_event_id=3,
                                              last_status="PASS")))
        self.state.chmod(0o600)
        path = self.root / "episodes.json"
        for binding, expected in ((2, None), (3, "pass")):
            path.write_text(json.dumps(dict(reservation=binding, older={"1": "EVENT_ALREADY_HANDLED"})))
            path.chmod(0o600)
            self.assertEqual(diag.reservations(self.root).get("1"), expected)
