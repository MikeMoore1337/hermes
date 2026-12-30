"""#1137: deterministic byte-level history and the actual owner projection."""
from contextlib import closing
from datetime import timedelta
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from control_center import infrastructure
from control_center.disk_forecast import project as disk
from control_center.operator_inbox import read_owner_inbox
from tests.diagnostics_cases import NOW, SHA, evidence, stamp, write_case

MIB = 1 << 20
RESERVE = 5 << 30
TOTAL = 32 << 30


def plan(**changes):
    return dict({"schema": "hermes-release-peak-v1", "source_sha": SHA, "target_sha": "f" * 40,
                 "observed_at": stamp(60), "peak_bytes": 600 * MIB}, **changes)


class ForecastTests(unittest.TestCase):
    def setUp(self):
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.path = self.root / "history.sqlite3"
        write_case(self.root, "healthy")

    def snapshot(self, free, at=NOW):
        path = self.root / "hermes.json"
        sample = json.loads(path.read_text())
        sample["observed_at"] = at.isoformat()
        sample["metrics"].update(cpu_used_percent=25, disk_total_bytes=TOTAL, disk_used_bytes=TOTAL-free,
                                 disk_used_percent=round(100 * (TOTAL-free) / TOTAL, 1))
        path.write_text(json.dumps(sample))
        return sample

    def series(self, *, minutes=180, free=RESERVE + 600*MIB, loss=MIB, step=1):
        # Seed the older observations in one transaction. The real writer
        # records the final point and computes the outstanding warning.
        from control_center.disk_forecast import record
        with closing(sqlite3.connect(self.path)) as db, db:
            record(db, stamp(minutes * 60), TOTAL, free + minutes * loss)
            db.executemany("INSERT INTO hermes_disk VALUES (?,?,?,0)", [
                ((NOW - timedelta(minutes=m)).isoformat(timespec="microseconds"),
                 TOTAL, free + m * loss) for m in range(minutes-step, 0, -step)])
        infrastructure._insert_history(self.root, "hermes", self.snapshot(free), group=None)

    def inbox(self, now=NOW):
        return read_owner_inbox(snapshot_path=self.root / "overview.json",
                                brc_snapshot_path=self.root / "brc.json",
                                infrastructure_dir=self.root, now=now)

    def test_linear_series_reaches_reserve_in_ten_hours_and_only_one_warning(self):
        self.series()
        before = self.path.read_bytes()
        first = self.inbox()
        self.assertEqual(self.inbox(), first)
        self.assertEqual(before, self.path.read_bytes())
        src = first["diagnostics"]["sources"]["disk"]
        self.assertEqual((src["free_bytes"], src["headroom_bytes"], src["observed_at"]),
                         (RESERVE + 600*MIB, 600*MIB, stamp()))
        trend = src["forecast"]
        self.assertEqual((trend["start"], trend["end"], trend["samples"], trend["span_seconds"]),
                         (stamp(10800), stamp(), 181, 10800))
        self.assertEqual((trend["status"], trend["bytes_per_hour"], trend["seconds_to_reserve"]),
                         ("risk", -60*MIB, 36000))
        self.assertEqual(src["release_impact"]["reason"], "missing_plan")
        self.assertFalse(first["diagnostics"]["actions_enabled"])
        self.assertEqual([x["key"] for x in first["diagnostics"]["issues"]], ["disk:reserve"])
        self.assertEqual(sum(e["event_id"] == "disk:reserve" for e in first["events"]), 1)

    def test_horizon_inclusive_and_decline_beyond_it(self):
        for extra, expected in ((0, "risk"), (1, "declining")):
            with self.subTest(extra=extra):
                self.series(free=RESERVE + 1440*MIB + extra)
                trend = disk(self.root, NOW)["forecast"]
                self.assertEqual((trend["status"], trend["seconds_to_reserve"]), (expected, 86400+extra))
                self.path.unlink()

    def test_stable_and_space_reclaimed_progressively(self):
        for loss, status in ((0, "stable"), (-MIB, "growing")):
            with self.subTest(loss=loss):
                self.series(loss=loss)
                forecast = disk(self.root, NOW)["forecast"]
                self.assertEqual(forecast["status"], status)
                self.assertIsNone(forecast["seconds_to_reserve"])
                self.assertEqual(self.inbox()["diagnostics"]["issues"], [])
                self.path.unlink()

    def test_reserve_and_peak_distinguish_one_byte_either_side(self):
        for delta, state in ((-1, "low"), (0, "ok"), (1, "ok")):
            self.snapshot(RESERVE + delta)
            data = disk(self.root, NOW)
            self.assertEqual((data["status"], data["headroom_bytes"]), (state, delta))
            self.assertEqual(data["release_impact"]["status"], "unknown")
            self.snapshot(RESERVE + 600*MIB + delta)
            projected = disk(self.root, NOW, plan=plan(), source_sha=SHA)
            self.assertEqual(projected["status"], "attention" if delta < 0 else "ok")
            impact = projected["release_impact"]
            self.assertEqual(impact["status"], "insufficient" if delta < 0 else "within_headroom")
            self.assertEqual(impact["remaining_bytes"], delta)

    def test_short_sparse_and_noncontinuous_samples(self):
        for minutes, step, reason in ((179, 1, "short_history"), (180, 2, "sparse_history"),
                                      (180, 4, "irregular_interval")):
            with self.subTest(reason=reason):
                self.series(minutes=minutes, step=step)
                trend = disk(self.root, NOW)["forecast"]
                self.assertEqual((trend["reason"], trend["seconds_to_reserve"]), (reason, None))
                self.path.unlink()

    def test_jump_resize_hole_stale_and_fresh_recovery(self):
        self.series()
        at = NOW + timedelta(minutes=1)
        sudden = self.snapshot(RESERVE + 1600*MIB, at)
        infrastructure._insert_history(self.root, "hermes", sudden, group=None)
        result = disk(self.root, at)["forecast"]
        self.assertEqual(result["reason"], "step_change")
        self.assertTrue(result["unresolved_warning"])
        held = self.inbox(at)["diagnostics"]["issues"]
        self.assertEqual([(i["key"], i["confirmed"]) for i in held], [("disk:reserve", False)])
        old = disk(self.root, at + timedelta(seconds=180))
        self.assertEqual((old["status"], old["headroom_bytes"], old["forecast"]["reason"]),
                         ("unknown", None, "no_fresh_snapshot"))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE hermes_disk SET total_bytes = total_bytes + 1 "
                       "WHERE observed_at=(SELECT min(observed_at) FROM hermes_disk)")
        self.assertEqual(disk(self.root, at)["forecast"]["reason"], "capacity_changed")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE hermes_disk SET total_bytes = ?", (TOTAL,))
            db.execute("DELETE FROM hermes_disk WHERE observed_at BETWEEN ? AND ?", (
                (NOW-timedelta(minutes=40)).isoformat(), (NOW-timedelta(minutes=30)).isoformat()))
        self.assertEqual(disk(self.root, at)["forecast"]["reason"], "irregular_interval")
        # Six hours of fresh, consistent measurements displace the jump.
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executemany("INSERT INTO hermes_disk VALUES (?,?,?,1)", [
                ((at+timedelta(minutes=m)).isoformat(timespec="microseconds"),
                 TOTAL, RESERVE+1600*MIB) for m in range(1, 360)])
        fresh = at + timedelta(hours=6)
        sample = self.snapshot(RESERVE+1600*MIB, fresh)
        infrastructure._insert_history(self.root, "hermes", sample, group=None)
        latest = disk(self.root, fresh)["forecast"]
        self.assertEqual((latest["status"], latest["samples"]), ("stable", 361))
        self.assertNotIn("disk:reserve", [item["key"] for item in self.inbox(fresh)["diagnostics"]["issues"]])

    def test_snapshot_and_history_must_agree_and_invalid_history_never_masks_low_disk(self):
        self.series()
        self.snapshot(RESERVE-1)
        self.assertEqual(disk(self.root, NOW)["forecast"]["reason"], "snapshot_mismatch")
        self.path.write_bytes(b"not a database PRIVATE")
        damaged = disk(self.root, NOW)
        self.assertEqual(damaged["status"], "low")
        self.assertEqual(damaged["forecast"]["status"], "unknown")
        self.assertNotIn("PRIVATE", json.dumps(damaged))
        self.path.rename(self.root / "old")
        self.path.symlink_to(self.root / "old")
        self.assertEqual(disk(self.root, NOW)["forecast"]["reason"], "history_unavailable")

    def test_long_gap_cannot_silently_clear_a_prior_warning(self):
        self.series()
        later = NOW + timedelta(hours=9)
        infrastructure._insert_history(self.root, "hermes", self.snapshot(RESERVE + 700*MIB, later),
                                       group=None)
        data = disk(self.root, later)
        self.assertEqual(data["forecast"]["reason"], "short_history")
        self.assertTrue(data["forecast"]["unresolved_warning"])
        self.assertEqual(data["status"], "partial")

    def test_a_fresh_low_sample_wins_over_forecast_and_ops_watch_without_duplicates(self):
        self.series(free=RESERVE-1)
        data = evidence()
        code = "infra_hermes_disk_high"
        data["ops"].update(active=[code], events=[dict(
            id=1, phase="new", code=code, at=stamp(120), ack=None)])
        (self.root / "diagnostics.json").write_text(json.dumps(data))
        report = self.inbox()["diagnostics"]
        self.assertEqual(report["sources"]["disk"]["forecast"]["status"], "breached")
        self.assertEqual([(i["key"], i["severity"]) for i in report["issues"]],
                         [("disk:reserve", "critical")])

    def test_peak_requires_fresh_matching_evidence_and_never_grants_a_release(self):
        self.series(loss=0)
        path = self.root / "diagnostics.json"
        for changes in (dict(peak_bytes=True), dict(peak_bytes=-1), dict(peak_bytes=0),
                        dict(observed_at=stamp(180)), dict(observed_at=stamp(-1)), dict(secret="PRIVATE"),
                        dict(source_sha="1"*40), dict(target_sha=SHA), dict(target_sha="bad")):
            with self.subTest(changes=changes):
                path.write_text(json.dumps(dict(evidence(), release_peak=plan(**changes))))
                report = self.inbox()["diagnostics"]
                impact = report["sources"]["disk"]["release_impact"]
                self.assertEqual((impact["status"], impact["peak_bytes"]), ("unknown", None))
                self.assertNotIn("PRIVATE", json.dumps(report))
                self.assertEqual(report["issues"], [])
        path.write_text(json.dumps(dict(evidence(), release_peak=plan(peak_bytes=600*MIB+1))))
        report = self.inbox()["diagnostics"]
        self.assertEqual(report["sources"]["disk"]["forecast"]["status"], "stable")
        self.assertEqual(report["sources"]["disk"]["release_impact"]["remaining_bytes"], -1)
        self.assertEqual([i["key"] for i in report["issues"]], ["disk:reserve"])
        self.assertEqual(report["issues"][0]["expires_at"], stamp(-120))
        self.assertFalse(report["actions_enabled"])
        self.assertEqual(self.inbox(NOW + timedelta(seconds=120))["diagnostics"]["issues"], [])
