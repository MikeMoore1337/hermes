"""Wire compatibility, public-only catalog and relay synchronization."""
import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest

from control_center.brc_snapshot import CATALOG, SnapshotRejected, normalize, read_snapshot
from control_center.brc_source_check import source_check
from scripts.h15_commander_catalog import OBSERVER, render
from tests.commander_cases import diagnostics, examples
from tests.test_brc_snapshot import NOW, fixtures


class CommanderCatalogTests(unittest.TestCase):
    def test_public_contract_and_standalone_observer_agree(self):
        template = OBSERVER.read_text(encoding="utf-8")
        self.assertEqual(render(template), template)
        self.assertEqual(set(CATALOG), {"version", "fresh_seconds", "clock_skew_seconds",
                                        "schemas", "projects", "profiles", "plan"})
        self.assertEqual(CATALOG["version"], 1)
        self.assertEqual(CATALOG["schemas"]["fixed"]["order"], "canonical")
        self.assertEqual(CATALOG["schemas"]["registry"]["order"], "any")
        self.assertEqual(set(CATALOG["profiles"]), {"sandbox", "personal", "native"})
        rows = [row for group in CATALOG["profiles"].values() for row in group]
        names = [row["name"] for row in rows]
        for row in rows:
            self.assertEqual(set(row), {"name", "expected"})
            self.assertIn(row["expected"], ("online", "paused", "offline"))
        self.assertEqual(CATALOG["plan"], {"revision": "h297-2026-12-28", "schema": 1})
        self.assertEqual(len(names), len(set(names)))
        projects = CATALOG["projects"]
        for item in projects:
            self.assertEqual(set(item), {"repo", "branch", "id", "name", "short"})
        for key in ("repo", "id"):
            self.assertEqual(len({p[key] for p in projects}), len(projects))
        self.assertNotRegex(json.dumps(CATALOG).lower(), r"device_id|deviceid|token|key|grant|h454-|h15-|secret")

    def test_standalone_install_ships_the_catalog_before_switching_current(self):
        root = Path(__file__).resolve().parents[1]
        installer = (root / "deploy/install-control-center.sh").read_text(encoding="utf-8")
        check = '[ -f "$source_dir/control_center/commander_catalog.json" ]'
        copy = 'install -m 0644 "$source_dir/control_center/commander_catalog.json" "$release/control_center/"'
        self.assertIn(check, installer)
        self.assertIn(copy, installer)
        self.assertLess(installer.index(check), installer.index("useradd "))
        self.assertLess(installer.index(copy), installer.index('ln -s "$release"'))

    def test_normalized_signals_round_trip_at_cutoff_and_day_cap(self):
        now = dt.datetime.fromtimestamp(NOW / 1000, tz=dt.timezone.utc)
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            for age_ms, status, seconds in (
                (300000, "online", 300), (300001, "stale", 300), (300999, "stale", 300),
                (301000, "stale", 301), (86401000, "offline", 86400), (NOW, "offline", 86400),
            ):
                with self.subTest(age_ms=age_ms):
                    devices, catalog = fixtures()
                    devices["devices"][1].update(lastSeen=NOW - age_ms, online=status != "offline")
                    packet = normalize(devices, catalog, now_ms=NOW)
                    row = packet["devices"][1]
                    self.assertEqual((row["status"], row["last_seen_age_seconds"]), (status, seconds))
                    path.write_text(json.dumps(packet), encoding="utf-8")
                    self.assertEqual(read_snapshot(path, now=now), packet)

    def test_shared_wire_examples(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            for name, value, age, accepted in examples():
                with self.subTest(schema=value["schema"], name=name):
                    path.write_text(json.dumps(value), encoding="utf-8")
                    now = dt.datetime.fromisoformat(value["observed_at"]) + dt.timedelta(seconds=age)
                    if accepted:
                        self.assertEqual(read_snapshot(path, now=now), value)
                        self.assertEqual(source_check(path, now=now)["snapshot_age_seconds"], age)
                    else:
                        for reader in (read_snapshot, source_check):
                            with self.assertRaises(SnapshotRejected):
                                reader(path, now=now)

    def test_owner_plan_is_compared_by_profile_and_scope(self):
        for name, value, revision, expected in diagnostics():
            with self.subTest(case=name), tempfile.TemporaryDirectory() as directory:
                path = Path(directory) / "snapshot.json"
                path.write_text(json.dumps(value), encoding="utf-8")
                now = dt.datetime.fromisoformat(value["observed_at"]) + dt.timedelta(seconds=12)
                check = source_check(path, now=now, include_presence=True, revision=revision)
                report = check["presence"]
                self.assertEqual(report["state"], expected)
                self.assertEqual(check["status"], "partial" if name == "sandbox" else "online")
                self.assertEqual(check["verification"]["tools"], "not_probed")
                self.assertEqual(report["required"], 0 if expected == "unknown" else 9)
                if name == "planned":
                    self.assertEqual((report["required_online"], report["online"], report["total"],
                                      report["planned"], report["lost"]), (9, 9, 11, 2, []))
                if name in ("lost", "substitution", "no timestamp", "stale heartbeat"):
                    self.assertEqual(report["required_online"], 8)
                    self.assertEqual(report["online"], 9 if name == "substitution" else 8)
                    self.assertEqual(report["lost"], [{
                        "name": "H454 YFC VPS personal Commander",
                        "last_seen_age_seconds": {"no timestamp": None, "stale heartbeat": 322}.get(name, 137),
                    }])
                if name in ("substitution", "unexpected connection"):
                    self.assertEqual(report["unexpected"], ["H454 Windows SCM read-only"])
                if name == "missing required":
                    self.assertEqual(report["missing"], ["H454 YFC VPS personal Commander"])
                if name == "incomplete":
                    self.assertEqual(report["missing"], ["H454 Windows SCM read-only"])
                with self.assertRaises(SnapshotRejected):
                    source_check(path, now=now + dt.timedelta(seconds=289), include_presence=True)
