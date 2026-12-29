"""Wire compatibility, public-only catalog and relay synchronization."""
import datetime as dt
import json
from pathlib import Path
import tempfile
import unittest

from control_center.brc_snapshot import CATALOG, SnapshotRejected, read_snapshot
from control_center.brc_source_check import source_check
from scripts.h15_commander_catalog import OBSERVER, render
from tests.commander_cases import examples


class CommanderCatalogTests(unittest.TestCase):
    def test_public_contract_and_standalone_observer_agree(self):
        template = OBSERVER.read_text(encoding="utf-8")
        self.assertEqual(render(template), template)
        self.assertEqual(set(CATALOG), {"version", "fresh_seconds", "clock_skew_seconds",
                                        "schemas", "projects", "profiles"})
        self.assertEqual(CATALOG["version"], 1)
        self.assertEqual(CATALOG["schemas"]["fixed"]["order"], "canonical")
        self.assertEqual(CATALOG["schemas"]["registry"]["order"], "any")
        self.assertEqual(set(CATALOG["profiles"]), {"sandbox", "personal", "native"})
        names = [name for group in CATALOG["profiles"].values() for name in group]
        self.assertEqual(len(names), len(set(names)))
        projects = CATALOG["projects"]
        for item in projects:
            self.assertEqual(set(item), {"repo", "branch", "id", "name", "short"})
        for key in ("repo", "id"):
            self.assertEqual(len({p[key] for p in projects}), len(projects))
        self.assertNotRegex(json.dumps(CATALOG).lower(), r"device_id|deviceid|token|key|grant|h454-|h15-|secret")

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
