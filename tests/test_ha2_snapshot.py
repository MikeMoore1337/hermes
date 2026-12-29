import json
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from scripts.ha2.snapshot import FILES, capture, restore


class SyntheticProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        home = Path(tmp.name).resolve()
        source = home / "profile"
        self.target = home / "restored"
        for name in FILES:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name != "state.db":
                path.write_bytes(b"fixture")
        (source / "token").write_bytes(b"excluded")
        db = sqlite3.connect(source / "state.db")
        db.execute("CREATE TABLE sessions (tag TEXT)")
        db.execute("INSERT INTO sessions VALUES('synthetic')")
        db.commit()
        db.close()
        self.blobs, self.manifest = capture(source)

    def test_exact_cold_restore_excludes_other_state(self):
        restore(self.target, self.blobs, self.manifest)
        self.assertFalse((self.target / "token").exists())
        self.assertNotIn("fixture", json.dumps(self.manifest))
        db = sqlite3.connect(self.target / "state.db")
        self.addCleanup(db.close)
        self.assertEqual(db.execute("SELECT tag FROM sessions").fetchall(), [("synthetic",)])
        with self.assertRaises(FileExistsError):
            restore(self.target, self.blobs, self.manifest)

    def test_corruption_extra_paths_and_version_drift_do_not_publish_any_files(self):
        for blobs, manifest in (
                ({**self.blobs, "config.yaml": b"changed"}, self.manifest),
                ({**self.blobs, "../foreign": b"x"}, self.manifest),
                (self.blobs, dict(self.manifest, engine="unknown"))):
            with self.assertRaises(ValueError):
                restore(self.target, blobs, manifest)
            self.assertFalse(self.target.exists())
