"""Real temporary SQLite profiles with no production paths or Docker dependency."""
from contextlib import closing, redirect_stderr
import io
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from scripts import ha1_candidate as candidate
from scripts.ha7 import baseline, runner, storage


class RestoreTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        source = self.root / "source"
        self.target = self.root / "restored"
        for name in storage.PROFILE:
            path = source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            if name != "state.db":
                path.write_bytes(b"fixture")
        (source / "private").write_bytes(b"excluded")
        self.db = sqlite3.connect(source / "state.db")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.executescript("CREATE TABLE sessions (id TEXT); CREATE TABLE messages (content TEXT);")
        self.db.execute("INSERT INTO messages VALUES ('committed')")
        self.db.commit()
        self.packet, self.receipt = storage.capture(source, baseline.COMMIT)

    def test_committed_wal_and_cold_cutoff_are_preserved(self):
        self.db.execute("INSERT INTO messages VALUES ('after-backup')")
        self.db.commit()
        storage.restore(self.target, self.packet, self.receipt, baseline.COMMIT)
        self.assertFalse((self.target / "private").exists())
        with closing(sqlite3.connect(self.target / "state.db")) as db:
            self.assertEqual(db.execute("SELECT * FROM messages").fetchall(), [("committed",)])
        with self.assertRaisesRegex(ValueError, "target_in_use"):
            storage.restore(self.target, self.packet, self.receipt, baseline.COMMIT)

    def test_incomplete_corrupt_untrusted_paths_or_newer_schema_are_not_published(self):
        for packet, receipt in (
            (self.packet | {"state.db": "YQ=="}, self.receipt),
            (self.packet | {"../foreign": "YQ=="}, self.receipt),
            (self.packet | {"config.yaml": "bad!"}, self.receipt),
            ({k: v for k, v in self.packet.items() if k != storage.JOB_FILE}, self.receipt),
            (self.packet, self.receipt | {"engine": candidate.COMMIT}),
            (self.packet, self.receipt | {"schema": "foreign"}),
        ):
            with self.assertRaises(ValueError):
                storage.restore(self.target, packet, receipt, baseline.COMMIT)
            self.assertFalse(self.target.exists())
        self.assertFalse((self.root / "foreign").exists())

    def test_disk_boundary_and_interrupted_publication(self):
        from base64 import b64decode
        need = sum(len(b64decode(value)) for value in self.packet.values()) + 1024**2
        with patch.object(storage.shutil, "disk_usage") as usage:
            usage.return_value.free = need - 1
            with self.assertRaisesRegex(ValueError, "insufficient_space"):
                storage.restore(self.target, self.packet, self.receipt, baseline.COMMIT)
            self.assertFalse(self.target.exists())
            usage.return_value.free = need
            with patch.object(Path, "rename", side_effect=OSError("interrupted")), self.assertRaises(OSError):
                storage.restore(self.target, self.packet, self.receipt, baseline.COMMIT)
            self.assertFalse(self.target.exists())
            storage.restore(self.target, self.packet, self.receipt, baseline.COMMIT)

    def test_symlink_and_alias_are_not_a_profile(self):
        self.target.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(ValueError, "target_in_use"):
            storage.restore(self.target, self.packet, self.receipt, baseline.COMMIT)
        source = self.root / "source"
        (source / storage.JOB_FILE).unlink()
        (source / storage.JOB_FILE).hardlink_to(source / "private")
        with self.assertRaisesRegex(ValueError, "unsafe_file"):
            storage.capture(source, baseline.COMMIT)


class FlowTests(unittest.TestCase):
    def setUp(self):
        self.enterContext(redirect_stderr(io.StringIO()))

    def test_candidate_checkpoint_is_used_only_by_the_candidate(self):
        images = {b: {"mirror": False} for b in (baseline, candidate)}
        order = []

        def fake(artifact, start, *, probe, mirror):
            name, _, job, checkpoint = probe
            order.append(name)
            expected = candidate if name in ("first", "migrate", "restart") else baseline
            self.assertIs(artifact, expected)
            self.assertTrue(start)
            if name in ("seed", "first"):
                self.assertIsNone(checkpoint)
            else:
                self.assertEqual(job, "one")
                self.assertEqual(checkpoint[0], "new" if name == "restart" else "original")
            schema = {"migrate": runner.OPEN_SCHEMA, "restart": runner.GATEWAY_SCHEMA}.get(
                name, runner.SOURCE_SCHEMA)
            result = {"stage": name, "job": "one", "facts": {
                "schema": schema, "interfaces": dict.fromkeys(runner.INTERFACES, True)}}
            result["packet"] = "new" if name == "migrate" else "original"
            result["manifest"] = {"engine": artifact.COMMIT,
                                  "schema": runner.GATEWAY_SCHEMA if name == "migrate" else schema}
            return {"probe": result, "containers_remaining": 0}

        with patch.object(runner, "payload", side_effect=lambda *args: args), \
                patch.object(runner.lab, "_exercise", side_effect=fake):
            runner.exercise(images)
        self.assertEqual(order, ["seed", "migrate", "restart", "rollback", "first"])

    def test_a_failed_migration_can_only_restore_original_data(self):
        images = {b: {"mirror": False} for b in (baseline, candidate)}
        original = {"stage": "seed", "facts": {}, "job": "one", "packet": {"a": 1},
                    "manifest": {"engine": baseline.COMMIT, "schema": runner.SOURCE_SCHEMA}}
        recovered = dict(original, stage="rollback")
        for error in (TimeoutError(), RuntimeError(), KeyboardInterrupt()):
            with patch.object(runner, "payload", return_value=b"test") as call, \
                    patch.object(runner.lab, "_exercise", side_effect=[
                        {"probe": original, "containers_remaining": 0}, error,
                        {"probe": recovered, "containers_remaining": 0}]), self.assertRaises(type(error)):
                runner.exercise(images)
            self.assertEqual(call.call_args.args[0], "rollback")
            self.assertEqual(call.call_args.args[3], (original["packet"], original["manifest"]))

    def test_bundle_is_compilable_and_cannot_mount_a_profile(self):
        data = runner.payload("seed", "synthetic")
        compile(data, "HA7", "exec")
        self.assertNotIn(str(runner.ROOT).encode(), data)
        self.assertNotIn(b"/var/lib/hermes", data)
