"""Only local fixture snapshots, never a connection or a switch."""
import hashlib
import json
from datetime import timedelta
from pathlib import Path
import tempfile
import unittest

from control_center import diagnostic_release as diag
from tests.commander_cases import diagnostics
from tests.diagnostics_cases import NOW, SHA, BRC, WSS, commander, disk, release, stamp


def private(path, data):
    path.write_text(data, encoding="utf-8")
    path.chmod(0o600)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def test_owner_presence_report_plan_expiry_and_loss(self):
        path = self.root / "brc.json"
        self.assertEqual(diag.commander(path, NOW)["freshness"], "missing")
        private(path, json.dumps(commander()))
        ok = diag.commander(path, NOW)
        self.assertEqual((ok["status"], ok["required_online"], ok["required"], ok["planned"]),
                         ("ok", 9, 9, 2))
        self.assertEqual(ok["plan"], diag.CONFIRMED_PLAN)
        self.assertNotIn("required_online", diag.commander(path, NOW, None))
        for name, value, revision, state in diagnostics():
            with self.subTest(name=name):
                private(path, json.dumps(dict(value, observed_at=stamp(10))))
                self.assertEqual(diag.commander(path, NOW, revision)["status"], state)
        for age in (300, 301):
            private(path, json.dumps(dict(commander(), observed_at=stamp(age))))
            expired = diag.commander(path, NOW)
            self.assertEqual((expired["status"], expired["freshness"]), ("unknown", "stale"))
            self.assertNotIn("required_online", expired)

    def test_disk_reserve_uses_bytes_and_independent_age(self):
        path = self.root / "hermes.json"
        for delta, expected in ((-1, "low"), (0, "ok"), (1, "ok")):
            item = disk()
            item["metrics"].update(disk_used_bytes=diag.RESERVE - delta, disk_used_percent=50)
            private(path, json.dumps(item))
            row = diag.disk(self.root, NOW)
            self.assertEqual((row["status"], row["free_bytes"]), (expected, diag.RESERVE + delta))
        private(path, json.dumps(dict(disk(), observed_at=stamp(181))))
        self.assertIsNone(diag.disk(self.root, NOW)["free_bytes"])

    def test_receipt_pair_and_restore_evidence_do_not_substitute_for_each_other(self):
        releases, ui, root, audit = (self.root / name for name in ("releases", "ui", "pair", "audit"))
        restore = self.root / "restore"
        marker = diag.Marker(SHA, NOW)
        def read():
            facts = diag.collect_release(NOW, marker=marker, releases=releases, ui=ui, root=root,
                                         audit=audit, restore_audit=restore)
            return diag.release(facts, NOW)

        root.mkdir()
        current = ui / ("main-" + SHA)
        current.mkdir(parents=True)
        (ui.parent / "current").symlink_to(current, target_is_directory=True)
        self.assertIsNone(read()["source_sha"])
        prior = ui / ("main-" + "d" * 40)
        backup = releases / (".backup-" + SHA[:12] + "-20261228T120000Z")
        for sha in (SHA, "d" * 40):
            directory = releases / ("main-" + sha)
            directory.mkdir(parents=True)
            private(directory / ".deployment-receipt.txt",
                    f"SHA={sha}\nRESIDENT_ACTIVATED=no\nARCHIVE_SHA256={'e'*64}\n"
                    f"PREVIOUS_UI={prior}\nBACKUP={backup}\nGC_MODE=source\n")
            (directory / ".deployment-receipt.txt").chmod(0o400)
        result = read()
        self.assertEqual((result["source_sha"], result["phase"], result["brc"], result["wss"]),
                         (SHA, "source_only", None, None))
        self.assertFalse(result["previous_available"])
        prior.mkdir(parents=True)
        (backup / "scripts").mkdir(parents=True)
        self.assertTrue(read()["previous_available"])
        self.assertIsNone(read()["restore_verified"])
        self.assertNotIn(str(backup), json.dumps(read()))
        window = root / "h297-staged-window"
        window.mkdir()
        decision = dict(scope="h297-created-pair-only", source=BRC, wss=WSS, runtime="sha256:" + "8"*64)
        encoded = json.dumps(decision, sort_keys=True, separators=(",", ":"))
        private(window / "decision", encoded)
        checkpoint = json.dumps(dict(window=hashlib.sha256(encoded.encode()).hexdigest(),
                                     image=decision["runtime"], old=["1"*64, "2"*64], new=["3"*64, "4"*64]))
        private(window / "prepared", "PRIVATE")
        self.assertEqual(read()["phase"], "unknown")
        private(window / "prepared", checkpoint)
        private(audit, json.dumps(dict(release("switch_pending")["pair"], schema="h297-runtime-v1",
                                       source_sha=SHA, observed_at=stamp(181))))
        self.assertEqual(read()["pair_freshness"], "stale")
        self.assertEqual(read()["status"], "incomplete")
        private(window / "committed", checkpoint)
        self.assertIsNone(read()["brc"])
        proof = dict(release()["pair"], schema="h297-runtime-v1", restore_verified=True)
        private(audit, json.dumps(proof))
        self.assertIsNone(read()["restore_verified"])
        private(restore, json.dumps(dict(release()["restore"], schema="hermes-release-restore-v1")))
        for age, expected in ((181, "partial"), (0, "ok")):
            private(audit, json.dumps(dict(proof, observed_at=stamp(age))))
            self.assertEqual(read()["status"], expected)
            self.assertTrue(read()["restore_verified"])
        private(audit, json.dumps(dict(proof, source_sha="f"*40)))
        self.assertIsNone(read()["brc"])
        private(window / "restored", checkpoint)
        self.assertEqual(read()["phase"], "unknown")
        self.assertEqual(read()["source_sha"], SHA)
        self.assertTrue(read()["restore_verified"])

    def test_expiry_is_independent_and_does_not_slide_on_reread(self):
        for pair_age, restore_age, brc, restored in (
                (179, 86399, BRC, True), (180, 86399, None, True),
                (179, 86400, BRC, None), (180, 86400, None, None)):
            with self.subTest(pair=pair_age, restore=restore_age):
                data = release()
                data["pair"]["observed_at"] = stamp(pair_age)
                data["restore"]["observed_at"] = stamp(restore_age)
                row = diag.release(data, NOW)
                self.assertEqual((row["brc"], row["restore_verified"]), (brc, restored))
                self.assertEqual(row["pair_expires_at"], stamp(pair_age - 180))
                self.assertEqual(row["restore_expires_at"], stamp(restore_age - 86400))
                later = diag.release(data, NOW + timedelta(seconds=1))
                self.assertIsNone(later["brc"])
                self.assertIsNone(later["restore_verified"])

    def test_unbound_future_or_malformed_proof_cannot_refresh_its_peer(self):
        for kind in ("pair", "restore"):
            for change in (dict(source_sha="f"*40), dict(observed_at=stamp(-1)), dict(observed_at="bad")):
                with self.subTest(kind=kind, change=change):
                    data = release()
                    data[kind].update(change)
                    row = diag.release(data, NOW + timedelta(seconds=2))
                    self.assertEqual((row["brc"], row["restore_verified"]),
                                     (None, True) if kind == "pair" else (BRC, None))
        for field in ("previous_sha", "source_sha"):
            data = release()
            data[field] = "e"*40
            row = diag.release(data, NOW)
            self.assertIsNone(row["restore_verified"])
            self.assertEqual(row["brc"], BRC if field == "previous_sha" else None)
        legacy = release()
        del legacy["restore"], legacy["pair"]["source_sha"]
        legacy["pair"]["restore_verified"] = True
        row = diag.release(legacy, NOW)
        self.assertIsNone(row["restore_verified"])
        self.assertIsNone(row["brc"])

    def test_first_journal_conflicting_terminals_are_unknown(self):
        original = self.root / "h297-observer"
        original.mkdir()
        intent = dict(image="sha256:" + "5" * 64, old=["1"*64, "2"*64])
        private(original / "intent", json.dumps(intent))
        for filename in ("prepared", "committed", "restored"):
            private(original / filename, json.dumps(dict(intent, new=["3"*64, "4"*64])))
        self.assertRaises(ValueError, diag._phase, self.root)

    def test_mismatch_and_stale_receipt_keep_other_signals(self):
        data = release()
        data["pair"]["wss"] = "d" * 64
        self.assertEqual(diag.release(data, NOW)["status"], "mismatch")
        data["observed_at"] = stamp(181)
        stale = diag.release(data, NOW)
        self.assertIsNone(stale["source_sha"])
        self.assertIsNone(stale["brc"])
        self.assertIsNone(stale["restore_verified"])
        self.assertEqual(stale["phase"], "committed")
        data["pair"]["observed_at"] = stamp(181)
        self.assertIsNone(diag.release(data, NOW)["brc"])
        self.assertEqual(diag.release(release(), NOW)["status"], "ok")
