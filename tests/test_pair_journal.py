"""Contract tests for the four legacy writers using private, disposable copies."""
from contextlib import chdir
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

from scripts import pair_journal as j
from scripts import pair_review as review
from tests.pair_copy_cases import CLIENTS, NEW, NOW, OLD, ROOT, finish, fixture, simulate, write


class Copies(unittest.TestCase):
    def setUp(self):
        self.enterContext(chdir(self.enterContext(tempfile.TemporaryDirectory())))
        self.count = 0

    def copy(self, kind, *, at=NOW, prefix=None):
        data, frames = fixture(kind, at=at)
        self.count += 1
        folder = Path("copy-" + str(self.count))
        write(folder, dict(list(frames.items())[:prefix]))
        return folder, data

    def read(self, folder, data, request="inspect", now=NOW):
        with review.review_locked(folder, data, request=request, clock=lambda: now) as report:
            self.assertIs(report["execution_authorized"], False)
            for tag in [OLD[0], NEW[1], CLIENTS[0], "sqlite3", "PRIVATE"]:
                self.assertNotIn(tag, str(report))
            return report


class Contract(Copies):
    def test_exact_v1_hardlink_and_later_outcomes(self):
        for kind in j.PREFIXES:
            for outcome in ("committed", "restored"):
                with self.subTest(kind=kind, outcome=outcome):
                    folder, data = self.copy(kind)
                    self.assertEqual(self.read(folder, data)["stage"], "prepared")
                    simulate(data, False, [])
                    if outcome == "restored":
                        simulate(data, True, [])
                    if kind == j.V1:
                        j.pair.PairJournal(folder, data["reference"]["approval"]).finish(outcome)
                    else:
                        finish(folder, kind, outcome)
                    report = self.read(folder, data)
                    self.assertEqual((report["stage"], report["next_check"]), (outcome, "AUDIT_ONLY"))
                    self.assertEqual(self.read(folder, data, "recover")["next_check"], "STOP")
                    self.assertEqual(self.read(folder, data, "resume")["next_check"], "STOP")

    def test_unpublished_staging_id_or_missing_prepared_never_means_replay(self):
        for kind, prefix in j.PREFIXES.items():
            for n in range(len(prefix) + 1):
                with self.subTest(kind=kind, n=n):
                    folder, data = self.copy(kind, prefix=n)
                    expected = "REVIEW_RESUME" if kind == j.STAGED and n else "RECONCILE_ONLY"
                    self.assertEqual(self.read(folder, data)["next_check"], expected)
                    self.assertEqual(self.read(folder, data, "recover")["next_check"], "STOP")
                    self.assertEqual(self.read(folder, data, "resume")["next_check"],
                                     expected if expected == "REVIEW_RESUME" else "STOP")

    def test_valid_decision_cannot_cross_the_twenty_minute_boundary(self):
        folder, data = self.copy(j.STAGED, prefix=1)
        end = data["reference"]["start_utc"] + 1200
        data["observation"]["observed_at"] = end-1
        self.assertEqual(self.read(folder, data, "resume", end-1)["next_check"], "REVIEW_RESUME")
        self.assertEqual(self.read(folder, data, "resume", end)["reason"], "WINDOW_CLOSED")
        with review.review_locked(folder, data, request="resume", clock=iter((end-1, end)).__next__) as report:
            self.assertEqual(report["reason"], "RECHECK_REQUIRED")
        data["observation"]["objects"][2]["state"] = "exited"
        self.assertEqual(self.read(folder, data, now=end-1)["reason"], "STAGING_DRIFT")

    def test_evidence_gaps_and_target_drift(self):
        for kind in j.PREFIXES:
            folder, data = self.copy(kind)
            obs = data["observation"]
            allowance = (64 if kind == j.V1 else 192) << 20
            obs["free_bytes"] = review.RESERVE + allowance
            self.assertEqual(self.read(folder, data)["next_check"], "REVIEW_RECOVERY")
            for key, value in (("approval", "a"*64), ("release", "a"*40), ("kind", "other"),
                               ("binding", "b"*64), ("observed_at", NOW-180), ("observed_at", NOW+1),
                               ("authority_verified", 1), ("policy_verified", None), ("healthy", False),
                               ("clients", []), ("backup_verified", False), ("independent_return", False),
                               ("free_bytes", obs["free_bytes"]-1), ("free_bytes", True)):
                with self.subTest(kind=kind, key=key), patch.dict(obs, {key: value}):
                    self.assertEqual(self.read(folder, data)["next_check"], "STOP")
            for key, value in (("id", NEW[0]), ("label", "2"*64), ("paused", True),
                               ("name", "/PRIVATE"), ("image", "sha256:" + "f"*64),
                               ("parent", OLD[0]), ("state", "running")):
                with self.subTest(kind=kind, key=key), patch.dict(obs["objects"][3], {key: value}):
                    self.assertEqual(self.read(folder, data)["next_check"], "STOP")

    def test_no_read_through_symlinks_wrong_modes_or_nonregular_files(self):
        folder, data = self.copy(j.V1)
        path = folder / "prepared"
        Path("other").symlink_to(folder)
        for directory in ("other", "../copy", str(folder.absolute()), "."):
            self.assertEqual(self.read(directory, data)["next_check"], "STOP")
        folder.chmod(0o755)
        self.assertEqual(self.read(folder, data)["reason"], "COPY_MODE")
        folder.chmod(0o700)
        path.chmod(0o644)
        self.assertEqual(self.read(folder, data)["reason"], "UNTRUSTED_RECORD")
        path.rename("original")
        path.symlink_to("../original")
        self.assertEqual(self.read(folder, data)["reason"], "UNTRUSTED_RECORD")
        path.unlink()
        os.mkfifo(path, 0o600)
        self.assertEqual(self.read(folder, data)["reason"], "UNTRUSTED_RECORD")

    def test_copied_v1_outcome_aliased_v2_and_conflicting_outcomes_stop(self):
        for kind in j.PREFIXES:
            folder, data = self.copy(kind)
            prepared = folder / "prepared"
            if kind == j.V1:
                write(folder, {"restored": prepared.read_bytes()})
            else:
                os.link(prepared, folder / "restored")
            self.assertEqual(self.read(folder, data)["next_check"], "STOP")
            write(folder, {"committed": prepared.read_bytes()})
            self.assertEqual(self.read(folder, data)["reason"], "TWO_OUTCOMES")

    def test_extra_tampered_or_out_of_order_records_never_infer_a_result(self):
        for kind in j.PREFIXES:
            for name in fixture(kind)[1]:
                with self.subTest(kind=kind, name=name):
                    folder, data = self.copy(kind)
                    (folder / name).write_bytes(b"PRIVATE")
                    self.assertEqual(self.read(folder, data)["next_check"], "STOP")
            folder, data = self.copy(kind)
            write(folder, {"private": b"PRIVATE"})
            self.assertEqual(self.read(folder, data)["reason"], "UNEXPECTED_ENTRIES")
        folder, data = self.copy(j.OBSERVER)
        (folder / "relay").unlink()
        self.assertEqual(self.read(folder, data)["reason"], "UNEXPECTED_ENTRIES")
        folder, data = self.copy(j.STAGED)
        write(folder, {"restored": b"{}"})
        self.assertEqual(self.read(folder, data)["reason"], "OUTCOME_DRIFT")

    def test_changed_proof_and_replaced_checkpoint_between_reads(self):
        folder, data = self.copy(j.REUSE)
        original = j.snapshot

        def replace_copy(*args):
            frames, stamps = original(*args)
            path = folder / "prepared"
            path.rename("old")
            write(folder, frames)
            return frames, stamps

        with patch.object(j, "snapshot", side_effect=replace_copy):
            self.assertEqual(self.read(folder, data)["next_check"], "STOP")
        data["reference"]["kind"] = "v99"
        self.assertEqual(self.read(folder, data)["reason"], "UNKNOWN_FORMAT")

    def test_cli_no_raw_data_or_operations(self):
        folder, data = self.copy(j.STAGED, at=int(time.time()))

        def run(raw):
            return subprocess.run([sys.executable, "-B", "-m", "scripts.pair_review", str(folder)],
                                  input=raw, env={**os.environ, "PYTHONPATH": str(ROOT)},
                                  capture_output=True, timeout=10)

        before = {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir()}
        ok = run(j.encode(data))
        self.assertEqual(ok.returncode, 0, ok.stderr)
        self.assertEqual(json.loads(ok.stdout)["next_check"], "REVIEW_RECOVERY")
        self.assertNotIn(CLIENTS[0].encode(), ok.stdout)
        for raw in (b'{"x":"PRIVATE","x":1}', b'{"value":NaN}', b"PRIVATE", b" "*(j.LIMIT+1)):
            result = run(raw)
            self.assertEqual(result.returncode, 2)
            self.assertNotIn(b"PRIVATE", result.stdout + result.stderr)
            self.assertEqual(json.loads(result.stdout)["next_check"], "STOP")
        self.assertEqual(before, {p.name: (p.read_bytes(), p.stat().st_mtime_ns) for p in folder.iterdir()})

    def test_matching_hash_alone_does_not_validate_a_different_decision(self):
        for kind in (j.OBSERVER, j.STAGED, j.REUSE):
            folder, data = self.copy(kind)
            ref, obs = data["reference"], data["observation"]
            doc = j.decode((folder / "decision").read_bytes()) if kind == j.STAGED else ref["decision"]
            doc["reconnect_seconds"] = 1
            if kind == j.STAGED:
                (folder / "decision").write_bytes(j.encode(doc))
            obs["approval"] = ref["approval"] = j.fingerprint(doc)
            obs["binding"] = j.fingerprint(ref)
            if kind == j.OBSERVER:
                intent = j.decode((folder / "intent").read_bytes())
                (folder / "intent").write_bytes(j.encode(dict(intent, approval=ref["approval"])))
            self.assertEqual(self.read(folder, data)["reason"], "DECISION_DRIFT")

    def test_stale_admission_invalid_previous_snapshot_and_false_terminal(self):
        for kind in j.PREFIXES:
            folder, data = self.copy(kind)
            obs, ref = data["observation"], data["reference"]
            end = ref.get("expires_utc", ref["start_utc"] + 1200)
            obs["observed_at"] = end
            self.assertEqual(self.read(folder, data, "recover", now=end)["reason"], "WINDOW_CLOSED")
            finish(folder, kind, "committed")
            self.assertEqual(self.read(folder, data, now=end)["reason"], "TERMINAL_DRIFT")
            simulate(data, False, [])
            self.assertEqual(self.read(folder, data, now=end)["next_check"], "AUDIT_ONLY")
        for kind in (j.REUSE, j.STAGED):
            folder, data = self.copy(kind)
            ref = data["reference"]
            ref["snapshot"] = {k: ref["prior"][k] for k in ("backup", "backup_sha")}
            self.assertEqual(self.read(folder, data)["reason"], "BACKUP_REUSED")
        folder, data = self.copy(j.STAGED, prefix=1)
        data["observation"]["free_bytes"] = review.RESERVE + (256 << 20) - 1
        self.assertEqual(self.read(folder, data, "resume")["reason"], "DISK_RESERVE")
