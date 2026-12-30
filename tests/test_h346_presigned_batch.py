"""Isolated root-only H346 presigned certificate batch selection tests."""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from scripts import h346_presigned_batch as batch
from scripts.h15_presence_tls_rotation import (
    SERVICE, RotationError, RotationPaths, _active_name, _generation_name,
    _pending_name, _publish_transaction, _switch, activate, stage,
)


def openssl(*args: str) -> bytes:
    p = subprocess.run(["openssl", *args], capture_output=True, timeout=15, check=True)
    return p.stdout


def der_digest(path: Path) -> str:
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(path.read_text())).hexdigest()


def dates(path: Path) -> tuple[str, str]:
    output = openssl("x509", "-in", str(path), "-noout", "-dates").decode()
    lines = output.splitlines()
    start = dt.datetime.strptime(lines[0][10:], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=dt.timezone.utc)
    end = dt.datetime.strptime(lines[1][9:], "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=dt.timezone.utc)
    return start.isoformat(), end.isoformat()


class RotationUnitTests(unittest.TestCase):
    def test_oneshots_are_independent_of_the_pilot_they_restart(self):
        deploy = Path(__file__).resolve().parents[1] / "deploy"
        for mode, module in (("presigned", "h346_presigned_batch"),
                             ("rotation", "h15_presence_tls_rotation")):
            with self.subTest(mode=mode):
                name = f"hermes-device-fabric-tls-{mode}"
                service = (deploy / f"{name}.service.in").read_text()
                timer = (deploy / f"{name}.timer.in").read_text()
                directives = [line.strip() for line in service.splitlines()
                              if not line.lstrip().startswith(("#", ";"))]
                self.assertFalse(any(SERVICE in line for line in directives))
                self.assertIn("Type=oneshot", directives)
                self.assertIn(f"-m scripts.{module} auto", service)
                self.assertIn("ReadWritePaths=/var/lib/hermes-device-fabric/tls", directives)
                self.assertIn("IPAddressAllow=localhost", directives)
                self.assertIn("IPAddressDeny=any", directives)
                self.assertIn(f"Unit={name}.service", timer)
                self.assertIn("Persistent=true", timer)


class PresignedBatchTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.material = tempfile.TemporaryDirectory()
        base = Path(cls.material.name)
        cls.ca = base / "ca.pem"
        ca_key = base / "ca.key"
        openssl("req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-days", "90", "-keyout", str(ca_key), "-out", str(cls.ca),
                "-subj", "/CN=Disposable CI CA",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        cls.leaves = []
        for idx, days in enumerate((15, 22, 28, 31)):
            key = base / f"leaf-{idx}.key"
            csr = base / f"leaf-{idx}.csr"
            leaf = base / f"leaf-{idx}.pem"
            ext = base / f"leaf-{idx}.ext"
            openssl("req", "-newkey", "rsa:2048", "-nodes",
                    "-keyout", str(key), "-out", str(csr),
                    "-subj", "/CN=localhost")
            ext.write_text("subjectAltName=DNS:localhost\n"
                           "extendedKeyUsage=serverAuth\n"
                           "basicConstraints=critical,CA:FALSE\n"
                           "keyUsage=critical,digitalSignature,keyEncipherment\n")
            openssl("x509", "-req", "-in", str(csr),
                    "-CA", str(cls.ca), "-CAkey", str(ca_key), "-CAcreateserial",
                    "-out", str(leaf), "-days", str(days), "-extfile", str(ext))
            os.chmod(key, 0o600)
            cls.leaves.append((leaf, key))
        cls.ca_pin = der_digest(cls.ca)

    @classmethod
    def tearDownClass(cls):
        cls.material.cleanup()

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "tls"
        self.root.mkdir(mode=0o750)
        self.root.chmod(0o750)
        (self.root / "generations").mkdir(mode=0o750)
        (self.root / "generations").chmod(0o750)
        (self.root / "ca-public.pem").write_bytes(self.ca.read_bytes())
        (self.root / "ca-public.pem").chmod(0o640)
        self.paths = RotationPaths(self.root, owner_uid=os.getuid())
        self.gid = os.getgid()
        primary, primary_key = self.leaves[0]
        self.primary_name = stage(
            self.paths, leaf=primary, key=primary_key, gid=self.gid)
        _switch(self.paths, self.primary_name)
        (self.root / "pending").unlink()
        self.archive = self.root / "presigned-batch"
        self.archive.mkdir(mode=0o700)
        self.archive.chmod(0o700)
        self.enterContext(patch.object(batch, "APPROVED_CA_PIN", self.ca_pin))
        self.install_batch(2)
        self.due = dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=13)

    def install_batch(self, count):
        names = ("primary", "future-01", "future-02", "future-03")[:count]
        slots = []
        for name, (cert, key) in zip(names, self.leaves):
            start, end = dates(cert)
            slots.append({"slot": name, "der_sha256": der_digest(cert),
                          "not_before": start, "not_after": end})
            for src, extension in ((cert, ".pem"), (key, ".key")):
                dest = self.archive / (name + extension)
                shutil.copyfile(src, dest)
                dest.chmod(0o600)
        manifest = {
            "schema": "hermes-h346-presigned-batch-v1",
            "ca_der_sha256": self.ca_pin,
            "slots": slots,
        }
        (self.archive / "manifest.json").write_text(json.dumps(manifest))
        (self.archive / "manifest.json").chmod(0o600)
        self.enterContext(patch.object(batch, "EXPECTED_SLOTS", names))

    def run_batch(self, when=None, *, dry=False):
        return batch.process(
            self.paths, gid=self.gid, now=when or self.due, dry_run=dry,
            restart=lambda unit: True,
            probe=lambda **kwargs: True)

    def test_not_due_does_not_stage_or_restart(self):
        self.assertEqual(
            self.run_batch(dt.datetime.now(dt.timezone.utc)),
            "PRESIGNED_BATCH=NOT_DUE")
        self.assertFalse((self.root / "pending").exists())
        self.assertEqual(_active_name(self.paths, gid=self.gid), self.primary_name)

    def test_dry_run_does_not_change_approved_active_leaf(self):
        self.assertEqual(self.run_batch(dry=True),
                         "PRESIGNED_BATCH=WOULD_STAGE_future-01")
        self.assertFalse((self.root / "pending").exists())

    def test_due_stages_and_rotates_only_next_owner_signed_leaf(self):
        self.assertEqual(self.run_batch(), "ROTATION=PASS")
        future_cert, _ = self.leaves[1]
        expected = _generation_name(future_cert.read_bytes())
        self.assertEqual(_active_name(self.paths, gid=self.gid), expected)
        self.assertFalse((self.root / "pending").exists())
        self.assertFalse((self.root / ".rollback-target").exists())
        self.assertEqual(self.run_batch(), "PRESIGNED_BATCH=NOT_DUE")

    def test_expired_rollback_and_pending_are_preserved_for_owner_review(self):
        self.install_batch(3)
        pending = stage(self.paths, leaf=self.leaves[1][0], key=self.leaves[1][1],
                        gid=self.gid)
        _publish_transaction(self.paths, self.primary_name, gid=self.gid)
        later = self.due + dt.timedelta(days=11)
        for dry in (True, False):
            with self.subTest(dry=dry), self.assertRaisesRegex(
                    RotationError, "ROLLBACK_TARGET_INVALID_OWNER_REVIEW_REQUIRED"):
                batch.process(self.paths, now=later, gid=self.gid, dry_run=dry,
                              restart=lambda _: self.fail("unexpected pilot restart"),
                              probe=lambda **kw: self.fail("unexpected probe"))
            self.assertEqual(_active_name(self.paths, gid=self.gid), self.primary_name)
            self.assertEqual(_pending_name(self.paths, gid=self.gid), pending)
            self.assertEqual((self.root / ".rollback-target").read_text(), self.primary_name)
            self.assertEqual(set(self.paths.generations.iterdir()),
                             {self.paths.generations / name for name in (self.primary_name, pending)})

    def test_expired_rollback_never_replaces_newer_active_leaf(self):
        self.assertEqual(self.run_batch(), "ROTATION=PASS")
        _publish_transaction(self.paths, self.primary_name, gid=self.gid)
        now = self.due + dt.timedelta(days=4)
        with self.assertRaisesRegex(RotationError, "ROLLBACK_TARGET_INVALID"):
            self.run_batch(now)
        self.assertEqual(_active_name(self.paths, gid=self.gid),
                         _generation_name(self.leaves[1][0].read_bytes()))
        self.assertEqual((self.root / ".rollback-target").read_text(), self.primary_name)

    def test_valid_recovery_is_pinned_and_quarantines_pending(self):
        pending = stage(self.paths, leaf=self.leaves[1][0], key=self.leaves[1][1],
                        gid=self.gid)
        _publish_transaction(self.paths, self.primary_name, gid=self.gid)
        _switch(self.paths, pending)
        mf = self.archive / "manifest.json"
        original = mf.read_text()
        tampered = json.loads(original)
        tampered["slots"][0]["der_sha256"] = "0" * 64
        mf.write_text(json.dumps(tampered))
        with self.assertRaisesRegex(batch.BatchError, "ROLLBACK_LEAF_NOT_IN_APPROVED_BATCH"):
            self.run_batch()
        self.assertEqual(_active_name(self.paths, gid=self.gid), pending)
        mf.write_text(original)
        self.assertEqual(self.run_batch(dry=True), "PRESIGNED_BATCH=RECOVERY_REQUIRED")
        self.assertEqual(_active_name(self.paths, gid=self.gid), pending)
        self.assertEqual(self.run_batch(), "ROTATION=RECOVERED")
        self.assertEqual(_active_name(self.paths, gid=self.gid), self.primary_name)
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))
        with self.assertRaisesRegex(batch.BatchError, "FAILED_CANDIDATE_REQUIRES_OWNER_REVIEW"):
            self.run_batch()

    def test_check_does_not_recommend_mismatched_archive_or_staged_key(self):
        key = self.archive / "future-01.key"
        key.write_bytes(self.leaves[0][1].read_bytes())
        with self.assertRaisesRegex(batch.PreflightError, "LEAF_PRIVATE_KEY_MISMATCH"):
            self.run_batch(dry=True)
        key.write_bytes(self.leaves[1][1].read_bytes())
        pending = stage(self.paths, leaf=self.leaves[1][0], key=key, gid=self.gid)
        key.write_bytes(self.leaves[0][1].read_bytes())
        with self.assertRaisesRegex(batch.PreflightError, "LEAF_PRIVATE_KEY_MISMATCH"):
            self.run_batch()
        key.write_bytes(self.leaves[1][1].read_bytes())
        (self.paths.generations / pending / "key.pem").write_bytes(self.leaves[0][1].read_bytes())
        with self.assertRaisesRegex(batch.PreflightError, "LEAF_PRIVATE_KEY_MISMATCH"):
            self.run_batch(dry=True)
        self.assertEqual(_active_name(self.paths, gid=self.gid), self.primary_name)

    def test_dangling_generation_is_not_a_free_slot(self):
        target = self.paths.generations / _generation_name(self.leaves[1][0].read_bytes())
        target.symlink_to("missing")
        for dry in (True, False):
            with self.subTest(dry=dry), self.assertRaisesRegex(
                    batch.BatchError, "FAILED_CANDIDATE_REQUIRES_OWNER_REVIEW"):
                self.run_batch(dry=dry)
        self.assertTrue(target.is_symlink())
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))

    def test_expired_slot_is_not_silently_skipped_even_when_future_02_is_valid(self):
        self.install_batch(3)
        later = self.due + dt.timedelta(days=11)
        batch.check(self.paths.ca, *self.leaves[2], now=later, min_valid_days=3)
        for dry in (True, False):
            with self.subTest(dry=dry), self.assertRaisesRegex(
                    batch.BatchError, "NEXT_SLOT_OUTSIDE_WINDOW"):
                self.run_batch(later, dry=dry)
        self.assertIsNone(_pending_name(self.paths, gid=self.gid))
        self.assertEqual(_active_name(self.paths, gid=self.gid), self.primary_name)

    def test_normal_second_rotation_promotes_future_02_once(self):
        self.install_batch(3)
        self.assertEqual(self.run_batch(), "ROTATION=PASS")
        later = self.due + dt.timedelta(days=7)
        self.assertEqual(self.run_batch(later, dry=True), "PRESIGNED_BATCH=WOULD_STAGE_future-02")
        restarts = []
        expected = self.paths.generations / _generation_name(self.leaves[2][0].read_bytes())
        for outcome in ("ROTATION=PASS", "PRESIGNED_BATCH=NOT_DUE"):
            result = batch.process(
                self.paths, gid=self.gid, now=later,
                restart=lambda unit: restarts.append(unit) or True,
                probe=lambda **kw: kw == {"ca": self.paths.ca, "leaf": expected / "cert.pem"})
            self.assertEqual(result, outcome)
        self.assertEqual(restarts, [SERVICE])
        self.assertEqual(self.paths.active.resolve(), expected)
        self.assertFalse((self.root / ".rollback-target").exists())

    def test_owner_verified_reserve_requires_explicit_restage_before_next_tick(self):
        self.install_batch(4)
        overlap = self.due + dt.timedelta(days=11)
        due = overlap + dt.timedelta(days=2)

        def prepare(idx):
            leaf, key = self.leaves[idx]
            return stage(self.paths, leaf=leaf, key=key, gid=self.gid, now=overlap)

        # Model the separately reviewed bootstrap of a working reserve.
        reserve = prepare(3)
        _switch(self.paths, reserve)
        (self.root / "pending").unlink()
        target = prepare(2)
        self.assertEqual(activate(
            self.paths, target, gid=self.gid, now=overlap, restart=lambda _: True,
            probe=lambda **kw: (self.root / ".rollback-target").read_text() == reserve
        ), "ROTATION=PASS")
        with self.assertRaisesRegex(batch.BatchError, "FAILED_CANDIDATE_REQUIRES_OWNER_REVIEW"):
            self.run_batch(due)
        self.assertEqual(prepare(3), reserve)
        self.assertEqual(self.run_batch(overlap), "PRESIGNED_BATCH=NOT_DUE")
        self.assertEqual(self.run_batch(due), "ROTATION=PASS")
        self.assertEqual(_active_name(self.paths, gid=self.gid), reserve)

    def test_tampered_manifest_pin_is_rejected(self):
        mf = self.archive / "manifest.json"
        doc = json.loads(mf.read_text())
        doc["ca_der_sha256"] = "f" * 64
        mf.write_text(json.dumps(doc))
        with self.assertRaisesRegex(batch.BatchError, "CA_PIN_MISMATCH"):
            self.run_batch(dry=True)

    def test_untrusted_manifest_symlink_is_rejected(self):
        mf = self.archive / "manifest.json"
        dst = self.archive / "saved.json"
        mf.rename(dst)
        mf.symlink_to(dst.name)
        with self.assertRaisesRegex(batch.BatchError, "BATCH_FILE_UNTRUSTED"):
            self.run_batch(dry=True)

    def test_untrusted_future_private_key_is_rejected(self):
        (self.archive / "future-01.key").chmod(0o644)
        with self.assertRaisesRegex(batch.BatchError, "BATCH_FILE_UNTRUSTED"):
            self.run_batch()

    def test_tampered_signed_leaf_rejected_before_stage(self):
        (self.archive / "future-01.pem").write_text("untrusted leaf")
        with self.assertRaises(batch.BatchError):
            self.run_batch()

    def test_quarantined_failed_generation_is_not_retried(self):
        leaf, key = self.leaves[1]
        name = stage(self.paths, leaf=leaf, key=key, gid=self.gid)
        (self.root / "pending").unlink()
        self.assertTrue((self.paths.generations / name).is_dir())
        with self.assertRaisesRegex(
                batch.BatchError, "FAILED_CANDIDATE_REQUIRES_OWNER_REVIEW"):
            self.run_batch()

    def test_exhausted_last_leaf_requires_new_owner_authorization(self):
        self.assertEqual(self.run_batch(), "ROTATION=PASS")
        near_future_expiry = (
            dt.datetime.now(dt.timezone.utc) + dt.timedelta(days=20))
        with self.assertRaisesRegex(
                batch.BatchError, "PRESIGNED_BATCH_EXHAUSTED_OWNER_RENEWAL_REQUIRED"):
            self.run_batch(near_future_expiry)


if __name__ == "__main__":
    unittest.main()
