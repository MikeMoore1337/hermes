"""Synthetic release receipts and source parity; no GitHub or production access."""
from __future__ import annotations

import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from scripts import h33_wss_release as release
from scripts.h33_wss_transaction import Hold


@unittest.skipUnless(os.name == "posix" and os.geteuid() == 0, "root-only file contract")
class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="h33-release-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "owner"
        self.root.mkdir(mode=0o755)
        (self.root / "scripts").mkdir(mode=0o755)
        (self.root / "releases").mkdir(mode=0o755)
        self.sha = "a" * 40
        self.snapshot = self.root / "releases" / ("main-" + self.sha)
        self.snapshot.mkdir(mode=0o755)
        (self.snapshot / "scripts").mkdir(mode=0o755)
        self.state = Path(self.tmp.name) / "last-success.sha"
        self.state.write_text(self.sha + "\n", encoding="ascii")
        self.state.chmod(0o600)
        self.receipt = self.snapshot / ".deployment-receipt.txt"
        self.receipt.write_text("SHA=" + self.sha + "\n", encoding="ascii")
        self.receipt.chmod(0o400)
        for directory in (self.root, self.snapshot):
            path = directory / "scripts" / "example.py"
            path.write_bytes(b"synthetic source\n")
            path.chmod(0o644)
        self.required = mock.patch.object(release, "REQUIRED", ("scripts/example.py",))
        self.required.start(); self.addCleanup(self.required.stop)

    def verify(self):
        release.verify(self.sha, root=self.root, state=self.state, include_loaded=False)

    def test_exact_receipt_and_source_pass(self):
        self.verify()

    def test_source_drift_and_stale_installed_sha_fail(self):
        (self.root / "scripts" / "example.py").write_bytes(b"changed\n")
        with self.assertRaisesRegex(Hold, "RELEASE_SOURCE_DRIFT"):
            self.verify()
        (self.root / "scripts" / "example.py").write_bytes(b"synthetic source\n")
        self.state.write_text("b" * 40 + "\n", encoding="ascii")
        with self.assertRaisesRegex(Hold, "INSTALLED_RELEASE_CHANGED"):
            self.verify()

    def test_duplicate_receipt_and_symlink_are_refused(self):
        self.receipt.chmod(0o600)
        self.receipt.write_text("SHA=" + self.sha + "\nSHA=" + self.sha + "\n", encoding="ascii")
        with self.assertRaisesRegex(Hold, "DEPLOYMENT_RECEIPT_INVALID"):
            self.verify()
        self.receipt.write_text("SHA=" + self.sha + "\n", encoding="ascii")
        target = self.root / "scripts" / "example.py"
        target.unlink()
        target.symlink_to(self.snapshot / "scripts" / "example.py")
        with self.assertRaisesRegex(Hold, "RELEASE_PATH_UNSAFE"):
            self.verify()


if __name__ == "__main__":
    unittest.main()
