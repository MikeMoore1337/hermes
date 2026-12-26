"""Exercise the owner-only installer against disposable paths, never host paths."""
import hashlib
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


@unittest.skipUnless(os.name == "posix" and shutil.which("bash") and shutil.which("sha256sum"),
                     "Linux shell required")
class HandlerTransition(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.target = self.root / "installed"
        self.history = self.root / "versions"
        self.history.mkdir(mode=0o700)
        self.script = self.root / "provision.sh"
        source = (Path(__file__).resolve().parents[1] / "deploy/provision-main-deploy.sh").read_text()
        # Substitute paths and owner identity only in this test copy.
        for old, new in (
            ("target=/usr/local/sbin/hermes-main-deploy", 'target="$script_dir/installed"'),
            ("history=/usr/local/lib/hermes-main-deploy-versions", 'history="$script_dir/versions"'),
            ('"$EUID" -eq 0', '"$EUID" -eq "$(id -u)"'),
            ('%u "$target")" == 0', '%u "$target")" == "$EUID"'),
            ('%u "$history")" == 0', '%u "$history")" == "$EUID"'),
            ("'0:0:700:1'", f"'{os.getuid()}:{os.getgid()}:700:1'"),
            (" -o root -g root ", " "),
        ):
            self.assertIn(old, source)
            source = source.replace(old, new)
        self.script.write_text(source)
        self.old = b"#!/bin/bash\nexit 1\n"
        self.new = b"#!/bin/bash\nexit 2\n"
        self.target.write_bytes(self.old)
        self.target.chmod(0o750)
        (self.root / "hermes-main-deploy.sh").write_bytes(self.new)
        self.before = hashlib.sha256(self.old).hexdigest()
        self.after = hashlib.sha256(self.new).hexdigest()
        self.other = self.root / "installed.incoming.unrelated"
        self.other.write_bytes(b"keep")

    def invoke(self, *args, success=True):
        proc = subprocess.run(["bash", str(self.script), *args], cwd=self.root,
                              capture_output=True, timeout=10)
        self.assertEqual(proc.returncode == 0, success, proc.stderr)
        self.assertEqual(list(self.root.glob("installed.incoming.*")), [self.other])
        self.assertEqual(self.other.read_bytes(), b"keep")
        self.assertFalse(list(self.root.glob("installed.restore.*")))

    def test_digest_refusal_leaves_no_candidate(self):
        self.invoke("--install-handler", self.before, success=False)
        self.assertEqual(self.target.read_bytes(), self.old)
        self.assertFalse(list(self.history.iterdir()))

    def test_backup_corruption_blocks_replacement(self):
        (self.history / self.before).write_bytes(b"corrupt")
        (self.history / self.before).chmod(0o700)
        self.invoke("--install-handler", self.after, success=False)
        self.assertEqual(self.target.read_bytes(), self.old)

    def test_install_repeat_refuse_wrong_current_and_rollback(self):
        self.invoke("--install-handler", self.after)
        self.assertEqual(self.target.read_bytes(), self.new)
        self.assertEqual((self.history / self.before).read_bytes(), self.old)
        self.assertEqual(self.target.stat().st_mode & 0o777, 0o750)
        self.assertEqual((self.history / self.before).stat().st_mode & 0o777, 0o700)
        inode = self.target.stat().st_ino
        self.invoke("--install-handler", self.after)
        self.assertEqual(self.target.stat().st_ino, inode)
        self.invoke("--rollback-handler", self.before, self.before, success=False)
        self.assertEqual(self.target.read_bytes(), self.new)
        self.invoke("--rollback-handler", self.after, self.before)
        self.assertEqual(self.target.read_bytes(), self.old)

    def test_unsafe_history_refused_before_replacement(self):
        backup = self.history / self.before
        original = self.root / "original"
        original.write_bytes(self.old)
        original.chmod(0o700)
        for kind in ("symlink", "dangling", "hardlink", "permissions"):
            with self.subTest(kind=kind):
                if kind == "permissions":
                    backup.write_bytes(self.old)
                    backup.chmod(0o644)
                elif kind == "hardlink":
                    os.link(original, backup)
                else:
                    backup.symlink_to(original if kind == "symlink" else self.root / "missing")
                self.invoke("--install-handler", self.after, success=False)
                self.assertEqual(self.target.read_bytes(), self.old)
                self.assertFalse((self.root / "missing").exists())
                backup.unlink()

    def test_unsafe_rollback_permissions(self):
        self.invoke("--install-handler", self.after)
        (self.history / self.before).chmod(0o644)
        self.invoke("--rollback-handler", self.after, self.before, success=False)
        self.assertEqual(self.target.read_bytes(), self.new)
