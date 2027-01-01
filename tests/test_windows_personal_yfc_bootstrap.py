import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from device_fabric import windows_personal_commander_bundle as bundle
from scripts import h454_windows_personal_yfc_bootstrap as bootstrap


class BootstrapTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="h454-bootstrap-")
        self.addCleanup(self.temp.cleanup)
        root = Path(self.temp.name).resolve()
        self.base = root / bootstrap.APP_NAME
        self.release = self.base / "release"
        private = self.base / "worker-private"
        verifier = self.release / "code" / "device_fabric" / "windows_personal_commander_bundle.py"
        verifier.parent.mkdir(parents=True)
        shutil.copyfile(bundle.__file__, verifier)
        entry = self.release / "code" / "scripts" / "h454_windows_personal_yfc_entry.py"
        entry.parent.mkdir(parents=True)
        entry.write_text("raise SystemExit(17)\n", encoding="ascii")
        private.mkdir(parents=True)
        self.private = private
        self.failure = private / "worker-last-failure.json"
        self.retry = private / "worker-last-retry.json"
        manifest = bundle.manifest(self.release)
        (private / "release-manifest.json").write_bytes(manifest)
        self.digests = [hashlib.sha256(manifest).hexdigest(), hashlib.sha256(verifier.read_bytes()).hexdigest()]
        self.env = patch.dict(os.environ, {"LOCALAPPDATA": str(root)})
        self.env.start()
        self.addCleanup(self.env.stop)

    def call(self, digests):
        with patch.object(sys, "path", list(sys.path)), patch.object(sys, "argv", list(sys.argv)):
            return bootstrap.main(digests)

    def test_pinned_release_runs_only_after_verification(self):
        self.assertEqual(self.call(self.digests), 17)

    def test_isolated_interpreter_runs_pinned_release(self):
        kwargs = {"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}
        result = subprocess.run([sys.executable, "-I", "-B", bootstrap.__file__, *self.digests],
                                capture_output=True, timeout=30, **kwargs)
        self.assertEqual(result.returncode, 17, result.stderr.decode(errors="replace"))

    def test_changed_entry_cannot_run(self):
        entry = self.release / "code" / "scripts" / "h454_windows_personal_yfc_entry.py"
        entry.write_text("raise SystemExit(99)\n", encoding="ascii")
        self.assertEqual(self.call(self.digests), 2)
        self.assertEqual(json.loads(self.failure.read_bytes())["stage"], "bundle")

    def test_wrong_manifest_or_verifier_pin_is_denied(self):
        for index in (0, 1):
            digests = self.digests.copy()
            digests[index] = "0" * 64
            self.assertEqual(self.call(digests), 2)
            self.assertEqual(json.loads(self.failure.read_bytes())["stage"], ("manifest", "verifier")[index])

    def test_hardlinked_manifest_is_denied(self):
        manifest = self.base / "worker-private" / "release-manifest.json"
        os.link(manifest, manifest.with_name("alias"))
        self.assertEqual(self.call(self.digests), 2)

    def test_isolated_pinned_entry_records_only_bounded_local_stage_and_retry(self):
        entry = self.release / "code" / "scripts" / "h454_windows_personal_yfc_entry.py"
        entry.write_text('_h454_checkpoint("dispatcher_exited", 2)\n'
                         '_h454_checkpoint("grant")\n'
                         'raise ValueError("private-bearer-and-path")\n', encoding="ascii")
        manifest = bundle.manifest(self.release)
        (self.private / "release-manifest.json").write_bytes(manifest)
        self.digests[0] = hashlib.sha256(manifest).hexdigest()
        result = subprocess.run([sys.executable, "-I", "-B", bootstrap.__file__, *self.digests],
                                capture_output=True, timeout=30)
        self.assertEqual((result.returncode, result.stdout, result.stderr), (2, b"", b""))
        for path, stage, attempt, code in ((self.failure, "grant", 0, 2),
                                           (self.retry, "dispatcher_exited", 2, None)):
            data = path.read_bytes()
            self.assertLess(len(data), 256)
            self.assertNotIn(b"private-bearer", data)
            self.assertNotIn(str(self.base).encode(), data)
            event = json.loads(data)
            self.assertRegex(event.pop("at"), r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\+00:00$")
            self.assertEqual(event, {"schema": "h454-personal-event-v1", "stage": stage,
                                     "exit_code": code, "retry": attempt})

    def test_untrusted_labels_and_diagnostic_write_errors_cannot_change_result(self):
        def fake_entry(*args, init_globals, **kwargs):
            init_globals["_h454_checkpoint"]("sensitive path and token")
            raise SystemExit(2)
        with patch.object(bootstrap.runpy, "run_path", side_effect=fake_entry):
            self.assertEqual(self.call(self.digests), 2)
            original = self.failure.read_bytes()
            self.assertEqual(json.loads(original)["stage"], "unknown")
            self.assertNotIn(b"sensitive", original)
            with patch.object(bootstrap.os, "replace", side_effect=OSError("private")):
                self.assertEqual(self.call(self.digests), 2)
            self.assertEqual(self.failure.read_bytes(), original)
            self.assertEqual(list(self.private.glob(".worker-event-*")), [])

    def test_existing_linked_diagnostic_is_left_alone(self):
        other = self.base / "protected"
        other.write_bytes(b"untouched")
        os.link(other, self.failure)
        self.assertEqual(self.call(["0" * 64, self.digests[1]]), 2)
        self.assertEqual(self.failure.read_bytes(), b"untouched")
        self.assertEqual(other.read_bytes(), b"untouched")

    def test_exit_21_writes_a_separate_bounded_stage_and_keeps_history(self):
        isolated = self.private / "worker-last-isolation.json"
        self.failure.write_bytes(b"earlier failure")
        self.retry.write_bytes(b"earlier retry")
        for stage in (*sorted(bootstrap.ISOLATION_STAGES), "session", "private-name", None):
            def fake_entry(*args, init_globals, **kwargs):
                init_globals["_h454_checkpoint"](stage)
                raise SystemExit(21)
            with self.subTest(stage=stage), patch.object(bootstrap.runpy, "run_path", side_effect=fake_entry):
                self.assertEqual(self.call(self.digests), 21)
                data = isolated.read_bytes()
                self.assertLess(len(data), 256)
                event = json.loads(data)
                self.assertIn("at", event)
                event.pop("at")
                self.assertEqual(event, {"schema": "h454-personal-event-v1", "exit_code": 21, "retry": 0,
                                         "stage": stage if stage in bootstrap.ISOLATION_STAGES else "unknown"})
                self.assertNotIn(b"private-name", data)
        self.assertEqual(self.failure.read_bytes(), b"earlier failure")
        self.assertEqual(self.retry.read_bytes(), b"earlier retry")

    def test_failed_or_unsafe_isolation_receipt_never_changes_exit_21(self):
        isolated = self.private / "worker-last-isolation.json"
        with patch.object(bootstrap.runpy, "run_path", side_effect=SystemExit(21)):
            with patch.object(bootstrap.os, "replace", side_effect=OSError("private")):
                self.assertEqual(self.call(self.digests), 21)
            self.assertFalse(isolated.exists())
            self.assertEqual(list(self.private.glob(".worker-event-*")), [])
            other = self.base / "protected"
            other.write_bytes(b"preserved")
            os.link(other, isolated)
            self.assertEqual(self.call(self.digests), 21)
            self.assertTrue(os.path.samefile(other, isolated))
            self.assertEqual(other.read_bytes(), b"preserved")

    def test_reparse_directory_cannot_receive_diagnostics(self):
        moved = self.base / "moved"
        self.private.rename(moved)
        if os.name == "nt":
            # Junctions require no symlink privilege on Windows.
            import _winapi
            _winapi.CreateJunction(str(moved), str(self.private))
        else:
            self.private.symlink_to(moved, target_is_directory=True)
        self.assertEqual(self.call(["0" * 64, self.digests[1]]), 2)
        self.assertEqual([p.name for p in moved.iterdir()], ["release-manifest.json"])
