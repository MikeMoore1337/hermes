"""Offline contract tests for the owner-approved, but NOT installed, Docker GC fix."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from scripts import h01_docker_gc_safe as gc
from scripts.h01_ops_agent_service import H01Denied


class H01GCProtectionTests(unittest.TestCase):
    def setUp(self):
        # The host UID/hostname are mocked; filesystem permissions are not.
        # Never inspect the real root-only policy during the offline suite.
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        policy = patch.object(gc.paired, "POLICY",
                              Path(directory.name).resolve() / "h454-rollback-gc.json")
        policy.start()
        self.addCleanup(policy.stop)
        active = patch.object(gc.paired, "ACTIVE_POLICY",
                              Path(directory.name).resolve() / "h33-wss-active.json")
        active.start()
        self.addCleanup(active.stop)
        host_guard = patch.object(gc.paired, "require_no_host_cutover_pending")
        host_guard.start()
        self.addCleanup(host_guard.stop)

    def test_unresolved_host_cutover_blocks_legacy_and_paired_before_image_or_pruning(self):
        root, hostname = self.host()
        with root, hostname, patch.object(gc.paired, "require_no_host_cutover_pending",
                                           side_effect=gc.paired.Blocked("HOST_CUTOVER_PENDING")), \
                patch.object(gc, "protected_identity") as pin, \
                patch.object(gc.paired, "load_policy") as policy, \
                patch.object(gc.subprocess, "run") as child:
            with self.assertRaisesRegex(gc.GCBlocked, "paired_gc_host_cutover_pending"):
                gc.run_gc(apply=True)
        pin.assert_not_called()
        policy.assert_not_called()
        child.assert_not_called()

    def test_active_pin_opt_in_never_uses_legacy_gc_without_paired_policy(self):
        root, hostname = self.host()
        with root, hostname, patch.object(gc, "safe_image", return_value="sha256:" + "a" * 64), \
                patch.object(gc.paired, "active_pins_path", return_value=Path("/synthetic/active/pins.json")), \
                patch.object(gc.subprocess, "run") as child:
            with self.assertRaisesRegex(gc.GCBlocked, "paired_policy_required_for_active_pins"):
                gc.run_gc(apply=True)
            child.assert_not_called()

    def test_unreadable_policy_never_falls_back_to_legacy_gc(self):
        root, hostname = self.host()
        policy = Mock()
        policy.lstat.side_effect = PermissionError("fixture policy unreadable")
        with root, hostname, patch.object(gc, "safe_image", return_value="sha256:" + "a" * 64), \
                patch.object(gc.paired, "POLICY", policy), \
                patch.object(gc.paired, "private_json") as read, \
                patch.object(gc.subprocess, "run") as child:
            with self.assertRaisesRegex(gc.GCBlocked, "^paired_gc_policy_unreadable$"):
                gc.run_gc(apply=True)
        read.assert_not_called()
        child.assert_not_called()

    def host(self):
        return (
            patch.object(gc.os, "geteuid", return_value=0),
            patch.object(gc.socket, "gethostname", return_value=gc.TARGET_HOST),
        )

    def test_default_dry_run_never_invokes_gc(self):
        root, hostname = self.host()
        with root, hostname, patch.object(gc, "safe_image", return_value="sha256:" + "a" * 64) as check, \
                patch.object(gc.subprocess, "run") as child:
            self.assertEqual(gc.run_gc(), {
                "status": "DRY_RUN", "pin": "VERIFIED", "mutated": False,
            })
        check.assert_called_once()
        child.assert_not_called()

    def test_wrong_host_denied_even_for_dry_run(self):
        with patch.object(gc.socket, "gethostname", return_value="other-vps"), \
                patch.object(gc.os, "geteuid", return_value=0), \
                patch.object(gc, "safe_image") as check, \
                patch.object(gc.subprocess, "run") as child:
            with self.assertRaisesRegex(gc.GCBlocked, "wrong_host_or_privilege"):
                gc.run_gc(apply=True)
        check.assert_not_called()
        child.assert_not_called()

    def test_missing_or_invalid_pinned_image_blocks_all_pruning(self):
        root, hostname = self.host()
        with root, hostname, patch.object(gc, "safe_image",
                side_effect=H01Denied("patched_image_not_verified")), \
                patch.object(gc, "verify_archived_pin", side_effect=gc.GCBlocked("h01_image_pin_not_verified")), \
                patch.object(gc.subprocess, "run") as child:
            with self.assertRaisesRegex(gc.GCBlocked, "h01_image_pin_not_verified"):
                gc.run_gc(apply=True)
        child.assert_not_called()

    def test_gc_preserves_bounded_policy_image_label(self):
        root, hostname = self.host()
        image = "sha256:" + "a" * 64
        with root, hostname, patch.object(gc, "safe_image", return_value=image) as check, \
                patch.object(gc.subprocess, "run", return_value=Mock(returncode=0)) as child:
            result = gc.run_gc(apply=True)
        self.assertEqual(result["status"], "GC_PASS")
        self.assertEqual(check.call_count, 2)
        self.assertEqual(child.call_count, 3)
        self.assertEqual(child.call_args_list[-1].args[0], gc.GC_JOBS[-1][1])
        self.assertEqual(gc.GC_JOBS[-1][1], (
            "docker", "image", "prune", "-af", "--filter", "until=168h",
            "--filter", "label!=hermes.native.tool.policy=bounded-v0222",
        ))
        # No unfenced image-prune command is permitted.
        for name, args in gc.GC_JOBS:
            if args[:3] == ("docker", "image", "prune"):
                self.assertIn(gc.PROTECTED_POLICY_LABEL, args)

    def test_failed_prior_stage_never_runs_image_prune(self):
        root, hostname = self.host()
        with root, hostname, patch.object(gc, "safe_image", return_value="sha256:" + "a" * 64), \
                patch.object(gc.subprocess, "run", side_effect=[
                    Mock(returncode=0), Mock(returncode=1),
                ]) as child:
            with self.assertRaisesRegex(gc.GCBlocked, "builder_failed"):
                gc.run_gc(apply=True)
        self.assertEqual(child.call_count, 2)

    def test_after_gc_image_must_still_match_exact_digest(self):
        root, hostname = self.host()
        with root, hostname, patch.object(gc, "safe_image", side_effect=[
                    "sha256:" + "a" * 64, "sha256:" + "b" * 64,
                ]), patch.object(gc.subprocess, "run", return_value=Mock(returncode=0)):
            with self.assertRaisesRegex(gc.GCBlocked, "h01_image_changed_after_gc"):
                gc.run_gc(apply=True)

    def test_installable_wrapper_routes_only_through_guarded_module(self):
        path = Path(__file__).resolve().parents[1] / "deploy/hermes-docker-gc.sh"
        wrapper = path.read_text(encoding="utf-8")
        self.assertIn("set -euo pipefail", wrapper)
        self.assertIn("cd /opt/hermes-agent-owner", wrapper)
        self.assertIn("scripts.h01_docker_gc_safe --apply", wrapper)
        self.assertNotIn("docker image prune", wrapper)
        self.assertNotIn("docker system prune", wrapper)


    def test_explicit_verified_archive_allows_same_existing_gc_policy(self):
        root, hostname = self.host()
        image = "sha256:" + "a" * 64
        with root, hostname, patch.object(gc, "safe_image",
                side_effect=H01Denied("patched_image_not_verified")), \
                patch.object(gc, "verify_archived_pin", return_value=image) as archive, \
                patch.object(gc.subprocess, "run", return_value=Mock(returncode=0)) as child:
            self.assertEqual(gc.run_gc(), {"status": "DRY_RUN",
                             "pin": "ARCHIVED_VERIFIED", "mutated": False})
            child.assert_not_called()
            self.assertEqual(gc.run_gc(apply=True), {"status": "GC_PASS",
                             "pin": "ARCHIVED_VERIFIED", "mutated": True})
        self.assertEqual(archive.call_count, 3)
        self.assertEqual([call.args[0] for call in child.call_args_list],
                         [args for _, args in gc.GC_JOBS])

    def test_invalid_installed_pin_never_falls_back_to_archive(self):
        root, hostname = self.host()
        with root, hostname, patch.object(gc, "safe_image", side_effect=H01Denied("image_pin_invalid")), \
                patch.object(gc, "verify_archived_pin") as archive, \
                patch.object(gc.subprocess, "run") as child:
            with self.assertRaisesRegex(gc.GCBlocked, "h01_image_pin_not_verified"):
                gc.run_gc(apply=True)
        archive.assert_not_called()
        child.assert_not_called()

    def test_archive_corruption_after_gc_is_not_success(self):
        root, hostname = self.host()
        with root, hostname, patch.object(gc, "safe_image",
                side_effect=H01Denied("patched_image_not_verified")), \
                patch.object(gc, "verify_archived_pin", side_effect=[
                    "sha256:" + "a" * 64, gc.GCBlocked("h01_archive_hash_mismatch")]), \
                patch.object(gc.subprocess, "run", return_value=Mock(returncode=0)):
            with self.assertRaisesRegex(gc.GCBlocked, "h01_image_missing_after_gc"):
                gc.run_gc(apply=True)


class ArchiveReceiptTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.uid = os.getuid()
        self.image = "sha256:" + "a" * 64
        self.archive = self.root / "candidate.tar.zst"
        self.pin = self.root / "h01-image.env"
        self.receipt = self.root / "h01-gc-archive.json"
        self.archive.write_bytes(b"synthetic archive bytes; not an actual OCI archive")
        self.pin.write_text("HERMES_AGENT_RUNTIME_IMAGE=" + self.image + "\n")
        self.data = {"schema": 1, "image_id": self.image,
                     "archive_path": str(self.archive),
                     "sha256": hashlib.sha256(self.archive.read_bytes()).hexdigest()}
        self.write_receipt()
        for path in (self.archive, self.pin):
            path.chmod(0o600)

    def write_receipt(self):
        self.receipt.write_text(json.dumps(self.data))
        self.receipt.chmod(0o600)

    def verify(self, inventory=None, service="inactive"):
        responses = [inventory or "", service, inventory or ""]
        with patch.object(gc, "checked_output", side_effect=responses):
            return gc.verify_archived_pin(receipt=self.receipt, pin=self.pin,
                                          root=self.root, uid=self.uid)

    def test_intact_private_archive_and_exact_absent_pin(self):
        self.assertEqual(self.verify(), self.image)

    def test_missing_receipt_fails_closed(self):
        self.receipt.unlink()
        with self.assertRaisesRegex(gc.GCBlocked, "h01_image_pin_not_verified"):
            self.verify()

    def test_corrupt_archive_fails_closed(self):
        self.archive.write_bytes(b"corrupted")
        with self.assertRaisesRegex(gc.GCBlocked, "h01_archive_hash_mismatch"):
            self.verify()

    def test_different_pin_and_public_receipt_fail_closed(self):
        self.data["image_id"] = "sha256:" + "b" * 64
        self.write_receipt()
        with self.assertRaisesRegex(gc.GCBlocked, "h01_archive_receipt_invalid"):
            self.verify()
        self.data["image_id"] = self.image
        self.write_receipt()
        self.receipt.chmod(0o644)
        with self.assertRaisesRegex(gc.GCBlocked, "h01_archive_private_file_required"):
            self.verify()

    def test_symlink_archive_is_refused(self):
        target = self.root / "actual.tar.zst"
        self.archive.rename(target)
        self.archive.symlink_to(target)
        with self.assertRaisesRegex(gc.GCBlocked, "h01_archive_path_refused"):
            self.verify()

    def test_present_but_unverified_image_is_refused(self):
        with self.assertRaisesRegex(gc.GCBlocked, "h01_archive_image_still_present"):
            self.verify(inventory=self.image)

    def test_active_service_is_refused(self):
        with self.assertRaisesRegex(gc.GCBlocked, "h01_archive_service_not_idle"):
            self.verify(service="active")

    def test_failed_inventory_is_not_proof_of_absence(self):
        with patch.object(gc, "checked_output", side_effect=gc.GCBlocked(
                "h01_archive_runtime_inventory_failed")):
            with self.assertRaisesRegex(gc.GCBlocked, "h01_archive_runtime_inventory_failed"):
                gc.verify_archived_pin(receipt=self.receipt, pin=self.pin,
                                       root=self.root, uid=self.uid)


if __name__ == "__main__":
    unittest.main()
