"""Synthetic operator approval-fingerprint tests; no host calls are made."""
from __future__ import annotations

from dataclasses import asdict
import unittest
from unittest import mock

from scripts import h33_wss_operator as operator
from scripts.h33_wss_transaction import Baseline, Hold, Record


SHA = "a" * 40
BASE = Baseline("1" * 64, "2" * 64, "3" * 64, "4" * 64, "5" * 64, "6" * 64, 9)
RECORD = Record(BASE, "INSTALLING_PINS", "7" * 64)
RESERVE = 1024 * 1024 * 1024
STORAGE = {"required_free_bytes": RESERVE, "targets": {
    "pins": {"device": 1, "inode": 2, "available_bytes": RESERVE + 100},
    "config": {"device": 1, "inode": 3, "available_bytes": RESERVE + 100},
    "docker": {"device": 1, "inode": 4, "available_bytes": RESERVE + 100},
}}


class OperatorTests(unittest.TestCase):
    def test_plan_is_read_only_and_includes_exact_baseline_fingerprint(self):
        with mock.patch.object(operator, "_read_only_plan", return_value=(BASE, STORAGE)), \
             mock.patch.object(operator.transaction, "cutover") as mutate:
            output = operator.run(["plan", "--release-sha", SHA, "--required-free-bytes", str(RESERVE)])
        self.assertEqual(output["status"], "READ_ONLY_PLAN")
        self.assertEqual(output["plan_sha256"], operator.fingerprint(
            "H33_WSS_PLAN_V2", SHA, operator._plan_payload(BASE, STORAGE)))
        self.assertFalse(output["reserve_adequacy_proven"])
        mutate.assert_not_called()

    def test_cutover_requires_execute_and_fresh_exact_plan(self):
        digest = operator.fingerprint("H33_WSS_PLAN_V2", SHA, operator._plan_payload(BASE, STORAGE))
        args = ["--required-free-bytes", str(RESERVE)]
        with mock.patch.object(operator, "_read_only_plan", return_value=(BASE, STORAGE)), \
             mock.patch.object(operator.transaction, "cutover", return_value=Record(BASE, "COMPLETE", "7" * 64)) as cutover:
            with self.assertRaisesRegex(Hold, "EXPLICIT_EXECUTE_REQUIRED"):
                operator.run(["cutover", "--release-sha", SHA, "--plan-hash", digest, *args])
            with self.assertRaisesRegex(Hold, "PLAN_CHANGED"):
                operator.run(["cutover", "--release-sha", SHA, "--plan-hash", "0" * 64, *args, "--execute"])
            cutover.assert_not_called()
            output = operator.run(["cutover", "--release-sha", SHA, "--plan-hash", digest, *args, "--execute"])
        self.assertEqual(output["status"], "WSS_SWITCHED_GC_STILL_BLOCKED")
        self.assertEqual(cutover.call_args.args[1], BASE)

    def test_plan_requires_reserve_and_recovery_does_not_depend_on_it(self):
        with mock.patch.object(operator, "_read_only_plan") as read:
            for value in (None, "0", "-1"):
                args = ["plan", "--release-sha", SHA]
                if value is not None:
                    args += ["--required-free-bytes", value]
                with self.subTest(value=value), self.assertRaisesRegex(Hold, "STORAGE_RESERVE_REQUIRED"):
                    operator.run(args)
        read.assert_not_called()
        with self.assertRaisesRegex(Hold, "RECOVERY_STORAGE_ARGUMENT_REFUSED"):
            operator.run(["recover", "--release-sha", SHA, "--required-free-bytes", str(RESERVE), "--execute"])

    def test_plan_hash_binds_reserve_and_inode_but_not_free_space_sample(self):
        import copy
        initial = operator._plan_payload(BASE, STORAGE)
        changed = copy.deepcopy(STORAGE)
        changed["targets"]["pins"]["available_bytes"] += 1
        self.assertEqual(initial, operator._plan_payload(BASE, changed))
        changed["targets"]["pins"]["inode"] += 1
        self.assertNotEqual(initial, operator._plan_payload(BASE, changed))
        changed = copy.deepcopy(STORAGE)
        changed["required_free_bytes"] += 1
        self.assertNotEqual(initial, operator._plan_payload(BASE, changed))

    def test_recovery_requires_reviewed_exact_record(self):
        digest = operator.fingerprint("H33_WSS_RECORD_V1", SHA, asdict(RECORD))
        adapter = mock.Mock()
        adapter.read_record.return_value = RECORD
        with mock.patch.object(operator.release, "verify"), \
             mock.patch.object(operator.host, "HostBackend", return_value=adapter), \
             mock.patch.object(operator.transaction, "recover", return_value=Record(BASE, "RECOVERED", "7" * 64)) as recover:
            with self.assertRaisesRegex(Hold, "FRESH_RECORD_REQUIRED"):
                operator.run(["recover", "--release-sha", SHA, "--record-hash", "0" * 64, "--execute"])
            with self.assertRaisesRegex(Hold, "ROLLBACK_REQUIRES_COMPLETE"):
                operator.run(["rollback", "--release-sha", SHA, "--record-hash", digest, "--execute"])
            recover.assert_not_called()
            output = operator.run(["recover", "--release-sha", SHA, "--record-hash", digest, "--execute"])
        self.assertEqual(output["status"], "ORIGINAL_WSS_RESTORED_GC_STILL_BLOCKED")
        self.assertEqual(recover.call_args.args, (adapter, RECORD))


if __name__ == "__main__":
    unittest.main()
