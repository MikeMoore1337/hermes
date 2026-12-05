"""Bounded disk-reserve admission; synthetic facts only, no Docker or host writes."""
from __future__ import annotations

import copy
import unittest
from unittest import mock

from scripts import h33_wss_host as host
from scripts.h33_wss_transaction import Baseline, Hold, Record


class StorageAdmissionTests(unittest.TestCase):
    def setUp(self):
        self.reserve = 1024 * 1024 * 1024  # Synthetic reviewed threshold, not a production recommendation.
        self.measurements = {
            host.gc.PIN_ROOT: {"device": 1, "inode": 11, "available_bytes": self.reserve + 10},
            host.gc.ACTIVE_POLICY.parent: {"device": 1, "inode": 12, "available_bytes": self.reserve + 10},
            host.DOCKER_ROOT: {"device": 1, "inode": 13, "available_bytes": self.reserve + 10},
        }

    def observe(self, reserve=None, expected=None):
        with mock.patch.object(host.gc, "docker", return_value=str(host.DOCKER_ROOT)), \
                mock.patch.object(host, "_storage_target", side_effect=lambda path: copy.deepcopy(self.measurements[path])):
            return host.storage_observation(self.reserve if reserve is None else reserve, expected_devices=expected)

    def test_explicit_reserve_and_all_targets_are_checked(self):
        observed = self.observe()
        self.assertEqual(observed["required_free_bytes"], self.reserve)
        self.assertEqual(set(observed["targets"]), {"pins", "config", "docker"})
        policy = host.storage_policy(observed)
        self.assertEqual(policy["devices"]["docker"], {"device": 1, "inode": 13})
        self.observe(expected=policy["devices"])

    def test_missing_invalid_or_insufficient_reserve_fails_closed(self):
        for value in (0, -1, True, 2**61):
            with self.subTest(value=value), self.assertRaisesRegex(Hold, "STORAGE_RESERVE_REQUIRED"):
                self.observe(reserve=value)
        for path in self.measurements:
            with self.subTest(path=path):
                original = self.measurements[path]["available_bytes"]
                self.measurements[path]["available_bytes"] = self.reserve - 1
                with self.assertRaisesRegex(Hold, "STORAGE_RESERVE_UNAVAILABLE"):
                    self.observe()
                self.measurements[path]["available_bytes"] = original

    def test_changed_docker_root_or_filesystem_identity_is_refused(self):
        with mock.patch.object(host.gc, "docker", return_value="/foreign/docker"), \
                mock.patch.object(host, "_storage_target") as inspect:
            with self.assertRaisesRegex(Hold, "DOCKER_ROOT_CHANGED"):
                host.storage_observation(self.reserve)
        inspect.assert_not_called()
        policy = host.storage_policy(self.observe())
        self.measurements[host.DOCKER_ROOT]["inode"] += 1
        with self.assertRaisesRegex(Hold, "STORAGE_TOPOLOGY_CHANGED"):
            self.observe(expected=policy["devices"])

    def test_cutover_checks_reserve_before_baseline_and_before_stop(self):
        baseline = Baseline(*("a" * 64 for _ in range(6)), 9)
        adapter = host.HostBackend("f" * 40)
        with mock.patch.object(host, "read_current_baseline", return_value=baseline) as read:
            with self.assertRaisesRegex(Hold, "STORAGE_RESERVE_REQUIRED"):
                adapter.checked_baseline()
        read.assert_not_called()
        policy = host.storage_policy(self.observe())
        adapter = host.HostBackend("f" * 40, reviewed_storage=policy)
        with mock.patch.object(host, "read_current_baseline", return_value=baseline), \
                mock.patch.object(host, "storage_observation", side_effect=Hold("STORAGE_RESERVE_UNAVAILABLE")), \
                mock.patch.object(host.stage1, "docker") as docker:
            with self.assertRaisesRegex(Hold, "STORAGE_RESERVE_UNAVAILABLE"):
                adapter.stop_old(Record(baseline, "STOPPING_OLD"))
        docker.assert_not_called()


if __name__ == "__main__":
    unittest.main()
