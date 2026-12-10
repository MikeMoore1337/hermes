import copy
from datetime import datetime, timedelta, timezone
import unittest

from control_center.h01_diagnostic_contract import project

NOW = datetime(2026, 12, 10, 12, tzinfo=timezone.utc)
TIME = "2026-12-10T12:00:00Z"


def inputs():
    infra = {"schema": 1, "host": "hermes", "source": "linux_procfs_local",
             "observed_at": TIME, "metrics": {"disk_total_bytes": 1000,
                 "disk_used_bytes": 800, "ram_total_bytes": 100,
                 "ram_used_bytes": 40, "swap_total_bytes": 20, "swap_used_bytes": 5,
                 "load1": 1.5}, "secret": "NEVER_RETURN"}
    overview = {"schema": 1, "source": "systemd read-only snapshot", "generated_at": TIME,
                "services": [{"id": "agent_bounded", "unit": "hermes-h01-ops-agent.timer", "state": "active"},
                             {"id": "network", "unit": "hermes-cloudflare-network-guard.service", "state": "failed"},
                             {"id": "ops", "unit": "hermes-ops-watch.timer", "state": "inactive"}]}
    return infra, overview


class ContractTests(unittest.TestCase):
    def test_existing_snapshots_are_projected_without_claiming_host_provenance(self):
        infra, overview = inputs()
        result = project(infra, overview, now=NOW)
        self.assertEqual(result["infrastructure"]["root_disk_available_bytes"], 200)
        self.assertEqual(result["infrastructure"]["ram_available_bytes"], 60)
        self.assertEqual(result["infrastructure"]["swap_used_bytes"], 5)
        self.assertEqual(result["services"]["network_guard"], "failed")
        self.assertEqual(result["services"]["h01_service"], "unknown")
        self.assertEqual(result["h01_image"], "unknown")
        self.assertEqual(result["provenance"], "NOT_VERIFIED")
        self.assertNotIn("NEVER_RETURN", repr(result))

    def test_stale_future_wrong_host_and_malformed_fields_do_not_become_health(self):
        for mutation in ("stale", "future", "host", "type"):
            infra, overview = inputs()
            if mutation == "stale": infra["observed_at"] = (NOW - timedelta(minutes=4)).isoformat()
            if mutation == "future": infra["observed_at"] = (NOW + timedelta(seconds=31)).isoformat()
            if mutation == "host": infra["host"] = "yfc"
            if mutation == "type": infra["metrics"]["disk_used_bytes"] = True
            self.assertIsNone(project(infra, overview, now=NOW)["infrastructure"]["root_disk_available_bytes"], mutation)

    def test_duplicate_or_wrong_unit_and_stale_overview_are_unknown(self):
        infra, overview = inputs()
        overview["services"].append(copy.deepcopy(overview["services"][0]))
        overview["services"][1]["unit"] = "other.service"
        result = project(infra, overview, now=NOW)
        self.assertEqual(result["services"]["h01_timer"], "unknown")
        self.assertEqual(result["services"]["network_guard"], "unknown")
        overview["generated_at"] = (NOW - timedelta(minutes=4)).isoformat()
        self.assertTrue(all(v == "unknown" for v in project(infra, overview, now=NOW)["services"].values()))

    def test_invalid_inputs_and_naive_clock_fail_closed(self):
        result = project(None, {"schema": True}, now=NOW)
        self.assertIsNone(result["services_observed_at"])
        infra, overview = inputs()
        infra["metrics"]["load1"] = 10 ** 1000
        overview["services"][0]["state"] = []
        result = project(infra, overview, now=NOW)
        self.assertIsNone(result["infrastructure"]["load1"])
        self.assertEqual(result["services"]["h01_timer"], "unknown")
        with self.assertRaisesRegex(ValueError, "timezone_required"):
            project(None, None, now=NOW.replace(tzinfo=None))

    def test_future_runtime_contract_is_bounded_and_not_host_attestation(self):
        runtime = {"schema": 1, "host": "hermes", "source": "hermes_h01_local_observation_v1",
                   "observed_at": TIME, "hermes_mount_available_bytes": 300,
                   "h01_image": "archive_only", "services": {"docker_gc_service": "failed"},
                   "last_success": {"docker_gc": "2026-12-09T12:00:00Z"},
                   "errors": {"docker_gc": "pin_not_verified", "h01": "PRIVATE_TEXT"}}
        result = project(None, None, now=NOW, runtime=runtime)
        self.assertEqual(result["hermes_mount_available_bytes"], 300)
        self.assertEqual(result["services"]["docker_gc_service"], "failed")
        self.assertEqual(result["last_success"]["docker_gc"], "2026-12-09T12:00:00Z")
        self.assertEqual(result["errors"]["h01"], "unknown")
        self.assertNotIn("PRIVATE_TEXT", repr(result))
        self.assertEqual(result["provenance"], "NOT_VERIFIED")
        runtime["observed_at"] = (NOW - timedelta(minutes=4)).isoformat()
        result = project(None, None, now=NOW, runtime=runtime)
        self.assertEqual(result["services"]["docker_gc_service"], "unknown")
        self.assertIsNone(result["hermes_mount_available_bytes"])

    def test_guard_limits_and_gc_dry_run_require_fresh_valid_observations(self):
        infra, _ = inputs()
        runtime = {"schema": 1, "host": "hermes", "source": "hermes_h01_local_observation_v1",
                   "observed_at": TIME, "h01_guard_disk_available_bytes": 123,
                   "guard_limits": {"min_ram_bytes": 10, "max_swap_bytes": 20,
                                    "min_disk_bytes": 30, "max_load1": 1.3},
                   "gc_dry_run": {"observed_at": TIME, "state": "blocked", "pin": "blocked"}}
        result = project(infra, None, now=NOW, runtime=runtime)
        self.assertEqual(result["h01_guard_disk_available_bytes"], 123)
        self.assertEqual(result["guard_limits"]["max_load1"], 1.3)
        self.assertEqual(result["gc_dry_run"]["state"], "blocked")
        self.assertEqual(result["provenance"], "NOT_VERIFIED")
        runtime["gc_dry_run"] = {"observed_at": TIME, "state": "pass", "pin": "blocked"}
        self.assertEqual(project(infra, None, now=NOW, runtime=runtime)["gc_dry_run"]["state"], "unknown")
        infra["metrics"]["swap_used_bytes"] = 21
        runtime["guard_limits"]["max_swap_bytes"] = True
        runtime["gc_dry_run"]["observed_at"] = (NOW - timedelta(minutes=4)).isoformat()
        result = project(infra, None, now=NOW, runtime=runtime)
        self.assertIsNone(result["infrastructure"]["swap_used_bytes"])
        self.assertIsNone(result["guard_limits"]["max_swap_bytes"])
        self.assertEqual(result["gc_dry_run"]["state"], "unknown")


if __name__ == "__main__":
    unittest.main()
