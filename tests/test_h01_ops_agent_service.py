"""H-01 limited resident Ops AI must remain event-driven and fail closed."""
from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock, patch

from ops_watch.incident_advisor import SCENARIOS
from ops_watch import advisor_adapter
from ops_watch.incident_preview import TITLES, ACTIONS, resolved_title, resolved_action
from ops_watch.state_store import persist
from scripts import h01_ops_agent_service as agent


def candidate(event_id: int = 12) -> dict:
    return {
        "event_id": event_id, "phase": "new",
        "analysis": {"decision": "ADVISOR_CANDIDATE"},
        "event": SCENARIOS["notification_queue_stopped"],
    }


class EpisodeTests(unittest.TestCase):
    """Real SQLite, lock and durable reservation, simulated host and provider."""

    def setUp(self):
        root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.ops = root / "ops"
        self.ops.mkdir()
        self.state = root / "agent"
        self.clock = datetime(2026, 12, 31, 23, 58, tzinfo=UTC)
        self.enterContext(patch.multiple(
            agent, STATE=self.state, OPS_DATA=self.ops, verify_host=Mock(),
            verify_credentials=Mock(), safe_image=Mock(return_value="fixture"),
        ))
        self.enterContext(patch.object(agent, "datetime")).now.side_effect = lambda tz: self.clock
        self.model = self.enterContext(patch.object(agent, "model_once", return_value={
            "status": "PASS", "quality": "PASS", "result": {},
        }))

    def observe(self, *codes):
        current = [{"code": c, "fingerprint": "ops:" + c} for c in codes]
        persist(self.ops, current, lambda: [], observed=self.clock)
        self.clock += timedelta(seconds=1)

    def test_only_second_opening_was_handled(self):
        self.observe("drain_failures")
        self.observe("drain_failures", "outbox_backlog")
        first = agent.run()
        self.assertEqual((first["status"], first["event_id"]), ("PASS", 2))
        self.observe("drain_failures")
        same_day = agent.run()
        self.clock += timedelta(minutes=3)
        next_day = agent.run()
        self.assertEqual(
            [(r["event_id"], r["status"]) for r in (same_day, next_day)] + [self.model.call_count],
            [(1, "EVENT_SKIPPED_NEWER"), (1, "EVENT_SKIPPED_NEWER"), 1],
        )

    def test_opening_just_inside_then_outside_window(self):
        self.observe("drain_failures")
        for _ in range(24):
            self.observe("drain_failures", "ci_failed")
            self.observe("drain_failures")
        self.observe("drain_failures", "ci_failed")
        inside = agent.run()
        self.observe("drain_failures")
        outside = agent.run()
        self.assertEqual(
            (inside["status"], inside["event_id"], outside["status"], self.model.call_count),
            ("PASS", 1, "EVENT_HISTORY_INSUFFICIENT", 1),
        )
        self.assertEqual(outside["history_missing"], ["drain_failures"])

    def test_processed_older_opening_keeps_proof_and_reopening_gets_new_id(self):
        from scripts.h01_installed_parity_readonly import _reservation

        self.observe("drain_failures")
        self.assertEqual(agent.run()["event_id"], 1)
        self.observe("drain_failures", "outbox_backlog")
        self.assertEqual(agent.run()["status"], "DAILY_CALL_LIMIT_REACHED")
        self.clock += timedelta(minutes=3)
        self.assertEqual(agent.run()["event_id"], 2)
        self.observe("drain_failures")
        self.assertEqual(agent.run()["status"], "EVENT_ALREADY_HANDLED")
        self.observe()
        self.assertEqual(agent.run()["reason"], "EVENT_CLOSED")
        self.observe("drain_failures")
        self.assertEqual(agent.run()["status"], "DAILY_CALL_LIMIT_REACHED")
        self.assertEqual(self.model.call_count, 2)
        self.clock += timedelta(days=1)
        self.assertEqual(agent.run()["event_id"], 5)
        self.assertEqual(self.model.call_count, 3)
        path = self.state / "state.json"
        self.assertEqual(_reservation(path)["last_status_kind"], "PASS_RECORDED")
        self.assertEqual(set(json.loads(path.read_bytes())),
                         {"utc_date", "calls", "last_event_id", "last_status"})

    def test_crash_after_durable_reservation_has_no_second_dispatch(self):
        self.observe("drain_failures")
        write = agent._write_state

        def interrupt(path, data):
            write(path, data)
            raise SystemExit

        with patch.object(agent, "_write_state", side_effect=interrupt), self.assertRaises(SystemExit):
            agent.run()
        self.assertEqual(agent.run()["status"], "EVENT_RESERVED_UNCONFIRMED")
        self.observe("drain_failures", "worker_unhealthy")
        self.assertEqual(agent.run()["status"], "DAILY_CALL_LIMIT_REACHED")
        self.clock += timedelta(minutes=3)
        self.assertEqual(agent.run()["event_id"], 2)
        self.observe("drain_failures")
        self.assertEqual(agent.run()["status"], "EVENT_RESERVED_UNCONFIRMED")
        self.model.assert_called_once()

    def test_midnight_during_reservation_cannot_dispatch_twice_on_new_day(self):
        self.observe("drain_failures")
        self.clock = self.clock.replace(minute=59, second=59)
        write = agent._write_state

        def cross_midnight(path, data):
            write(path, data)
            self.clock += timedelta(seconds=2)

        with patch.object(agent, "_write_state", side_effect=cross_midnight):
            first = agent.run()
        self.observe("drain_failures", "outbox_backlog")
        second = agent.run()
        self.assertEqual(self.model.call_count, 1)
        self.assertEqual((first["status"], second["status"]),
                         ("EVENT_RESERVED_UNCONFIRMED", "PASS"))

    def test_migrated_active_code_without_opening_never_invents_history(self):
        legacy = [{"code": "drain_failures", "fingerprint": "ops:drain_failures"}]
        persist(self.ops, legacy, lambda: legacy, observed=self.clock)
        self.assertEqual(agent.run()["status"], "EVENT_HISTORY_INSUFFICIENT")
        self.model.assert_not_called()

    def test_inconsistent_legacy_reservation_cannot_reopen_quota(self):
        self.observe("drain_failures")
        self.observe("drain_failures", "outbox_backlog")
        self.state.mkdir(mode=0o700)
        for calls, last_id in ((0, 1), (1, 0)):
            saved = {"utc_date": self.clock.date().isoformat(), "calls": calls,
                     "last_event_id": last_id, "last_status": "RESERVED_NO_RETRY"}
            agent._write_state(self.state / "state.json", saved)
            with self.subTest(calls=calls), self.assertRaises(agent.H01Denied):
                agent.run()
        self.model.assert_not_called()

    def test_concurrent_tick_cannot_enter_while_dispatch_is_pending(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event

        started, release = Event(), Event()

        def hold(*args):
            started.set()
            self.assertTrue(release.wait(5))
            return self.model.return_value

        self.observe("outbox_backlog")
        self.model.side_effect = hold
        with ThreadPoolExecutor(max_workers=1) as pool:
            first = pool.submit(agent.run)
            try:
                self.assertTrue(started.wait(5))
                with self.assertRaises(BlockingIOError):
                    agent.run()
            finally:
                release.set()
            self.assertEqual(first.result()["status"], "PASS")
        self.model.assert_called_once()

    def test_failure_after_dispatch_stays_consumed_across_midnight(self):
        self.observe("worker_unhealthy")
        self.model.side_effect = agent.H01Denied("agent_process_nonzero")
        with self.assertRaises(agent.H01Denied):
            agent.run()
        self.clock += timedelta(minutes=3)
        self.assertEqual(agent.run()["status"], "EVENT_FAILED_NO_RETRY")
        self.model.assert_called_once()

    def test_legacy_or_mismatched_evidence_never_backfills_an_older_id(self):
        self.observe("drain_failures")
        self.observe("drain_failures", "outbox_backlog")
        self.observe("drain_failures")
        self.state.mkdir(mode=0o700)
        path = self.state / "state.json"
        saved = {"utc_date": self.clock.date().isoformat(), "calls": 1,
                 "last_event_id": 2, "last_status": "PASS"}
        agent._write_state(path, saved)
        self.assertEqual(agent.run()["status"], "EVENT_HISTORY_INSUFFICIENT")
        agent._write_state(self.state / "episodes.json", {
            "reservation": 3, "older": {"1": "EVENT_ALREADY_HANDLED"},
        })
        self.clock += timedelta(days=1)
        self.assertEqual(agent.run()["status"], "EVENT_HISTORY_INSUFFICIENT")
        self.assertEqual(json.loads(path.read_bytes()), saved)
        self.model.assert_not_called()

    def test_journal_and_current_codes_share_one_read_transaction(self):
        import sqlite3

        self.observe("drain_failures")
        connect = sqlite3.connect
        trace = []

        def observe_sql(*args, **kwargs):
            self.assertTrue(args[0].endswith("?mode=ro"))
            db = connect(*args, **kwargs)
            db.set_trace_callback(lambda sql: trace.append((sql, db.in_transaction)))
            return db

        with patch("ops_watch.state_store.sqlite3.connect", side_effect=observe_sql) as reader:
            self.assertEqual(agent.run()["event_id"], 1)
        reader.assert_called_once()
        queries = [sql for sql, transactional in trace if transactional]
        self.assertEqual(len(queries), 2)
        self.assertIn("FROM events ORDER BY id DESC LIMIT 50", queries[0])
        self.assertIn("FROM state WHERE id=1", queries[1])

    def test_bad_or_future_reservation_date_does_not_reset_budget(self):
        self.observe("drain_failures")
        self.state.mkdir(mode=0o700)
        for day in ("", "2026-02-31", "2027-01-01"):
            saved = {"utc_date": day, "calls": 1, "last_event_id": 0,
                     "last_status": "RESERVED_NO_RETRY"}
            agent._write_state(self.state / "state.json", saved)
            with self.subTest(day=day), self.assertRaises(agent.H01Denied):
                agent.run()
        self.model.assert_not_called()

    def test_no_retry_diagnostics_are_successful_service_ticks(self):
        for status in agent.EPISODE_STATUSES:
            with self.subTest(status=status), patch.object(agent, "run", return_value={"status": status}), \
                    patch("builtins.print"):
                self.assertEqual(agent.main(), 0)


class H01OpsContractTests(unittest.TestCase):
    def test_runtime_has_fixed_free_provider_and_no_native_tools(self):
        self.assertEqual(agent.MODEL, "@cf/openai/gpt-oss-20b")
        self.assertEqual(agent.MAX_CALLS_PER_UTC_DAY, 1)
        self.assertIn("max_turns: 1", agent.CLI_CONFIG)
        self.assertIn("auto_recovery_cycles: 0", agent.CLI_CONFIG)
        self.assertIn("memory_enabled: false", agent.CLI_CONFIG)
        self.assertNotIn("paid", agent.CLI_CONFIG.lower())
        with patch.object(agent.pwd, "getpwnam", return_value=Mock(pw_uid=10000, pw_gid=10000)):
            args = agent.docker_command(Path("/tmp/a"), "sha256:" + "a" * 64, "test")
        joined = " ".join(args)
        for rule in ("--network hermes-agent-isolated", "--ip 172.29.250.2",
                     "--read-only", "--cap-drop ALL", "no-new-privileges",
                     "--memory 640m", "--cpus 0.30", "-t bot_room",
                     "--pull=never"):
            self.assertIn(rule, joined)
        for bad in ("--privileged", "--network host", "docker.sock", "second-brain"):
            self.assertNotIn(bad, joined)

    def test_image_pin_malformed_or_accessible_fails_before_docker(self):
        with tempfile.TemporaryDirectory() as d:
            cfg = Path(d) / "pin.env"
            with self.assertRaisesRegex(agent.H01Denied, "image_config_unavailable"):
                agent.safe_image(cfg)
            cfg.write_text("HERMES_AGENT_RUNTIME_IMAGE=latest\n", encoding="utf-8")
            cfg.chmod(0o600)
            with self.assertRaisesRegex(agent.H01Denied, "image_pin_invalid"):
                agent.safe_image(cfg)
            cfg.write_text("HERMES_AGENT_RUNTIME_IMAGE=sha256:" + "a" * 64, encoding="utf-8")
            cfg.chmod(0o644)
            with self.assertRaisesRegex(agent.H01Denied, "image_config_unavailable"):
                agent.safe_image(cfg)

    def test_resource_preflight_is_a_skip_not_a_failed_service(self):
        import io
        from contextlib import redirect_stdout
        with patch.object(agent, "run", side_effect=agent.H01Denied("load_above_operating_limit")):
            output = io.StringIO()
            with redirect_stdout(output):
                self.assertEqual(agent.main(), 0)
        payload = json.loads(output.getvalue())
        self.assertEqual(payload["status"], "SKIPPED_PRECHECK")

    def test_no_event_never_calls_provider(self):
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(agent, "STATE", Path(tmp) / "agent"), \
                 patch.object(agent, "verify_host"), patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(agent, "read_episode_window", return_value=([], set())), \
                 patch("ops_watch.state_store.read_current", side_effect=AssertionError("unexpected Ops Watch read")), \
                 patch.object(agent, "model_once") as provider:
                outcome = agent.run()
            self.assertEqual(outcome["status"], "NO_ADVISOR_CANDIDATE")
            provider.assert_not_called()

    def test_codex_quota_transitions_are_rules_only_not_model_requests(self):
        rows = [
            {"id": 8, "fingerprint": "ops:codex_exhausted", "phase": "new",
             "severity": "warning", "title": TITLES["codex_exhausted"],
             "action": ACTIONS["codex_exhausted"],
             "created_at": "2026-10-17T21:12:15Z"},
            {"id": 9, "fingerprint": "ops:codex_exhausted", "phase": "resolved",
             "severity": "resolved", "title": resolved_title("codex_exhausted"),
             "action": resolved_action("codex_exhausted"),
             "created_at": "2026-10-17T21:25:26Z"},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(agent, "STATE", Path(tmp) / "agent"), \
                 patch.object(agent, "OPS_DATA", Path(tmp) / "synthetic-ops"), \
                 patch.object(agent, "verify_host"), \
                 patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(advisor_adapter, "inspect_with_current", return_value=(rows, [])), \
                 patch("ops_watch.state_store.read_current", side_effect=AssertionError("unexpected Ops Watch read")), \
                 patch.object(agent, "model_once") as model:
                result = agent.run()
        self.assertEqual(result["status"], "NO_ADVISOR_CANDIDATE")
        model.assert_not_called()

    def test_event_is_reserved_before_call_and_never_repeated(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "agent"
            with patch.object(agent, "STATE", state), \
                 patch.object(agent, "verify_host"), patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(agent, "read_episode_window", return_value=([candidate()], {"drain_failures"})), \
                 patch.object(agent, "model_once",
                              return_value={"status": "PASS", "result": {"priority": "high"}, "quality": "PASS"}) as provider:
                first = agent.run()
                second = agent.run()
            self.assertEqual(first["status"], "PASS")
            self.assertEqual(second["status"], "EVENT_ALREADY_HANDLED")
            self.assertEqual(provider.call_count, 1)
            saved = json.loads((state / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["calls"], 1)
            self.assertEqual(saved["last_event_id"], 12)

    def test_failed_call_is_still_consumed_and_not_retried(self):
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "agent"
            with patch.object(agent, "STATE", state), \
                 patch.object(agent, "verify_host"), patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(agent, "read_episode_window", return_value=([candidate()], {"drain_failures"})), \
                 patch.object(agent, "model_once", side_effect=agent.H01Denied("agent_result_unverified")) as provider:
                with self.assertRaises(agent.H01Denied):
                    agent.run()
                self.assertEqual(agent.run()["status"], "EVENT_FAILED_NO_RETRY")
            self.assertEqual(provider.call_count, 1)
            saved = json.loads((state / "state.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["last_status"], "agent_result_unverified")


    def test_resolved_natural_candidate_does_not_consume_budget(self):
        """A #263 new transition followed by #264 resolved is not live work."""
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "agent"
            with patch.object(agent, "STATE", state), \
                 patch.object(agent, "verify_host"), patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(agent, "read_episode_window", return_value=([
                     candidate(263),
                     {"event_id": 264, "phase": "resolved",
                      "analysis": {"decision": "RULES_ONLY"}},
                 ], set())), \
                 patch.object(agent, "model_once") as model:
                outcome = agent.run()
            self.assertEqual(outcome["status"], "NO_ADVISOR_CANDIDATE")
            self.assertFalse((state / "state.json").exists())
            model.assert_not_called()

    def test_newer_active_episode_selected_after_old_recovery(self):
        """A fresh active event can be processed even if earlier code recovered."""
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(agent, "STATE", Path(tmp) / "agent"), \
                 patch.object(agent, "verify_host"), patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(agent, "read_episode_window", return_value=([
                     candidate(263),
                     {"event_id": 264, "phase": "resolved",
                      "analysis": {"decision": "RULES_ONLY"}},
                     candidate(275),
                 ], {"drain_failures"})), \
                 patch.object(agent, "model_once", return_value={
                     "status": "PASS", "result": {"priority": "high"}, "quality": "PASS"
                 }) as model:
                outcome = agent.run()
            self.assertEqual((outcome["status"], outcome["event_id"]), ("PASS", 275))
            model.assert_called_once()

    def test_unavailable_current_state_fails_closed_before_reservation(self):
        """The source-of-truth incident state must be readable before model use."""
        from ops_watch.core import InputError
        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "agent"
            with patch.object(agent, "STATE", state), \
                 patch.object(agent, "verify_host"), patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(agent, "OPS_DATA", Path(tmp) / "ops"), \
                 patch.object(advisor_adapter, "inspect_with_current", side_effect=InputError("unavailable")), \
                 patch.object(agent, "model_once") as model:
                with self.assertRaisesRegex(
                    agent.AdvisorAdapterError, "source_unavailable"
                ):
                    agent.run()
            self.assertFalse((state / "state.json").exists())
            model.assert_not_called()


    def test_real_sqlite_transition_and_recovery_never_replay(self):
        """Integration: actual Ops SQLite events/state with no Docker/provider."""
        from datetime import UTC, datetime, timedelta
        from ops_watch.state_store import persist

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ops = root / "ops"
            ops.mkdir()
            incident = {"code": "drain_failures", "fingerprint": "ops:drain_failures"}
            t0 = datetime(2026, 11, 5, 12, 32, tzinfo=UTC)
            persist(ops, [incident], lambda: [], observed=t0)
            persist(ops, [], lambda: [], observed=t0 + timedelta(minutes=2))
            with patch.object(agent, "STATE", root / "state"), \
                 patch.object(agent, "OPS_DATA", ops), \
                 patch.object(agent, "verify_host"), patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(agent, "model_once", return_value={
                     "status": "PASS", "result": {"priority": "high"}, "quality": "PASS"
                 }) as model:
                self.assertEqual(agent.run()["status"], "NO_ADVISOR_CANDIDATE")
                model.assert_not_called()
                self.assertFalse((root / "state" / "state.json").exists())
                persist(ops, [incident], lambda: [], observed=t0 + timedelta(minutes=4))
                outcome = agent.run()
                self.assertEqual((outcome["status"], outcome["event_id"]), ("PASS", 3))
                model.assert_called_once()

    def test_reservation_syncs_parent_directory_after_atomic_replace(self):
        """File fsync plus rename alone is not a durable crash-safe reservation."""
        import stat

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            path = root / "state.json"
            original_fsync = os.fsync
            original_replace = os.replace
            order = []

            def observed_fsync(fd):
                mode = os.fstat(fd).st_mode
                order.append("directory_sync" if stat.S_ISDIR(mode) else "file_sync")
                return original_fsync(fd)

            def observed_replace(source, dest):
                order.append("replace")
                return original_replace(source, dest)

            with patch.object(agent.os, "fsync", side_effect=observed_fsync), \
                 patch.object(agent.os, "replace", side_effect=observed_replace):
                agent._write_state(path, {
                    "utc_date": "2026-10-23", "calls": 1,
                    "last_event_id": 38, "last_status": "RESERVED_NO_RETRY",
                })
            self.assertEqual(order, ["file_sync", "replace", "directory_sync"])
            self.assertEqual(json.loads(path.read_text(encoding="utf-8"))["calls"], 1)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertEqual(sorted(p.name for p in root.iterdir()), ["state.json"])

    def test_failed_directory_sync_denies_model_request(self):
        """Do not make an AI call after reservation durability becomes uncertain."""
        import stat

        with tempfile.TemporaryDirectory() as tmp:
            state = Path(tmp) / "agent"
            original_fsync = os.fsync

            def fail_directory_sync(fd):
                if stat.S_ISDIR(os.fstat(fd).st_mode):
                    raise OSError("simulated_parent_fsync_error")
                return original_fsync(fd)

            with patch.object(agent, "STATE", state), \
                 patch.object(agent, "verify_host"), \
                 patch.object(agent, "verify_credentials"), \
                 patch.object(agent, "safe_image", return_value="sha256:" + "a" * 64), \
                 patch.object(agent, "read_episode_window", return_value=([candidate()], {"drain_failures"})), \
                 patch.object(agent, "model_once") as provider, \
                 patch.object(agent.os, "fsync", side_effect=fail_directory_sync):
                with self.assertRaisesRegex(OSError, "simulated_parent_fsync_error"):
                    agent.run()
            provider.assert_not_called()

    def test_h01_model_timeout_is_accepted_by_bounded_runner(self):
        """Regression: a timeout >180s is rejected before Docker ever starts."""
        from scripts.bounded_subprocess import BoundedProcessError, run_bounded

        # Exercise the real argument validator without executing subprocesses.
        with patch("scripts.bounded_subprocess.subprocess.Popen", side_effect=OSError):
            with self.assertRaisesRegex(BoundedProcessError, "^child_start_failed$"):
                run_bounded(
                    ["offline-preflight-only"],
                    timeout=agent.MAX_DURATION_SECONDS,
                    stdout_limit=64 * 1024,
                    stderr_limit=16 * 1024,
                )

    def test_calendar_can_start_cold_without_exceeding_hourly_start_limit(self):
        """Cover fresh boots, midnight and the worst configured timer delays."""
        import re

        root = Path(__file__).resolve().parents[1]
        unit = (root / "deploy/hermes-h01-ops-agent.service").read_text(encoding="utf-8")
        timer = (root / "deploy/hermes-h01-ops-agent.timer").read_text(encoding="utf-8")

        def seconds(key, content, suffix=""):
            match = re.search(rf"^{key}=(\d+){suffix}$", content, re.MULTILINE)
            self.assertIsNotNone(match, key)
            return int(match.group(1))

        window = seconds("StartLimitIntervalSec", unit)
        burst = seconds("StartLimitBurst", unit)
        max_delay = (
            seconds("RandomizedDelaySec", timer, "min") + seconds("AccuracySec", timer, "min")
        ) * 60
        self.assertEqual((window, burst, max_delay), (3600, 2, 240))
        self.assertIn("Persistent=false", timer)
        starts = []
        for trigger, spec in re.findall(r"^(On\w+)=(.*)$", timer, re.MULTILINE):
            self.assertEqual(trigger, "OnCalendar")
            match = re.fullmatch(r"\*-\*-\* (\d+)/([1-9]\d*):(\d\d):00 UTC", spec)
            self.assertIsNotNone(match, spec)
            hour, step, minute = map(int, match.groups())
            self.assertLess(minute, 60)
            starts.extend((slot * 60 + minute) * 60 for slot in range(hour, 24, step))

        starts.sort()
        self.assertEqual(starts, list(range(0, 86400, 2160)))
        starts.extend(start + 86400 for start in starts[:burst])
        for index, end in enumerate(starts[burst:]):
            self.assertGreater(end - starts[index] - max_delay, window)

    def test_unit_and_timer_never_run_scheduled_shell_as_model(self):
        root = Path(__file__).resolve().parents[1]
        unit = (root / "deploy/hermes-h01-ops-agent.service").read_text(encoding="utf-8")
        timer = (root / "deploy/hermes-h01-ops-agent.timer").read_text(encoding="utf-8")
        self.assertIn("Type=oneshot", unit)
        self.assertIn("Restart=no", unit)
        self.assertIn("TimeoutStartSec=220", unit)
        self.assertIn("ExecStart=/usr/bin/python3 -m scripts.h01_ops_agent_service", unit)
        self.assertIn("StartLimitIntervalSec=3600", unit)
        self.assertIn("StartLimitBurst=2", unit)
        self.assertIn("OnCalendar=*-*-* 0/3:00:00 UTC", timer)
        self.assertIn("Persistent=false", timer)
        self.assertNotIn("ExecStart=/bin/sh", unit)


if __name__ == "__main__":
    unittest.main()
