"""#295: offline quota alert -> durable queue -> Telegram ACK -> recovery.

This is NOT a live alert: all state is in a mode-0700 temporary directory,
the transport is an in-memory stand-in, and no provider/Telegram request occurs.
"""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
import json
from pathlib import Path
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from ops_watch import collector, quota_alerts, telegram_dispatch, telegram_sender
from ops_watch.delivery_contract import stats
from ops_watch.state_store import read_current

TOKEN = "123456789:" + "A" * 35
CHAT = "123456789"
QUOTA_PATHS = {p: Path("/this-path-must-not-be-read") for p in (
    "codex", "desktop", "cloudflare", "github"
)}
OFF = """Id=hermes-desktop-commander.timer
LoadState=loaded
ActiveState=inactive
SubState=dead
Result=success
UnitFileState=disabled

Id=hermes-desktop-commander.service
MainPID=0
Result=success
LoadState=loaded
ActiveState=inactive
SubState=dead
UnitFileState=static
"""


def provider(id_: str, status: str, used: int | None) -> dict:
    windows = [] if used is None else [{"used_percent": used}]
    return {"id": id_, "status": status, "windows": windows}


def registry(desktop: tuple[str, int | None],
             github: tuple[str, int | None]) -> dict:
    return {"providers": [
        provider("desktop_commander", *desktop),
        provider("github_api", *github),
        # No Cloudflare advisory datum may create a fabricated quota alert.
        provider("cloudflare_workers_ai", "low", 99),
    ]}


class QuotaTelegramFullChainTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory(prefix="quota-alert-synthetic-")
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.root.chmod(0o700)
        self.source = self.root / "news.json"
        self.now = datetime.now(UTC)
        self.source.write_text(json.dumps({"health": {
            "last_successful_discovery_at": self.now.isoformat(),
            "consecutive_discovery_failures": 0,
            "consecutive_drain_failures": 0,
            "pending_jobs": 0,
            "oldest_pending_age_seconds": 0,
        }}), encoding="utf-8")
        self.messages: list[str] = []
        self.delivered: list[int] = []

    def transport(self, *, token: str, chat_id: int, text: str) -> int:
        self.assertEqual(token, TOKEN)
        self.assertEqual(chat_id, int(CHAT))
        self.assertIn("Hermes Ops Watch", text)
        self.assertNotIn(TOKEN, text)
        self.assertNotIn(CHAT, text)
        self.messages.append(text)
        return 7000 + len(self.messages)

    def step(self, desktop: tuple[str, int | None],
             github: tuple[str, int | None], seconds: int):
        with patch.object(collector, "_state", return_value=True), \
             patch.object(collector, "_codex_telemetry", return_value=None), \
             patch.object(collector, "observed_status", return_value=None), \
             patch.object(quota_alerts, "registry",
                          return_value=registry(desktop, github)):
            return collector.once(
                source=self.source, target=self.root,
                observed=self.now + timedelta(seconds=seconds),
                agent_guard={"loaded": True, "enabled": True, "active": True},
                quota_paths=QUOTA_PATHS,
            )

    def drain_using_actual_dispatch(self):
        # Same dispatch, reservation, immutable text catalog, Telegram
        # transport adapter and durable ACK used by the timer; only
        # credentials and network transport are replaced in-memory.
        def delivery(path, *, token, chat, now):
            self.assertEqual(path, self.root)
            return telegram_sender.send_one(
                self.root, token=token, chat=chat, now=now,
                transport=self.transport,
            )
        with patch.object(telegram_dispatch, "read_credentials",
                          return_value=(TOKEN, CHAT)), \
             patch.object(telegram_dispatch, "send_one",
                          side_effect=delivery):
            for _ in range(15):
                # Default arguments are bound at function definition time;
                # pass the isolated outbox explicitly rather than patching
                # the production constant and accidentally opening /run.
                result = telegram_dispatch.dispatch_once(self.root)
                if result["status"] == "EMPTY_OR_LEASED":
                    return
                self.assertEqual(result["status"], "ACCEPTED_BY_TELEGRAM")
                self.delivered.append(result["event_id"])
        self.fail("Queue not emptied in at most fifteen bounded dispatch ticks")

    def test_threshold_escalation_dedup_unknown_preservation_and_recovery(self):
        one = self.step(("low", 80), ("ok", 5), 0)
        self.assertEqual(one["changes"]["raised"], ["ops:quota_desktop_80"])
        self.drain_using_actual_dispatch()
        count = len(self.messages)

        duplicate = self.step(("low", 80), ("ok", 5), 1)
        self.assertEqual(duplicate["changes"], {"raised": [], "resolved": []})
        self.drain_using_actual_dispatch()
        self.assertEqual(len(self.messages), count)

        escalation = self.step(("low", 95), ("low", 95), 2)
        self.assertEqual(set(escalation["changes"]["raised"]), {
            "ops:quota_desktop_95", "ops:quota_github_95"})
        self.assertEqual(escalation["changes"]["resolved"],
                         ["ops:quota_desktop_80"])
        self.drain_using_actual_dispatch()

        severe = self.step(("exhausted", 100), ("auth_required", None), 3)
        self.assertEqual(set(severe["changes"]["raised"]), {
            "ops:quota_desktop_exhausted", "ops:quota_github_auth"})
        self.drain_using_actual_dispatch()

        unknown = self.step(("unknown", None), ("stale", None), 4)
        self.assertNotIn("ops:quota_desktop_exhausted",
                         unknown["changes"]["resolved"])
        self.assertIn("quota_desktop_exhausted", unknown["active_codes"])
        self.assertEqual(unknown["changes"]["raised"], ["ops:quota_github_stale"])
        self.drain_using_actual_dispatch()

        recovered = self.step(("ok", 5), ("ok", 5), 5)
        # The previous confirmed GitHub 95% alarm is preserved across
        # auth_required/stale evidence; only a fresh healthy observation
        # may resolve it alongside the stale-source warning.
        self.assertEqual(set(recovered["changes"]["resolved"]), {
            "ops:quota_desktop_exhausted", "ops:quota_github_stale",
            "ops:quota_github_95"})
        self.drain_using_actual_dispatch()
        total = stats(self.root)
        self.assertEqual(total["total"], len(self.delivered))
        self.assertEqual(total["acknowledged"], total["total"])
        self.assertEqual(total["unacknowledged"], 0)
        self.assertEqual(total["exhausted"], 0)
        self.assertEqual(len(self.messages), total["total"])

        # Validate actual durable ACKs for both new and resolved phases,
        # not just an in-memory transport invocation.
        uri = (self.root / "incidents.sqlite3").absolute().as_uri() + "?mode=ro"
        with sqlite3.connect(uri, uri=True) as db:
            records = db.execute(
                "SELECT e.fingerprint,e.phase,d.status,d.attempts,"
                "d.telegram_message_id,d.acknowledged_at "
                "FROM events e JOIN delivery_receipts d ON e.id=d.event_id "
                "WHERE e.fingerprint LIKE 'ops:quota_%' ORDER BY e.id"
            ).fetchall()
        self.assertEqual(len(records), total["total"])
        self.assertTrue(all(
            status == "acknowledged" and attempts == 1
            and type(message_id) is int and message_id > 0 and stamp
            for _, _, status, attempts, message_id, stamp in records
        ))
        self.assertTrue(any(phase == "resolved" for _, phase, *_ in records))
        self.assertTrue(any(code == "ops:quota_github_auth"
                            for code, *_ in records))
        self.assertTrue(all("Cloudflare" not in message
                            for message in self.messages))
        self.drain_using_actual_dispatch()
        self.assertEqual(len(self.messages), total["total"])

    def plan_pause(self):
        path = self.root / "desktop-quota.planned-off"
        path.write_bytes(b"hermes-desktop-quota-planned-off-v1\n")
        path.chmod(0o600)
        return path

    def test_planned_pause_holds_openings_and_acks_until_real_recovery(self):
        github = ("ok", 5)
        self.step(("exhausted", 100), github, 0)
        self.step(("stale", None), github, 1)
        self.drain_using_actual_dispatch()
        self.assertEqual(self.delivered, [1, 2])
        before = read_current(self.root)
        marker = self.plan_pause()
        with patch.object(collector.subprocess, "run",
                          return_value=subprocess.CompletedProcess([], 0, OFF)) as show:
            for idx, sample in enumerate([("stale", None), ("ok", 5), ("auth_required", None)]):
                result = self.step(sample, github, idx+2)
                self.assertEqual(result["desktop_quota"], "planned_off")
                self.assertEqual(result["active_codes"], [])
                self.assertEqual(result["changes"], {"raised": [], "resolved": []})
                self.assertEqual(read_current(self.root), before)
                for name in ("findings.json", "incident-preview.json"):
                    self.assertEqual(json.loads((self.root / name).read_bytes()), [])
                self.drain_using_actual_dispatch()
                self.assertEqual(self.delivered, [1, 2])
                self.assertEqual(stats(self.root)["acknowledged"], 2)
            self.assertEqual(show.call_count, 3)
            self.assertEqual(show.call_args.args[0][:4], [
                "systemctl", "show", "hermes-desktop-commander.timer", "hermes-desktop-commander.service"])
            self.assertEqual(show.call_args.kwargs["timeout"], 3)
            self.assertFalse(show.call_args.kwargs.get("shell"))

        marker.unlink()
        for idx, state in enumerate(("unknown", "not_connected", "stale")):
            resumed = self.step((state, None), github, idx+5)
            self.assertEqual(resumed["changes"], {"raised": [], "resolved": []})
            self.assertEqual(set(resumed["active_codes"]), {"quota_desktop_exhausted", "quota_desktop_stale"})
        recovered = self.step(("ok", 4), github, 8)
        self.assertEqual(recovered["changes"]["resolved"],
                         ["ops:quota_desktop_exhausted", "ops:quota_desktop_stale"])
        self.step(("ok", 4), github, 9)
        self.drain_using_actual_dispatch()
        self.assertEqual(self.delivered, [1, 2, 3, 4])
        self.assertEqual(sum("Восстановлено" in message for message in self.messages), 2)

    def test_pause_without_prior_incident_keeps_github_alerting(self):
        self.plan_pause()
        with patch.object(collector.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, OFF)):
            result = self.step(("stale", None), ("exhausted", 100), 0)
            self.assertEqual(result["active_codes"], ["quota_github_exhausted"])
            self.assertEqual(result["changes"]["raised"], ["ops:quota_github_exhausted"])
            again = self.step(("exhausted", 100), ("ok", 1), 1)
            self.assertEqual(again["changes"], {"raised": [], "resolved": ["ops:quota_github_exhausted"]})

    def test_no_pause_without_safe_intent_and_complete_stopped_unit_evidence(self):
        with patch.object(collector.subprocess, "run") as show:
            self.assertFalse(collector._desktop_quota_paused(self.root))
            marker = self.plan_pause()
            marker.chmod(0o644)
            self.assertFalse(collector._desktop_quota_paused(self.root))
            marker.chmod(0o600)
            marker.write_bytes(b"unknown\n")
            self.assertFalse(collector._desktop_quota_paused(self.root))
            self.plan_pause()
            marker.rename(self.root / "other")
            marker.symlink_to(self.root / "other")
            self.assertFalse(collector._desktop_quota_paused(self.root))
            show.assert_not_called()
            marker.unlink()
            self.plan_pause()
            for bad in ("", OFF.replace("disabled", "enabled"), OFF.replace("disabled", "masked"),
                        OFF.replace("loaded", "not-found"), OFF.replace("inactive", "active"),
                        OFF.replace("success", "exit-code"), OFF.replace("MainPID=0", "MainPID=5"),
                        OFF.split("\n\n")[0], OFF + "Result=success\n", OFF + "x"*2049):
                with self.subTest(data=bad[:120]):
                    show.return_value = subprocess.CompletedProcess([], 0, bad)
                    self.assertFalse(collector._desktop_quota_paused(self.root))
            show.return_value = subprocess.CompletedProcess([], 1, OFF)
            self.assertFalse(collector._desktop_quota_paused(self.root))
            for error in (PermissionError, subprocess.TimeoutExpired("systemctl", 3)):
                show.side_effect = error
                result = self.step(("stale", None), ("ok", 1), 0)
                self.assertNotIn("desktop_quota", result)
                self.assertEqual(result["active_codes"], ["quota_desktop_stale"])

    def test_no_real_sender_or_cloud_api_in_offline_test(self):
        from ops_watch import telegram_sender as sender
        with patch.object(sender, "post_once",
                          side_effect=AssertionError("LIVE_TELEGRAM_DENIED")), \
             patch("ops_watch.telegram_sender._resolve",
                   side_effect=AssertionError("LIVE_NETWORK_DENIED")):
            result = self.step(("ok", 5), ("ok", 5), 0)
            self.assertEqual(result["changes"], {"raised": [], "resolved": []})
            self.drain_using_actual_dispatch()
            self.assertEqual(self.messages, [])


if __name__ == "__main__":
    unittest.main()
