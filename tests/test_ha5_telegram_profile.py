"""Offline contracts for the public, unfilled #1156 examples. Never read a user profile."""

import json
from pathlib import Path
import unittest

from scripts import ha1_candidate as pin
from scripts.ha2 import schedule
from scripts.ha5 import delivery, journal, telegram

EXAMPLES = Path(__file__).resolve().parents[1] / "docs/operations/ha5-telegram"


def unique(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError("duplicate key in public example")
    return dict(pairs)


def example(name):
    return json.loads((EXAMPLES / (name + ".example")).read_text(encoding="utf-8"),
                      object_pairs_hook=unique)


class TelegramPreparation(unittest.TestCase):
    def check_fields(self, actual, expected, section):
        # Distinguish false from 0. Never echo a mistakenly filled credential or recipient to CI.
        self.assertTrue(json.dumps(actual, sort_keys=True) == json.dumps(expected, sort_keys=True),
                        "unexpected public settings in " + section)

    def test_native_profile_has_no_credentials_destination_or_active_transport(self):
        config = example("config.yaml")
        self.check_fields(config.pop("platforms"), {"telegram": {
            "enabled": False, "gateway_restart_notification": False, "typing_indicator": False,
            "extra": {"unauthorized_dm_behavior": "ignore", "dm_policy": "disabled",
                      "group_policy": "disabled", "allow_from": [], "allow_admin_from": ["no-such-admin"],
                      "guest_mode": False, "reactions": False, "disable_link_previews": True,
                      "drop_pending_on_cold_boot": False}}}, "platforms")
        self.check_fields(config, {
            "gateway": {"multiplex_profiles": False}, "webapp": {"enabled": False},
            "platform_toolsets": {"telegram": [], "cron": [], "cli": []},
            "streaming": {"enabled": False},
            "plugins": {"enabled": [], "auto_apply": False, "auto_update_check_hours": 0},
            "tools": {"tool_search": {"enabled": "off"}},
            "memory": {"memory_enabled": False, "user_profile_enabled": False},
            "telemetry": {"shared_metrics": {"enabled": False, "send": False}}}, "profile")

    def test_plan_cannot_preselect_a_bot_consent_or_recipient(self):
        plan = example("pilot.json")
        plan.pop("cron")
        plan.pop("delivery")
        self.check_fields(plan, {
            "profile": "ha5-telegram-1156", "enabled": False, "model_transport": "ha2_loopback_only",
            "engine": {"tag": pin.TAG, "commit": pin.COMMIT, "image": pin.IMAGE},
            "transport": {"platform": "telegram", "dedicated_bot": True, "expected_bot_username": None,
                          "expected_bot_id": None, "token_source": "private_prompt", "mode": "polling",
                          "max_consumers": 1, "require_empty_webhook": True,
                          "require_empty_queue_before_binding": True, "disable_fallback_ips": True},
            "approvals": {"authorize_bot": False, "poll_for_binding": False, "bind_recipient": False,
                          "reply_to_test_text": False, "send_one_summary": False},
            "binding": {"chat_type": "private", "user_id": None, "chat_id": None, "revision": None},
            "dialogue": {"enabled": False, "max_replies": 2, "direct_text_only": True, "max_utf16_units": 4096}},
            "private binding")

    def test_no_default_slot_message_or_second_delivery_route(self):
        plan = example("pilot.json")
        self.check_fields(plan["delivery"], {
            "enabled": False, "source": "ha4_inbox", "synthetic_only": True, "lines": 2,
            "approved_text": None, "occurrence": None, "max_attempts": 1,
            "on_unknown": "pause_until_reconciled", "receipt_store": journal.RECEIPTS.name}, "delivery")
        self.check_fields(plan["cron"], {
            "name": delivery.NAME, "prompt": delivery.PROMPT, "schedule": None, "timezone": delivery.ZONE,
            "paused": True, "repeat": 1, "deliver": "local", "catch_up": False, "jitter_seconds": 0,
            "enabled_toolsets": [], "model": delivery.MODEL, "provider": schedule.PROVIDER}, "cron")

    def test_native_job_shape_for_a_synthetic_minute_matches_the_delivery_guard(self):
        approval = delivery.Approval("fixture", telegram.OWNER.recipient, "2030-01-01T10:27:00+03:00")
        job = example("pilot.json")["cron"]
        job.update(id=approval.job, enabled=not job.pop("paused"),
                   schedule={"kind": "cron", "expr": approval.expression},
                   repeat={"times": job["repeat"], "completed": 0})
        with self.assertRaises(delivery.Denied):
            delivery.validate(job, approval, telegram.OWNER)
        job["enabled"] = True
        delivery.validate(job, approval, telegram.OWNER)
        job["deliver"] = "telegram"
        with self.assertRaises(delivery.Denied):
            delivery.validate(job, approval, telegram.OWNER)
