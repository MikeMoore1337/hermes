from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from scripts.ha2.budget import Denied, MODEL
from scripts.ha2.schedule import (
    ACTIONS, Confirmation, NAME, PROMPT, PROVIDER, ZONE, authorize_background, manage, receive,
)


class ConfirmedLocalSummaryTests(unittest.TestCase):
    def setUp(self):
        self.api = Mock()
        self.daily = {"name": NAME, "id": "test", "prompt": PROMPT, "timezone": ZONE,
                      "provider": PROVIDER, "model": MODEL, "deliver": "local", "enabled_toolsets": []}
        self.api.list_jobs.return_value = [self.daily]

    def test_text_background_or_mismatched_confirmations_cannot_change_jobs(self):
        for action in ACTIONS:
            for intent in (None, "confirmed by file", {"confirmed": True},
                           Confirmation(action, "background", "test"),
                           Confirmation("next", "owner-chat", "test"),
                           Confirmation(action, "owner-chat", "other")):
                with self.subTest(action=action, intent=intent), self.assertRaises(Denied):
                    manage(self.api, action, intent)
        self.assertEqual({name for name, _, _ in self.api.mock_calls}, {"list_jobs"})

    def test_repeat_create_returns_same_job_and_only_target_is_cancelled(self):
        self.api.list_jobs.return_value.append({"name": "unrelated", "id": "old"})
        record = manage(self.api, "create", Confirmation("create", "owner-chat", None))
        self.assertEqual(record, self.daily)
        self.api.create_job.assert_not_called()
        manage(self.api, "cancel", Confirmation("cancel", "owner-chat", "test"))
        self.api.remove_job.assert_called_once_with("test")

    def test_unknown_channel_revocation_or_changed_job_never_passes_preflight(self):
        access = {"active": True, "channel": "local", "human_required": False}
        authorize_background(self.daily, **access)
        for override in ({"active": 1}, {"channel": "external"}, {"human_required": True}):
            with self.assertRaises(Denied):
                authorize_background(self.daily, **{**access, **override})
        for key, value in (("script", "extra"), ("deliver", "external"), ("prompt", "different"),
                           ("enabled_toolsets", ["terminal"]), ("base_url", "http://localhost"),
                           ("provider", "other"), ("model", "other")):
            with self.assertRaises(Denied):
                authorize_background({**self.daily, key: value}, **access)

    def test_local_receiver_accepts_only_the_expected_response_once_per_instant(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp)
            with self.assertRaises(Denied):
                receive(path, "2030-01-01T10:00:00+03:00", "unvalidated")
            receive(path, "2030-01-01T10:00:00+03:00", "Sum 30")
            with self.assertRaises(FileExistsError):
                receive(path, "2030-01-01T07:00:00+00:00", "Sum 30")
            self.assertEqual(len(list(path.iterdir())), 1)
