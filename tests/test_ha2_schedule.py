from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock

from scripts.ha2.budget import Budget, Denied, MODEL
from scripts.ha2.schedule import (
    ACTIONS, Confirmation, NAME, PROMPT, PROVIDER, ZONE, authorize_background, manage, receive,
)


class ConfirmedLocalSummaryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.book = Budget(Path(tmp.name) / "account.sqlite")
        self.book.provision()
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
                    manage(self.api, action, intent, book=self.book)
        self.assertEqual({name for name, _, _ in self.api.mock_calls}, {"list_jobs"})

    def test_repeat_create_returns_same_job_and_only_target_is_cancelled(self):
        self.api.list_jobs.return_value.append({"name": "unrelated", "id": "old"})
        record = manage(self.api, "create", Confirmation("create", "owner-chat", None), book=self.book)
        self.assertEqual(record, self.daily)
        self.api.create_job.assert_not_called()
        cancelled = manage(self.api, "cancel", Confirmation("cancel", "owner-chat", "test"),
                           book=self.book)
        self.assertEqual(cancelled, {"cancelled": True, "enabled": False, "next_run_at": None})
        self.api.remove_job.assert_called_once_with("test")

    def test_concurrent_create_consumes_intent_once_and_cannot_replay_after_cancel(self):
        jobs = []
        self.api.list_jobs.return_value = jobs

        def create(*args, **kwargs):
            jobs.append(self.daily)
            return self.daily

        self.api.create_job.side_effect = create
        original = Confirmation("create", "owner-chat", None)

        def attempt(intent):
            try:
                record = manage(self.api, "create", intent, book=Budget(self.book.path))
                return record["id"]
            except Denied as exc:
                return str(exc)

        independent = [Confirmation("create", "owner-chat", None) for _ in range(6)]
        with ThreadPoolExecutor(8) as pool:
            results = list(pool.map(attempt, [original, original, *independent]))
        self.assertEqual(sorted(results), ["replayed_confirmation", *(["test"] * 7)])
        self.api.create_job.assert_called_once()
        manage(self.api, "cancel", Confirmation("cancel", "owner-chat", "test"), book=self.book)
        jobs.clear()
        self.assertEqual(attempt(original), "replayed_confirmation")
        self.api.create_job.assert_called_once()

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
