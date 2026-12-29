"""Offline admission tests. No Docker or provider credentials required."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from scripts.ha2.budget import Budget, Denied, MODEL, Snapshot


class SharedBudgetTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "account.sqlite"
        self.now = int(datetime(2026, 12, 29, 23, 59, tzinfo=timezone.utc).timestamp())
        self.grant = Snapshot(self.now, 10, 100, 80, 5, True)
        self.book = Budget(self.path)
        self.book.provision()

    def test_parallel_chats_children_and_schedules_share_four_attempts(self):
        def request(source):
            try:
                return Budget(self.path).reserve(source, MODEL, self.grant, self.now)
            except Denied as exc:
                self.assertEqual(str(exc), "exhausted")

        with ThreadPoolExecutor(max_workers=8) as pool:
            tickets = list(pool.map(request, ["chat", "child", "schedule"] * 8))
        self.assertEqual(sorted(filter(None, tickets)), [1, 2, 3, 4])
        # A fresh connection, a bigger allowance and a lost reply must not refund reservations.
        with self.assertRaises(Denied):
            Budget(self.path).reserve("chat", MODEL, replace(self.grant, available=200), self.now)
        report = self.book.report()
        self.assertEqual(report["local_attempts"], 4)
        self.assertEqual({r["outcome"] for r in report["receipts"]}, {"unknown"})
        self.assertIsNone(report["provider_neurons"])
        self.assertEqual(report["cost"], "NOT_MEASURED")

    def test_utc_rollover_requires_fresh_authorization_and_rejects_rewind(self):
        tomorrow = self.now + 60
        self.book.reserve("chat", MODEL, self.grant, self.now)
        with self.assertRaises(Denied):
            self.book.reserve("chat", MODEL, self.grant, tomorrow)
        self.book.reserve("child", MODEL, replace(self.grant, observed=tomorrow), tomorrow)
        with self.assertRaises(Denied):
            self.book.reserve("chat", MODEL, self.grant, self.now)

    def test_denial_persists_the_tighter_snapshot_across_restart(self):
        self.book.reserve("chat", MODEL, self.grant, self.now)
        tighter = replace(self.grant, observed=self.now + 1, available=self.grant.protected)
        with self.assertRaisesRegex(Denied, "exhausted"):
            self.book.preflight("schedule", MODEL, tighter, self.now + 1)
        other = Budget(self.path)
        with self.assertRaisesRegex(Denied, "superseded"):
            other.reserve("child", MODEL, self.grant, self.now + 2)
        with self.assertRaisesRegex(Denied, "exhausted"):
            other.reserve("chat", MODEL, replace(self.grant, observed=self.now + 2), self.now + 2)
        self.assertEqual(other.report()["local_attempts"], 1)

    def test_unknown_stale_paid_or_protected_quota_stops_before_transport(self):
        for grant in (None, replace(self.grant, free_confirmed=1),
                      replace(self.grant, observed=self.now - 301), replace(self.grant, attempts=0),
                      replace(self.grant, observed=self.now + 1), replace(self.grant, available=84),
                      replace(self.grant, per_attempt=None), replace(self.grant, protected=-1)):
            with self.subTest(grant=grant), self.assertRaises(Denied):
                self.book.reserve("chat", MODEL, grant, self.now)
        for source in ("title", "memory", "auxiliary", "untrusted"):
            with self.assertRaises(Denied):
                self.book.reserve(source, MODEL, self.grant, self.now)
        with self.assertRaises(Denied):
            self.book.reserve("chat", "other", self.grant, self.now)
        self.assertEqual(self.book.report()["local_attempts"], 0)

    def test_each_failure_is_terminal_even_after_restart(self):
        for outcome in ("auth", "quota", "provider", "timeout"):
            with self.subTest(outcome=outcome):
                book = Budget(self.path.with_name(outcome))
                book.provision()
                ticket = book.reserve("schedule", MODEL, self.grant, self.now)
                book.finish(ticket, outcome, 50)
                with self.assertRaises(Denied):
                    book.finish(ticket, "ok", 1)
                with self.assertRaises(Denied):
                    Budget(book.path).reserve("chat", MODEL, self.grant, self.now)
                self.assertEqual(book.report()["local_attempts"], 1)

    def test_missing_and_disabled_ledgers_do_not_reset(self):
        with self.assertRaises(sqlite3.OperationalError):
            Budget(self.path.with_name("lost")).reserve("chat", MODEL, self.grant, self.now)
        self.book.disable()
        with self.assertRaises(FileExistsError):
            self.book.provision()
        with self.assertRaises(Denied):
            Budget(self.path).reserve("chat", MODEL, self.grant, self.now)
