"""Owner disposition is an audit record, never a delivery ACK or resend."""
from __future__ import annotations

import sqlite3
import tempfile
import unittest
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import Mock

from ops_watch.core import InputError
from ops_watch.delivery_contract import claim_one, review_exhausted, stats
from ops_watch.state_store import DATABASE, persist
from ops_watch.telegram_sender import send_one

NOW = datetime(2020, 1, 1, tzinfo=UTC)
LATER = NOW + timedelta(hours=1)
BOT = "123456789:" + "X" * 35
CHAT = "123456789"


class ReviewTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        persist(self.directory, [], lambda: [], observed=NOW)
        persist(self.directory, [{"code": "timer_inactive",
                                 "fingerprint": "ops:timer_inactive"}],
                lambda: [], observed=NOW)
        for i in range(5):
            claim_one(self.directory, now=NOW + timedelta(seconds=91 * i))

    def row(self):
        with sqlite3.connect(self.directory / DATABASE) as db:
            return db.execute("SELECT * FROM delivery_receipts WHERE event_id=1").fetchone()

    def test_exact_receipt_preserved_idempotent_and_not_a_delivery(self):
        before = self.row()
        self.assertEqual(review_exhausted(self.directory, (1,), now=LATER), 1)
        self.assertEqual(review_exhausted(self.directory, (1,), now=LATER), 0)
        self.assertEqual(self.row(), before)
        self.assertEqual(stats(self.directory), {
            "total": 1, "acknowledged": 0, "unacknowledged": 1, "exhausted": 1,
        })
        result = stats(self.directory, include_review=True)
        self.assertEqual(result["reviewed_unconfirmed"], 1)
        self.assertEqual(result["unresolved_exhausted"], 0)
        self.assertIsNone(claim_one(self.directory, now=LATER))
        transport = Mock(side_effect=AssertionError("unexpected delivery"))
        self.assertEqual(send_one(self.directory, token=BOT, chat=CHAT, now=LATER,
                                  transport=transport),
                         {"status": "EMPTY_OR_LEASED_WITH_REVIEWED_UNCONFIRMED",
                          "reviewed_unconfirmed": 1})
        transport.assert_not_called()

    def test_invalid_batch_rolls_back_all_dispositions(self):
        with self.assertRaises(InputError):
            review_exhausted(self.directory, (1, 999), now=LATER)
        self.assertEqual(stats(self.directory, include_review=True)["unresolved_exhausted"], 1)

    def test_overlapping_active_lease_cannot_be_reviewed(self):
        with self.assertRaises(InputError):
            review_exhausted(self.directory, (1,), now=NOW + timedelta(seconds=365))

    def test_duplicate_ids_rejected(self):
        with self.assertRaises(InputError):
            review_exhausted(self.directory, (1, 1), now=LATER)

    def test_disposition_mismatch_fails_closed(self):
        review_exhausted(self.directory, (1,), now=LATER)
        with sqlite3.connect(self.directory / DATABASE) as db:
            db.execute("UPDATE delivery_reviews SET lease_until=? WHERE event_id=1",
                       (NOW.isoformat(),))
        with self.assertRaises(InputError):
            stats(self.directory, include_review=True)

    def test_new_recovery_still_sends_once_and_acknowledges(self):
        review_exhausted(self.directory, (1,), now=LATER)
        persist(self.directory, [], lambda: [], observed=LATER)
        transport = Mock(return_value=123)
        now = datetime.now(UTC)
        result = send_one(self.directory, token=BOT, chat=CHAT, now=now,
                          transport=transport)
        self.assertEqual(result["status"], "ACCEPTED_BY_TELEGRAM")
        transport.assert_called_once()
        self.assertEqual(stats(self.directory, include_review=True)["acknowledged"], 1)


if __name__ == "__main__":
    unittest.main()
