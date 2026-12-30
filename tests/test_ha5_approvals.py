"""Independent owner decisions and one-shot HTTP guards. No external sockets."""

import asyncio
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
import json
import os
from pathlib import Path
import secrets
import tempfile
import threading
import time
import unittest
from unittest.mock import Mock, patch
from zoneinfo import ZoneInfo

from scripts.ha2.budget import Denied, Snapshot
from scripts.ha5_operator import disk_mount
from scripts.ha5 import approved, delivery as d, operator, secure, transport
from scripts.ha5.journal import Journal

BOT = "67891"
CHAT = "43123"
NAME = "synthetic_bot"
TEXT = "Synthetic inbox\nSynthetic status"


@unittest.skipUnless(os.name == "posix", "POSIX owner terminal and private SQLite state")
class Permissions(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.book = Journal(Path(folder.name))
        self.console = Mock()
        self.socket = self.enterContext(patch("http.client.HTTPSConnection"))
        self.enterContext(patch("socket.getaddrinfo", side_effect=AssertionError("network")))
        self.enterContext(patch("scripts.ha5.approved.os.write"))
        self.enterContext(patch("scripts.ha5.cron.summary", return_value=TEXT))
        self.check = self.enterContext(patch.object(secure, "check_bot"))
        with patch.object(secure, "context"):
            self.wire = secure.Transport(secure.OFFICIAL, BOT + ":" + secrets.token_urlsafe(27))
        self.args = (self.console, self.wire, NAME, self.book)
        self.at = datetime.fromtimestamp((int(time.time() // 60) + 2) * 60, ZoneInfo(d.ZONE))

    def test_a_mount_point_alone_is_not_a_persistent_journal(self):
        prefix = b"22 1 8:32 / /var/tmp rw,nosuid shared:5 - "
        disk = prefix + b"ext4 /dev/test rw\n"
        with patch("os.path.ismount", return_value=True), patch.object(Path, "read_bytes") as mounts:
            for entry in (b"", disk * 2, disk.replace(b"/var/tmp", b"/tmp"),
                          prefix + b"tmpfs tmpfs rw", prefix + b"ramfs ramfs rw",
                          prefix + b"overlay overlay rw"):
                mounts.return_value = entry
                self.assertFalse(disk_mount())
            mounts.return_value = disk
            self.assertTrue(disk_mount())
            for path in (b"/var/tmp/ha5-telegram-1156", b"/var/tmp/ha5-telegram-1156/ha5-pilot.db"):
                mounts.return_value = disk + b"23 22 0:94 / " + path + b" rw - tmpfs tmpfs rw\n"
                self.assertFalse(disk_mount())

    def test_utc_rollover_after_send_consumes_binding_even_before_cron_startup(self):
        self.book.bind(BOT, CHAT)
        now = int(datetime(2026, 12, 31, 2, 59, tzinfo=ZoneInfo(d.ZONE)).timestamp())
        self.console.ask.side_effect = ["2026-12-31 03:00", "SEND " + CHAT]
        with (patch.dict(os.environ), patch("time.time", return_value=now),
              patch.object(operator.ha5_auth, "identify", return_value=(BOT, NAME, self.wire)),
              patch.object(operator.probe, "configure"), patch.object(operator.cron.diag, "LAB"),
              patch.object(operator, "account") as account):
            account.return_value.__enter__.return_value.grant = Snapshot(now, 1, 10, 1, 1, True)
            with self.assertRaisesRegex(Denied, "no_current_grant"):
                operator.run("--summary", self.console, self.book)
        with self.assertRaises(Denied):
            self.book.active(BOT)
        self.socket.assert_not_called()

    def test_only_one_session_and_revocation_never_needs_network(self):
        with operator.exclusive(self.book):
            with self.assertRaises(BlockingIOError), operator.exclusive(self.book):
                self.fail("parallel owner")
        self.book.bind(BOT, CHAT)
        self.console.ask.side_effect = [BOT, "REVOKE " + BOT]
        operator.run("--revoke", self.console, self.book)
        with self.assertRaises(Denied):
            self.book.active(BOT)
        self.socket.assert_not_called()

    def test_identity_poll_and_binding_permissions_are_not_interchangeable(self):
        for inputs in (["AUTH"], ["POLL " + CHAT], ["POLL " + BOT, "SEND " + CHAT]):
            poll = approved.Poll(*self.args)
            self.console.ask.side_effect = inputs
            with self.assertRaises(Denied):
                poll.begin()
            with self.assertRaises(Denied):
                self.wire.post("getUpdates", permit=poll)
        poll = approved.Poll(*self.args)
        self.console.ask.side_effect = ["POLL " + BOT, "BIND"]
        poll.begin()
        for method in ("sendMessage", "deleteWebhook", "sendChatAction", "setWebhook"):
            with self.assertRaises(Denied):
                self.wire.post(method, permit=poll)
        with self.assertRaises(Denied):
            self.wire.post("getUpdates", b"offset=-1", permit=poll)
        with self.assertRaises(Denied):
            asyncio.run(poll.execute({"offset": "-1"}))
        fields, guard = poll.request()
        self.assertEqual(fields, {"limit": 2, "offset": 0, "timeout": 2})
        poll.pairing.expires = time.monotonic() - 1
        with self.assertRaises(Denied):
            guard()
        self.assertFalse(self.book.path.exists())
        self.socket.assert_not_called()

    def test_no_binding_from_foreign_update_or_lost_confirmation(self):
        poll = approved.Poll(*self.args)
        self.console.ask.side_effect = ["POLL " + BOT, "BIND"]
        poll.begin()
        for change in ({"text": "/command"}, {"chat": -1, "kind": "group"}, {"forwarded": True},
                       {"user": 123}, {"user": True}, {"user": -1, "chat": -1}):
            update = transport.update(101, **({"text": poll.pairing.code} | change))
            with patch.object(self.wire, "post", return_value=json.dumps({"result": [update]})):
                with self.assertRaises(Denied):
                    asyncio.run(poll.execute({}))
            self.assertIsNone(poll.candidate)
        start = transport.update(100, text="/start")
        with patch.object(self.wire, "post", return_value=json.dumps({"result": [start]})):
            self.assertEqual(json.loads(asyncio.run(poll.execute({})))["result"], [])
        self.assertFalse(poll.offset or poll.candidate or self.book.path.exists())
        wrong = transport.update(101, user=123, chat=123, text=poll.pairing.code)
        with patch.object(self.wire, "post", return_value=json.dumps({"result": [start, wrong]})):
            with self.assertRaises(Denied):
                asyncio.run(poll.execute({}))
        poll.candidate = 101
        poll.close()
        with self.assertRaises(Denied):
            poll.request()
        self.assertFalse(self.book.path.exists())

    def test_binding_alone_cannot_schedule_or_read_updates(self):
        self.book.bind(BOT, CHAT)
        for reply in ("AUTH", "BIND", "POLL " + BOT, "SEND " + BOT, "SEND"):
            permit = approved.Summary(*self.args)
            self.console.ask.return_value = reply
            with self.assertRaises(Denied):
                permit.begin(self.at)
            with self.assertRaises(Denied):
                self.wire.post("sendMessage", permit=permit)
            with self.assertRaises(Denied):
                self.wire.post("getUpdates", permit=permit)
        with self.book.transaction(read=True) as db:
            self.assertFalse(db.execute("SELECT 1 FROM sqlite_schema WHERE name='destination'").fetchall())
        self.socket.assert_not_called()

    def prepare(self):
        self.book.bind(BOT, CHAT)
        permit = approved.Summary(*self.args)
        self.console.ask.return_value = "SEND " + CHAT
        permit.begin(self.at)
        permit.approval = replace(permit.approval, job="one-native-job")
        d.provision(self.book, permit.approval)
        permit.recheck = Mock()
        return permit

    def pending(self, permit):
        with self.book.transaction() as db:
            db.execute("INSERT INTO deliveries(slot,status) VALUES (?,?)", (int(self.at.timestamp()), d.UNKNOWN))

    def test_exact_time_target_text_and_pending_receipt_are_required(self):
        permit = self.prepare()
        for delta in (-1, 60):
            with patch("time.time", return_value=self.at.timestamp() + delta), self.assertRaises(Denied):
                permit.request()
        with patch("time.time", return_value=self.at.timestamp()):
            for fields in ({"chat_id": BOT, "text": TEXT}, {"chat_id": CHAT, "text": TEXT + "!"}):
                with self.assertRaises(Denied):
                    asyncio.run(permit.execute(fields))
            fields, guard = permit.request()
            self.assertEqual(fields, {"chat_id": CHAT, "text": TEXT, "link_preview_options": '{"is_disabled":true}'})
            with self.assertRaises(Denied):
                guard()
            self.pending(permit)
            self.book.revoke(permit.approval.binding)
            with self.assertRaises(Denied):
                guard()
        self.socket.assert_not_called()

    def test_single_attempt_even_for_simultaneous_callbacks_and_a_restart(self):
        permit = self.prepare()
        self.pending(permit)
        barrier = threading.Barrier(2)
        with patch("time.time", return_value=self.at.timestamp()):
            def claim():
                _, guard = permit.request()
                barrier.wait(timeout=5)
                try:
                    guard()
                    return 1
                except Denied:
                    return 0

            with ThreadPoolExecutor(2) as pool:
                self.assertEqual(sum(f.result() for f in [pool.submit(claim), pool.submit(claim)]), 1)
        self.assertTrue(permit.spent)
        with self.assertRaises(Denied):
            approved.Summary(*self.args).begin(self.at)
        with self.assertRaisesRegex(Denied, "delivery_unknown"):
            d.check_slot(Journal(self.book.directory), permit.approval, self.at.isoformat())
        self.socket.assert_not_called()

    def test_cancellation_during_tls_and_cross_bot_use_are_denied(self):
        permit = self.prepare()
        self.pending(permit)
        with patch.object(secure, "context"):
            wrong = secure.Transport(secure.OFFICIAL, "56789:" + secrets.token_urlsafe(27))
        with patch("time.time", return_value=self.at.timestamp()):
            with self.assertRaises(Denied):
                wrong.post("sendMessage", permit=permit)
            self.socket.assert_not_called()
            self.socket.return_value.connect.side_effect = permit.close
            with self.assertRaisesRegex(Denied, "https_failed"):
                self.wire.post("sendMessage", permit=permit)
        self.socket.return_value.request.assert_not_called()

    def test_ack_requires_a_private_chat_exact_text_and_positive_integer_id(self):
        permit = self.prepare()
        fields = {"chat_id": CHAT, "text": TEXT}
        good = {"message_id": 1, "chat": {"id": int(CHAT), "type": "private"}, "text": TEXT}
        with patch("time.time", return_value=self.at.timestamp()):
            for change in ({"chat": {"id": int(BOT), "type": "private"}},
                           {"chat": {"id": int(CHAT), "type": "group"}},
                           {"text": "changed"}, {"message_id": 0}, {"message_id": True}):
                with patch.object(self.wire, "post", return_value=json.dumps({"result": good | change})):
                    with self.assertRaises(Denied):
                        asyncio.run(permit.execute(fields))
