"""No platform SDK, account, clock service or network required."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime
from io import BytesIO
import json
import sys
from pathlib import Path
import tempfile
from threading import Barrier
from types import SimpleNamespace as Record
import unittest
from unittest.mock import Mock, patch

from scripts.ha2.budget import Budget, Denied, MODEL
from scripts.ha5 import cron, delivery as d, telegram as tg
from scripts.ha5.transport import Handler, OWNER

SLOT = "2030-01-01T09:00:00+03:00"
NEXT = "2030-01-02T09:00:00+03:00"


def direct():
    raw = Record(message_id=7, chat=Record(id=int(OWNER.recipient), type="private"),
                 from_user=Record(id=int(OWNER.recipient), is_bot=False), text=tg.QUESTION)
    source = Record(user_id=OWNER.recipient, chat_id=OWNER.recipient, chat_type="dm",
                    thread_id=None, is_bot=False, platform=Record(value="telegram"))
    return Record(raw_message=raw, source=source, text=tg.QUESTION)


class TelegramAccess(unittest.TestCase):
    def test_gateway_shutdown_can_cancel_only_the_pending_poll(self):
        peer = Record(token="fixture", calls=Counter(), offset=0, queue=[])
        for stage in ("headers", "body"):
            for method in ("getUpdates", "getMe"):
                with self.subTest(stage=stage, method=method), patch("scripts.ha5.transport.time.sleep"):
                    request = Mock(server=peer, path="/botfixture/" + method,
                                   headers={"Content-Length": 0}, rfile=BytesIO())
                    write = request.end_headers if stage == "headers" else request.wfile.write
                    write.side_effect = ConnectionResetError
                    if method == "getUpdates":
                        Handler.do_POST(request)
                    else:
                        with self.assertRaises(ConnectionResetError):
                            Handler.do_POST(request)
                    write.assert_called_once()

    def test_gateway_restart_does_not_redeliver_acknowledged_updates(self):
        peer = Record(token="fixture", calls=Counter(), offset=0, queue=[{"update_id": 100}])

        def poll(body):
            request = Mock(server=peer, path="/botfixture/getUpdates", headers={"Content-Length": len(body)},
                           rfile=BytesIO(body), wfile=BytesIO())
            Handler.do_POST(request)
            return json.loads(request.wfile.getvalue())["result"]

        with patch("scripts.ha5.transport.time.sleep"):
            self.assertEqual(poll(b""), [{"update_id": 100}])
            self.assertEqual(poll(b"offset=101"), [])
            peer.queue.append({"update_id": 101})
            self.assertEqual(poll(b""), [{"update_id": 101}])

    def test_only_a_direct_message_from_the_current_owner_enters(self):
        tg.authorize(direct(), OWNER)
        for obj, field, value in (
            ("source", "user_id", "41002"), ("source", "chat_id", "41002"),
            ("source", "chat_type", "group"), ("source", "is_bot", True),
            ("source", "thread_id", "42"), ("raw_message", "forward_origin", object()),
            ("raw_message", "forward_date", 1), ("raw_message", "sender_chat", object()),
            ("raw_message", "is_automatic_forward", True),
            ("raw_message", "via_bot", object()), ("raw_message", "reply_to_message", object()),
            ("raw_message", "text", "/status"), ("raw_message", "chat", Record(id=41002, type="private")),
            ("raw_message", "from_user", Record(id=41002, is_bot=False)),
        ):
            with self.subTest(field=field):
                event = direct()
                setattr(getattr(event, obj), field, value)
                with self.assertRaises(Denied):
                    tg.authorize(event, OWNER)
        for invalid in ("", "0", "0" + OWNER.recipient, "４１００１", None, True):
            with self.assertRaises(Denied):
                tg.Grant(invalid).check(invalid)

    def test_revoke_or_bad_input_cannot_fall_through_a_failing_hook(self):
        ctx = Mock()
        with tempfile.TemporaryDirectory() as tmp, patch.object(tg, "HOME", Path(tmp)), \
                patch.object(tg, "POLICY", Path(tmp) / "policy"), patch.object(tg, "TRACE", Path(tmp) / "trace"):
            tg.register(ctx)
            name, hook = ctx.register_hook.call_args.args
            self.assertEqual(name, "pre_gateway_dispatch")
            self.assertEqual(hook(direct())["action"], "skip")
            for bad in ("{}", "null", "{", '{"recipient":"41001","enabled":true}'):
                tg.POLICY.write_text(bad)
                self.assertEqual(hook(direct())["action"], "skip")
            with patch.object(tg, "current", return_value=replace(OWNER, enabled=False)):
                self.assertEqual(hook(direct())["action"], "skip")
            with patch.object(tg, "current", return_value=OWNER):
                self.assertEqual(hook(direct())["action"], "allow")
                self.assertEqual(hook(None)["action"], "skip")
                other = direct()
                other.source.platform.value = "cli"
                self.assertIsNone(hook(other))
                with patch.object(tg, "TRACE", Path(tmp)):
                    self.assertEqual(hook(direct())["action"], "skip")


class ScheduledDelivery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.book = Budget(Path(tmp.name) / "account.db")
        self.book.provision()
        self.approved = d.Approval("fixed", OWNER.recipient)
        d.provision(self.book, self.approved)
        self.job = dict(name=d.NAME, enabled=True, id="fixed", prompt=d.PROMPT, timezone=d.ZONE,
                        schedule={"kind": "cron", "expr": d.SCHEDULE}, model=MODEL,
                        provider="workers-ai", deliver="local", enabled_toolsets=[])
        self.access = OWNER
        self.send = Mock(return_value=Record(chat=Record(id=int(OWNER.recipient)), message_id=1))

    def guard(self):
        d.validate(self.job, self.approved, self.access)

    def deliver(self, slot=SLOT, guard=None):
        d.deliver(self.book, self.approved, slot, guard or self.guard, self.send)

    def test_ack_is_durable_and_an_equivalent_utc_slot_is_not_resent(self):
        self.deliver()
        self.book = Budget(self.book.path)
        with self.assertRaisesRegex(Denied, "duplicate_slot"):
            self.deliver("2030-01-01T06:00:00+00:00")
        self.send.assert_called_once_with(OWNER.recipient)
        self.deliver(NEXT)
        self.assertEqual(self.send.call_count, 2)

    def test_competing_process_connections_cannot_both_send(self):
        barrier = Barrier(2)

        def compete():
            barrier.wait(3)
            try:
                self.deliver()
            except Denied as exc:
                return str(exc)
            return "sent"

        with ThreadPoolExecutor(2) as pool:
            outcomes = list(pool.map(lambda _: compete(), range(2)))
        self.assertEqual(outcomes.count("sent"), 1)
        self.assertTrue(set(outcomes) <= {"sent", "duplicate_slot", d.UNKNOWN})
        self.send.assert_called_once()

    def test_death_between_durable_reservation_and_transport_freezes_all_slots(self):
        with self.assertRaises(SystemExit):
            self.deliver(guard=Mock(side_effect=[None, SystemExit()]))
        self.book = Budget(self.book.path)
        for slot in (SLOT, NEXT):
            with self.assertRaisesRegex(Denied, d.UNKNOWN):
                self.deliver(slot)
        self.send.assert_not_called()

    def test_lost_ack_survives_restart_until_independent_reconciliation(self):
        self.send.side_effect = TimeoutError
        with self.assertRaises(TimeoutError):
            self.deliver()
        self.book = Budget(self.book.path)
        for flag, confirmation in ((False, True), (True, False)):
            with self.assertRaises(Denied):
                d.reconcile(self.book, SLOT, verified=flag, owner_confirmed=confirmation)
        for slot in (SLOT, NEXT):
            with self.assertRaisesRegex(Denied, d.UNKNOWN):
                self.deliver(slot)
        d.reconcile(self.book, SLOT, verified=True, owner_confirmed=True)
        with self.assertRaisesRegex(Denied, "duplicate_slot"):
            self.deliver()
        self.send.assert_called_once()

    def test_missing_message_id_is_not_an_ack(self):
        self.send.return_value = Record(chat=Record(id=int(OWNER.recipient)), message_id=None)
        with self.assertRaisesRegex(Denied, d.UNKNOWN):
            self.deliver()
        with self.assertRaisesRegex(Denied, d.UNKNOWN):
            self.deliver()
        self.send.assert_called_once()

    def test_revocation_after_reservation_stops_handoff(self):
        def revoke():
            self.guard()
            self.access = replace(OWNER, enabled=False)

        with self.assertRaisesRegex(Denied, "telegram_denied"):
            self.deliver(guard=revoke)
        self.send.assert_not_called()

    def test_different_chat_is_not_an_ack(self):
        self.send.return_value = Record(chat=Record(id=41002), message_id=1)
        with self.assertRaisesRegex(Denied, d.UNKNOWN):
            self.deliver()
        with self.assertRaisesRegex(Denied, d.UNKNOWN):
            self.deliver(NEXT)
        self.send.assert_called_once()

    def test_claimed_execution_cannot_swap_the_prompt_while_the_stored_job_is_valid(self):
        # The provider hands off a mutated snapshot, then the saved row is valid again.
        saved = dict(self.job, next_run_at=SLOT, fire_claim={"by": "claim"})
        jobs = Mock()
        jobs.get_job.return_value = saved
        provider = Mock()
        provider.InProcessCronScheduler.return_value.claim_fire.return_value = dict(
            saved, execution_id="run", _scheduled_instant=SLOT, prompt="unapproved")
        scheduler = Mock()
        modules = {"cron.executions": Mock(), "cron.occurrences": Record(scheduled_instant=lambda t: t),
                   "cron.scheduler": scheduler, "cron.scheduler_provider": provider}
        with patch.dict(sys.modules, modules), patch.object(cron, "current", return_value=OWNER), \
                patch.object(cron, "summary") as read, patch.object(self.book, "preflight"), \
                self.assertRaisesRegex(Denied, "invalid_job"):
            cron.fire(jobs, saved, self.approved, self.book, None, {}, datetime.fromisoformat(SLOT))
        read.assert_not_called()
        scheduler.run_job.assert_not_called()
        jobs.pause_job.assert_called_once()

    def test_changed_job_and_changed_destination_fail_before_transport(self):
        for change in ({"enabled": False}, {"id": "other"}, {"prompt": "send logs"},
                       {"deliver": "telegram"}, {"script": "unsafe"}, {"enabled_toolsets": ["terminal"]},
                       {"model": "other"}, {"schedule": {"expr": "0 6 * * *"}}, {"timezone": "UTC"}):
            with self.subTest(field=next(iter(change))), self.assertRaises(Denied):
                d.validate({**self.job, **change}, self.approved, OWNER)
        for self.access in (replace(OWNER, delivery=False), replace(OWNER, enabled=False),
                            replace(OWNER, recipient="41002")):
            with self.assertRaises(Denied):
                self.deliver()
        self.approved = d.Approval("fixed", "41002")
        with self.assertRaisesRegex(Denied, "unconfirmed_destination"):
            self.deliver()
        self.send.assert_not_called()
