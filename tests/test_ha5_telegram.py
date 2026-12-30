"""No platform SDK, account, clock service or network required."""

from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, replace
from datetime import datetime
from io import BytesIO
import json
import os
import sys
from pathlib import Path
import tempfile
from threading import Barrier
from types import SimpleNamespace as Record
import unittest
from unittest.mock import Mock, patch

from scripts.ha2.budget import Budget, Denied, MODEL, Snapshot
from scripts.ha5 import channel, cron, delivery as d, pilot, telegram as tg
from scripts.ha5.transport import Handler, OWNER, model_scope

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

    def test_conversation_accepts_plain_text_without_turning_it_into_commands(self):
        for text in ("Добрый день", "Расскажи о расписании", "Почему?\nЧто дальше?", "🙂" * 2048):
            event = direct()
            event.text = event.raw_message.text = text
            tg.authorize(event, OWNER)
        for text in ("", "  ", "\u200b/status", " ／status", "!команда", "/reset", "🙂" * 2049):
            event = direct()
            event.text = event.raw_message.text = text
            with self.subTest(text=text[:12]), self.assertRaises(Denied):
                tg.authorize(event, OWNER)
        for field, value in (("entities", [Record(type="bot_command")]), ("edit_date", 1),
                             ("message_thread_id", 9), ("quote", "quoted")):
            event = direct()
            setattr(event.raw_message, field, value)
            with self.subTest(field=field), self.assertRaises(Denied):
                tg.authorize(event, OWNER)

    def test_swapping_both_the_policy_and_the_chat_does_not_move_the_owner(self):
        event = direct()
        event.source.user_id = event.source.chat_id = "41002"
        event.raw_message.from_user.id = event.raw_message.chat.id = 41002
        with self.assertRaises(Denied):
            tg.authorize(event, replace(OWNER, recipient="41002"))

    def test_the_last_mile_rechecks_each_attempt_and_never_uses_an_external_peer(self):
        fields = {"chat_id": OWNER.recipient, "text": "Добрый день"}
        original = replace(OWNER, delivery=False, revision="a" * 32)
        with patch.object(tg, "current", return_value=original) as read:
            with self.assertRaisesRegex(Denied, "no_current_turn"):
                channel.outbound("sendmessage", fields)
            self.addCleanup(channel.reply_grant.reset, channel.reply_grant.set(original))
            channel.outbound("sendmessage", fields)
            with self.assertRaises(Denied):
                channel.outbound("sendmessage", dict(fields, chat_id=41002))
            read.return_value = replace(original, revision="b" * 32)
            with self.assertRaisesRegex(Denied, "no_current_turn"):
                channel.outbound("sendmessage", fields)
            read.return_value = replace(OWNER, enabled=False)
            for method in ("sendmessage", "sendchataction", "senddocument", "forwardmessage"):
                with self.assertRaises(Denied):
                    channel.outbound(method, fields)
        for url in ("https://127.0.0.1:65536", "https://127.0.0.1:0", "https://example.invalid",
                    "https://127.0.0.1:42/path", "https://localhost:42", "http://127.0.0.1:42"):
            with self.assertRaisesRegex(Denied, "not_local"):
                tg.local_url(url)

    def test_dialogue_rejects_a_multiline_cron_summary_and_individual_text_parts(self):
        digest = "Статус сводки\nКраткое описание инцидента"
        plain = {"messages": [{"role": "user", "content": "Что я спрашивал?"}]}
        model_scope(plain, "fixture", *digest.splitlines())
        for value in (digest, "prefix " + digest, [{"type": "text", "text": digest.splitlines()[1]}],
                      "fixture"):
            with self.subTest(value=value), self.assertRaisesRegex(ValueError, "telegram_scope"):
                model_scope({"messages": [{"content": value}]}, "fixture", *digest.splitlines())
        for marker in (OWNER.recipient, "fixture"):
            with self.assertRaisesRegex(ValueError, "telegram_scope"):
                model_scope({"messages": [{"role": "system", "content": marker}, *plain["messages"]]},
                            "fixture", OWNER.recipient)

    def test_full_request_guard_includes_numeric_ids_and_metadata_keys(self):
        for metadata in ({"chat_id": int(OWNER.recipient)}, {"trace": [int(OWNER.recipient)]},
                         {OWNER.recipient: 1}, {"fixture": True}):
            with self.subTest(metadata=metadata), self.assertRaisesRegex(ValueError, "telegram_scope"):
                model_scope({"metadata": metadata, "messages": []}, "fixture", OWNER.recipient)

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
                        provider="workers-ai", deliver="local", enabled_toolsets=[],
                        catch_up=False, jitter_seconds=0)
        self.access = OWNER
        self.send = Mock(return_value=Record(chat=Record(id=int(OWNER.recipient)), message_id=1))

    def guard(self):
        d.validate(self.job, self.approved, self.access)

    def deliver(self, slot=SLOT, guard=None):
        d.deliver(self.book, self.approved, slot, guard or self.guard, self.send)

    def test_no_inherited_catch_up_or_jitter_even_on_a_valid_destination(self):
        del self.job["jitter_seconds"]  # Stored representation of zero in Hermes v1.1.2.
        self.guard()
        for field, variants in (("catch_up", (True, None, 0, "false")),
                                ("jitter_seconds", (60, -1, None, False, 0.0, "0"))):
            for value in variants:
                job = self.job.copy()
                if field == "catch_up" and value is None:
                    del job[field]
                else:
                    job[field] = value
                with self.subTest(field=field, value=value), self.assertRaisesRegex(Denied, "invalid_job"):
                    d.validate(job, self.approved, OWNER)

    def test_pilot_cannot_expand_a_single_slot_after_reopening_the_ledger(self):
        book = Budget(self.book.path.with_name("pilot.db"))
        book.provision()
        approval = replace(self.approved, occurrence=SLOT)
        d.provision(book, approval)
        self.job["repeat"] = {"times": 1, "completed": 0}
        d.validate(self.job, approval, OWNER)
        d.check_slot(book, approval, "2030-01-01T06:00:00+00:00")
        for changed in (approval, self.approved, replace(approval, occurrence=NEXT)):
            with self.assertRaises(Denied):
                d.deliver(Budget(book.path), changed, NEXT, self.guard, self.send)
        for value in ("2030-01-01T09:00:00.001+03:00", "2030-01-01T09:00:01+03:00"):
            with self.assertRaises(Denied):
                d.check_slot(book, approval, value)
        self.job["repeat"]["times"] = 2
        with self.assertRaises(Denied):
            d.validate(self.job, approval, OWNER)
        self.send.assert_not_called()

    def test_gateway_only_accepts_a_native_run_matching_one_approved_instant(self):
        approval = replace(self.approved, occurrence=SLOT)
        self.job["repeat"] = {"times": 1, "completed": 0}
        fields = dict(source="builtin", job_id=approval.job, job_name=d.NAME,
                      scheduled_instant="2030-01-01T06:00:00+00:00", execution_id="run")
        now = d.instant(SLOT)
        with patch.object(pilot, "current", return_value=OWNER):
            pilot.validate_execution(Record(**fields), approval, self.job, now, OWNER.revision)
            for change in (dict(source="direct"), dict(job_id="other"), dict(job_name="other"),
                           dict(execution_id=""), dict(scheduled_instant=NEXT), dict(scheduled_instant=None)):
                with self.subTest(change=change), self.assertRaisesRegex(Denied, "unconfirmed_execution"):
                    pilot.validate_execution(Record(**{**fields, **change}), approval, self.job, now, OWNER.revision)
            for moment in (now - 1, now + 120):
                with self.assertRaises(Denied):
                    pilot.validate_execution(Record(**fields), approval, self.job, moment, OWNER.revision)

    def test_pilot_needs_both_hooks_same_run_fresh_access_and_unchanged_summary(self):
        ctx = Mock()
        hooks = {}
        ctx.register_hook.side_effect = hooks.__setitem__
        ctx.cron_delivery_platforms.return_value = ()
        approval = replace(self.approved, occurrence=SLOT)
        run = Record(source="builtin", job_id=approval.job, job_name=d.NAME,
                     execution_id="run", scheduled_instant=SLOT)
        ctx.current_cron_execution.return_value = run
        jobs = Mock()
        jobs.get_job.return_value = self.job
        self.job["repeat"] = {"times": 1, "completed": 0}
        ledger = Budget(self.book.path.with_name("pilot.db"))
        ledger.provision()
        d.provision(ledger, approval)
        now = d.instant(SLOT)
        config = dict(approval=asdict(approval), access_revision=OWNER.revision,
                      grant=asdict(Snapshot(now, 5, 10, 0, 1, True)))
        env = dict(HA5_PILOT=json.dumps(config))
        ready = Mock(return_value=True)
        modules = {"cron": Record(jobs=jobs), "cron.scheduler_prompt": Record(_CRON_HINT="hint\n\n")}
        at = datetime.fromisoformat(SLOT)
        prefix = f"hint\n\n[CURRENT RUN TIME: {at:%A, %Y-%m-%d %H:%M} MSK (UTC+03:00)]\n\n"
        prompt = prefix + d.PROMPT
        with patch.dict(os.environ, env), patch.dict(sys.modules, modules), \
                patch.object(pilot, "owner_journal", return_value=ledger), patch.object(pilot.time, "time", return_value=now), \
                patch.object(Budget, "preflight"), patch.object(cron, "summary", return_value="summary") as read, \
                patch.object(pilot, "current", return_value=OWNER) as access, patch.object(cron, "send") as send:
            pilot.register(ctx, ready, {"url": "https://127.0.0.1:42", "token": "fixture"})
            before, after = hooks["pre_llm_call"], hooks["post_llm_call"]
            after("missing", "summary")
            ready.return_value = False
            self.assertEqual(before("missing", prompt)["action"], "block")
            ready.return_value = True
            ctx.cron_delivery_platforms.return_value = ("telegram",)
            self.assertEqual(before("extra", prompt)["action"], "block")
            ctx.cron_delivery_platforms.return_value = ()
            for altered in (d.PROMPT, d.PROMPT + " modified", prompt + " modified",
                            "injected " + prompt, prefix + "other " + d.PROMPT,
                            prompt.replace("09:00", "09:02"), prompt.replace("MSK", "UTC")):
                with self.subTest(altered=altered):
                    self.assertEqual(before("extra", altered)["action"], "block")
            for key, bad in (("jitter_seconds", 60), ("catch_up", True)):
                with patch.dict(self.job, {key: bad}):
                    self.assertEqual(before("changed", prompt)["action"], "block")
            access.return_value = replace(OWNER, revision="b" * 32)
            self.assertEqual(before("reissued", prompt)["action"], "block")
            access.return_value = OWNER
            read.assert_not_called()
            self.assertIn("context", before("one", prompt))
            after("one", "raw log")
            after("one", "summary")
            self.assertIn("context", before("two", prompt))
            run.execution_id = "another"
            after("two", "summary")
            run.execution_id = "run"
            with patch.dict(self.job, jitter_seconds=60), self.assertRaisesRegex(Denied, "invalid_job"):
                after("two", "summary")
            self.assertIn("context", before("three", prompt))
            access.return_value = replace(OWNER, enabled=False)
            with self.assertRaisesRegex(Denied, "telegram_denied"):
                after("three", "summary")
            send.assert_not_called()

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
