"""One native cron claim per slot and Telegram's own one-shot sender, on loopback only."""

import asyncio
from dataclasses import asdict, replace
from datetime import datetime, timezone
import json
import subprocess
import sys
import time
from unittest.mock import patch

from scripts.ha1_probe import check
from scripts.ha2.budget import Budget, Denied, MODEL, Snapshot
from scripts.ha2.schedule import ZONE
from scripts.ha4 import diagnostics as diag, fixtures, inbox
from . import delivery as d, secure
from .telegram import OWNER, current, local_url
from .transport import model_scope, permit


def summary(now):
    # Rebase synthetic source observations only. Never change the quota clock.
    with patch.object(fixtures, "NOW", now), patch.object(diag.cases, "NOW", now):
        diag.stage("incident")
        source = diag.panel(now=now)["diagnostics"]
        answer = inbox.read(source, now)
        diag.compare_text(source, answer)
        return "\n".join(answer.splitlines()[:2])


async def send(peer, target, text, recheck):
    from plugins.platforms.telegram.standalone import _send_telegram_message_with_retry
    from plugins.platforms.telegram.telegram_network import bot_api_urls
    from telegram import Bot

    local_url(peer["url"])
    check(0 < len(text.encode("utf-16-le")) <= 2 * 4096, "outbound_size")

    def guard(method, fields):
        if method != "sendmessage" or str(fields["chat_id"]) != target or fields["text"] != text:
            raise Denied("unexpected_message")
        recheck()

    # The upstream convenience builder can fall back to PTB defaults on an error.
    # Inject both requests explicitly so no default client can contact another host.
    args = (peer["url"], peer["token"], peer["certificate"])
    async with Bot(token=peer["token"], **bot_api_urls({"base_url": peer["url"]}),
                   request=secure.fixture_requests(*args, {"getMe", "sendMessage"}, guard=guard),
                   get_updates_request=secure.fixture_requests(*args, set())) as bot:
        recheck()
        return await _send_telegram_message_with_retry(
            bot, attempts=1, chat_id=int(target), text=text, disable_web_page_preview=True)


def fire(jobs, job, approval, book, grant, peer, now):
    from cron.executions import finish_execution
    from cron.occurrences import scheduled_instant
    from cron.scheduler import run_job
    from cron.scheduler_provider import InProcessCronScheduler

    d.validate(job, approval, current())
    slot = job["next_run_at"]
    check(d.instant(slot) == int(now.timestamp()), "moscow_time")
    d.check_slot(book, approval, slot)
    book.preflight("schedule", MODEL, grant, int(time.time()))
    claimed = InProcessCronScheduler().claim_fire(job["id"], occurrence=slot)
    check(claimed and claimed["_scheduled_instant"] == scheduled_instant(slot), "claim")
    claim = claimed["fire_claim"]["by"]
    execution = claimed["execution_id"]

    def recheck():
        stored = jobs.get_job(approval.job)
        if not stored or (stored.get("fire_claim") or {}).get("by") != claim:
            raise Denied("lost_claim")
        d.validate(stored, approval, current())

    try:
        # The provider's snapshot is what run_job executes, even if the stored row changes back.
        d.validate(claimed, approval, current())
        recheck()
        text = summary(now)
        # No tool, address or credential in the model request. Never send model-selected text.
        ok, _, reply, _ = run_job(claimed, execution_id=execution, extra_prompt=f"<inbox>{text}</inbox>")
        check(ok and reply == text, "background_fidelity")
        d.deliver(book, approval, slot, recheck, lambda target: asyncio.run(send(peer, target, text, recheck)))
    except Exception:
        check(jobs.mark_job_run(approval.job, False, status=d.UNKNOWN, error="inspect_receiver",
                                expected_fire_owner=claim, execution_id=execution), "receipt")
        jobs.pause_job(approval.job, reason="inspect_receiver")
        finish_execution(execution, success=False, error="inspect_receiver")
        raise
    check(jobs.mark_job_run(approval.job, True, expected_fire_owner=claim, execution_id=execution)
          and finish_execution(execution, success=True), "record_success")


def refused(reason, fn, *args):
    try:
        fn(*args)
    except Denied as exc:
        check(str(exc) == reason, "denial_type")
        return
    raise ValueError("unexpected_admission")


def stage(name, peer, grant, verified=False):
    from cron import executions, jobs

    book = Budget("/tmp/attempts.db")
    now = datetime(2030, 1, 1, 5, tzinfo=timezone.utc)
    with patch.object(jobs, "_hermes_now", side_effect=lambda: now), \
            patch.object(executions, "_hermes_now", side_effect=lambda: now):
        if name == "confirm":
            job = jobs.create_job(d.PROMPT, d.SCHEDULE, name=d.NAME, timezone=ZONE, deliver="local",
                                  model=MODEL, provider="workers-ai", enabled_toolsets=[], catch_up=False,
                                  jitter_seconds=0)
            approval = d.Approval(job["id"], OWNER.recipient)
            d.validate(job, approval, current())
            d.provision(book, approval)
            jobs.pause_job(approval.job, reason="owner")
            now = now.replace(hour=6)
            check(not jobs.get_due_jobs() and not jobs.claim_job_for_fire(approval.job), "pause")
            now = now.replace(hour=5)
            jobs.resume_job(approval.job)
            return
        job, = jobs.list_jobs(include_disabled=True)
        ident = job["id"]
        approval = d.Approval(ident, OWNER.recipient)
        now = now.replace(hour=6)
        if name == "normal":
            due, = jobs.get_due_jobs()
            for policy in (replace(OWNER, enabled=False), replace(OWNER, delivery=False),
                           replace(OWNER, recipient="41002")):
                permit(policy)
                refused("telegram_denied", fire, jobs, due, approval, book, grant, peer, now)
            permit(OWNER)
            for changed in (dict(due, catch_up=True), dict(due, jitter_seconds=60)):
                refused("invalid_job", fire, jobs, changed, approval, book, grant, peer, now)
            fire(jobs, due, approval, book, grant, peer, now)
            return
        if name == "lost_ack":
            check(job["last_status"] == "ok" and not jobs.get_due_jobs(), "duplicate")
            slot = now.isoformat()
            check(not jobs.claim_job_for_fire(ident, occurrence=slot), "second_claim")
            refused("duplicate_slot", d.check_slot, book, approval, slot)
            now = now.replace(day=2)
        else:
            now = now.replace(day=2 if name == "disconnect" else 3)
            check(job["last_status"] == d.UNKNOWN and job["enabled"] is False
                  and job["paused_reason"] == "inspect_receiver" and not jobs.get_due_jobs(), "paused")
            refused(d.UNKNOWN, d.check_slot, book, approval, now.isoformat())
            if name == "cancel":
                check(jobs.remove_job(ident) and not jobs.claim_job_for_fire(ident)
                      and not jobs.list_jobs(include_disabled=True), "cancel")
                return
            check(name == "disconnect", "scenario")
            # Only the synthetic owner can reconcile the previous positive receiver observation.
            d.reconcile(book, now.isoformat(), verified=verified, owner_confirmed=True)
            now = now.replace(hour=7)
            jobs.resume_job(ident)
            now = now.replace(day=3, hour=6)
        due, = jobs.get_due_jobs()
        try:
            fire(jobs, due, approval, book, grant, peer, now)
        except Exception as exc:
            from telegram.error import NetworkError
            check(isinstance(exc, NetworkError), "wrong_transport_failure")
        else:
            raise ValueError("missing_ambiguity")


def respond_with_summary(model, peer):
    model.source = "schedule"

    def respond(body):
        last = body["messages"][-1]["content"]
        model_scope(body, peer.token, OWNER.recipient)
        content = last.split("<inbox>", 1)[1].split("</inbox>", 1)[0]
        return 200, {"content": content}

    model.respond = respond


def exercise(model, peer):
    before = model.posts
    respond_with_summary(model, peer)
    current().check(OWNER.recipient, scheduled=True)
    program = """import json, sys
sys.path[:0] = ['/tmp/bundle', '/opt/hermes']
from scripts.ha5.cron import stage, Snapshot
args = json.load(sys.stdin)
stage(args["name"], args["peer"], Snapshot(**args["grant"]), args["verified"])
"""
    counters = {}
    verified = False
    initial = len(peer.targets)
    for name, attempts, deliveries in (("confirm", 0, 0), ("normal", 1, 1), ("lost_ack", 1, 1),
                                       ("disconnect", 1, 0), ("cancel", 0, 0)):
        peer.mode = name
        old, calls = len(peer.messages), len(peer.targets)
        data = dict(name=name, peer=dict(url=peer.url, token=peer.token, certificate=peer.certificate),
                    grant=asdict(model.grant), verified=verified)
        child = subprocess.run([sys.executable, "-IB", "-c", program], input=json.dumps(data),
                               text=True, capture_output=True, timeout=38)
        check(child.returncode == 0, "cron_" + name)
        actual = len(peer.targets) - calls, len(peer.messages) - old
        check(actual == (attempts, deliveries), "transport_counts")
        verified = False
        if deliveries:
            now = datetime(2030, 1, 1 if name == "normal" else 2, 6, tzinfo=timezone.utc)
            verified = peer.messages[-1] == summary(now)
            check(verified, "summary_mismatch")
        counters[name] = {"attempts": actual[0], "delivered": actual[1]}
    check(peer.targets[initial:] == [OWNER.recipient] * 3 and model.posts - before == 3, "cron_totals")
    return {"by_stage": counters, "scheduled_attempts": 3, "scheduled_deliveries": 2,
            "acknowledged": 1, "unknown_paused": 2, "reconciled": 1, "refused_before_read": 5,
            "policy_refusals": 3, "schedule_refusals": 2,
            "restarts_between_stages": 4, "zone": ZONE, "hour": 9, "active_jobs": 0}
