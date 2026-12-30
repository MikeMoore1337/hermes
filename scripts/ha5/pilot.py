"""One owner-confirmed occurrence fired by the running Gateway's built-in ticker."""

import asyncio
from dataclasses import asdict, replace
from datetime import datetime, timedelta, timezone
import json
import os
import time
from unittest.mock import patch
from zoneinfo import ZoneInfo

from scripts.ha1_probe import check
from scripts.ha2.budget import Budget, Denied, MODEL, Snapshot
from . import cron, delivery as d
from .clients import wait_for
from .telegram import HOME, OWNER, current, local_url

# Keep the pilot receipt separate from destructive fault simulations. Both use the same HA-2 quota.
RECEIPTS = HOME / "ha5-pilot.db"


def validate_execution(execution, approval, job, now, access_revision):
    if (execution.source != "builtin" or execution.job_id != approval.job
            or execution.job_name != d.NAME or not execution.execution_id
            or not approval.occurrence or not execution.scheduled_instant
            or d.instant(execution.scheduled_instant) != d.instant(approval.occurrence)
            or not 0 <= now - d.instant(approval.occurrence) < 120):
        raise Denied("unconfirmed_execution")
    access = current()
    d.validate(job, approval, access)
    if access.revision != access_revision:
        raise Denied("access_changed")


def approved_prompt(message, occurrence):
    # v1.1.2 prefixes exactly the built-in hint and the fire's Moscow wall-clock minute.
    # Never re-run prompt assembly here: it can read extra context, skills or a notepad.
    from cron.scheduler_prompt import _CRON_HINT

    start = datetime.fromisoformat(occurrence)
    for minute in (start, start + timedelta(minutes=1)):
        line = f"[CURRENT RUN TIME: {minute:%A, %Y-%m-%d %H:%M} MSK (UTC+03:00)]\n\n"
        if message == _CRON_HINT + line + d.PROMPT:
            return True
    return False


def register(ctx, ready):
    """Both hooks must succeed for this exact native run. Model output never supplies an address."""
    from cron import jobs

    if "HA5_PILOT" not in os.environ:
        return
    config = json.loads(os.environ["HA5_PILOT"])
    approval = d.Approval(**config["approval"])
    grant = Snapshot(**config["grant"])
    peer = {"url": local_url(os.environ["HA5_PEER_URL"]), "token": os.environ["HA5_PEER_SECRET"]}
    ledger = Budget(RECEIPTS)
    prepared = {}

    def guard(run):
        if not ready():
            raise Denied("channel_offline")
        validate_execution(run, approval, jobs.get_job(approval.job), time.time(), config["access_revision"])
        if ctx.cron_delivery_platforms() != ():
            raise Denied("unexpected_destination")

    def before(turn_id, user_message, **kwargs):
        run = ctx.current_cron_execution()
        if not run or run.job_id != approval.job:
            return
        try:
            guard(run)
            if not approved_prompt(user_message, approval.occurrence):
                raise Denied("invalid_prompt")
            d.check_slot(ledger, approval, run.scheduled_instant)
            Budget("/tmp/attempts.db").preflight("schedule", MODEL, grant, int(time.time()))
            text = cron.summary(datetime.fromisoformat(run.scheduled_instant))
            prepared[run.execution_id, turn_id] = text
            return {"context": f"<inbox>{text}</inbox>"}
        except Exception:
            return {"action": "block", "message": "Delivery not authorized"}

    def after(turn_id, assistant_response, **kwargs):
        run = ctx.current_cron_execution()
        if not run or run.job_id != approval.job:
            return
        text = prepared.pop((run.execution_id, turn_id), None)
        if not text or assistant_response != text:
            return

        def recheck():
            guard(run)

        try:
            d.deliver(ledger, approval, run.scheduled_instant, recheck,
                      lambda target: asyncio.run(cron.send(peer, target, text, recheck)))
        except Exception:
            jobs.pause_job(approval.job, reason="inspect_receiver")
            raise

    ctx.register_hook("pre_llm_call", before)
    ctx.register_hook("post_llm_call", after)


def prepare(env, model, peer):
    """Only creation uses a controlled clock. The Gateway itself uses real time."""
    from cron import jobs

    at = datetime.now(timezone.utc).replace(second=0, microsecond=0)
    planned = d.Approval("", OWNER.recipient, at.astimezone(ZoneInfo(d.ZONE)).isoformat())
    with patch.object(jobs, "_hermes_now", return_value=at - timedelta(minutes=1)):
        job = jobs.create_job(d.PROMPT, planned.expression, name=d.NAME, timezone=d.ZONE, repeat=1,
                              deliver="local", model=MODEL, provider="workers-ai", enabled_toolsets=[],
                              catch_up=False, jitter_seconds=0)
    approval = replace(planned, job=job["id"])
    access = current()
    d.validate(job, approval, access)
    check(d.instant(job["next_run_at"]) == int(at.timestamp()), "pilot_slot")
    RECEIPTS.touch(mode=0o600, exist_ok=False)
    d.provision(Budget(RECEIPTS), approval)
    env["HA5_PILOT"] = json.dumps(dict(approval=asdict(approval), grant=asdict(model.grant),
                                        access_revision=access.revision))
    cron.respond_with_summary(model, peer)
    return approval


def observe(approval, peer, model):
    from cron import executions, jobs

    wait_for(lambda: (jobs.get_job(approval.job) or {}).get("state") == "completed", 77)
    job = jobs.get_job(approval.job)
    run = executions.latest_execution(approval.job)
    check(job["last_status"] == "ok" and not job["enabled"] and not job["next_run_at"], "not_terminal")
    check(run["source"] == "builtin" and d.instant(run["scheduled_instant"]) == d.instant(approval.occurrence),
          "pilot_origin")
    check(model.posts == 1 and not model.error, "pilot_posts")
    check(peer.targets == [OWNER.recipient] and peer.messages == [
        cron.summary(datetime.fromisoformat(run["scheduled_instant"]))], "pilot_delivery")
    cron.refused("duplicate_slot", d.check_slot, Budget(RECEIPTS), approval, approval.occurrence)
    model.source = "chat"
    return dict(source=run["source"], zone=d.ZONE, occurrence=approval.occurrence,
                attempts=len(peer.targets), acknowledged=1, active_jobs=0)


def after_restart(approval):
    from cron import jobs

    check(not jobs.claim_job_for_fire(approval.job) and not jobs.get_due_jobs(), "pilot_replay")
    cron.refused("duplicate_slot", d.check_slot, Budget(RECEIPTS), approval, approval.occurrence)
    tomorrow = datetime.fromisoformat(approval.occurrence) + timedelta(days=1)
    cron.refused("unconfirmed_slot", d.check_slot, Budget(RECEIPTS), approval, tomorrow.isoformat())
    check(jobs.remove_job(approval.job), "pilot_cleanup")
