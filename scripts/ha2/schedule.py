"""One local, synthetic daily summary. Native cron owns all times and claims."""

from dataclasses import dataclass, field
from datetime import datetime
import os
from pathlib import Path
import secrets
import sqlite3
import time

from scripts.ha2.budget import Budget, Denied, MODEL

NAME = "ha2-daily"
ZONE = "Europe/Moscow"
PROMPT = "Return the synthetic sum of east=13 and west=17."
ACTIONS = ("create", "change", "pause", "resume", "cancel")
PROVIDER = "workers-ai"


@dataclass(frozen=True)
class Confirmation:
    """Host-provided synthetic intent, never a tool argument or extracted from text."""
    action: str
    channel: str
    job_id: str | None
    nonce: str = field(default_factory=lambda: secrets.token_hex(16))


def current_job(jobs):
    current = [j for j in jobs.list_jobs(include_disabled=True) if j["name"] == NAME]
    if len(current) > 1:
        raise Denied("ambiguous_schedule")
    return current[0] if current else None


def manage(jobs, action, confirmation, *, book=None):
    if action == "next":
        return current_job(jobs)
    if action not in ACTIONS or not isinstance(confirmation, Confirmation):
        raise Denied("owner_required")
    if confirmation.action != action or confirmation.channel != "owner-chat":
        raise Denied("intent_mismatch")
    if not isinstance(book, Budget):
        raise Denied("missing_receipt_store")
    # Consume first, even if the process dies after the native mutation. No
    # transaction spans two stores: an uncertain result needs an owner check.
    try:
        with book.transaction() as db:
            db.execute("INSERT INTO confirmations VALUES(?)", (confirmation.nonce,))
    except sqlite3.IntegrityError:
        raise Denied("replayed_confirmation") from None
    # Serialize lookup plus mutation across separate chat workers. No provider
    # access inside this section. Emergency pause/cancel remain quota-free.
    with book.transaction():
        return _apply(jobs, action, confirmation)


def _apply(jobs, action, confirmation):
    current = current_job(jobs)
    ident = current["id"] if current else None
    if confirmation.job_id != (None if action == "create" else ident):
        raise Denied("intent_mismatch")
    if action == "create":
        if current:
            return current
        return jobs.create_job(PROMPT, "0 9 * * *", name=NAME, timezone=ZONE, deliver="local",
                               model=MODEL, provider=PROVIDER, enabled_toolsets=[], catch_up=False,
                               jitter_seconds=0)
    if not ident:
        raise Denied("schedule_absent")
    if action == "change":
        return jobs.update_job(ident, {"schedule": "0 10 * * *"})
    if action == "pause":
        return jobs.pause_job(ident, reason="owner")
    if action == "resume":
        return jobs.resume_job(ident)
    if not jobs.remove_job(ident):
        raise Denied("cancellation_failed")
    return {"cancelled": True, "enabled": False, "next_run_at": None}


def authorize_background(job, *, channel, active, human_required):
    if channel != "local" or active is not True or human_required is not False:
        raise Denied("background_refused")
    if (job.get("name") != NAME or job.get("prompt") != PROMPT or job.get("provider") != PROVIDER
            or job.get("model") != MODEL or job.get("deliver") != "local"
            or job.get("enabled_toolsets") != [] or job.get("timezone") != ZONE
            or any(job.get(key) for key in ("base_url", "script", "skills", "monitor_script",
                                            "monitor_url", "workdir", "context_from", "no_agent"))):
        raise Denied("changed_scope")


def receive(root: Path, occurrence: str, response: str):
    """Exclusive local sink. Never overwrite or re-send an ambiguous delivery."""
    if response != "Sum 30":
        raise Denied("summary_mismatch")
    key = str(int(datetime.fromisoformat(occurrence).timestamp()))
    with (root / key).open("x") as sink:
        sink.write(response)
        sink.flush()
        os.fsync(sink.fileno())


def fire(jobs, job, book, grant, sink, *, access, lose_ack=False):
    from cron.executions import finish_execution
    from cron.occurrences import scheduled_instant
    from cron.scheduler import run_job
    from cron.scheduler_provider import InProcessCronScheduler

    authorize_background(job, **access)
    book.preflight("schedule", MODEL, grant, int(time.time()))
    occurrence = job["next_run_at"]
    claimed = InProcessCronScheduler().claim_fire(job["id"], occurrence=occurrence)
    if not claimed:
        raise Denied("busy")
    owner = claimed["fire_claim"]["by"]
    execution = claimed["execution_id"]
    # Revalidate the actual persisted record after claiming, before any work.
    try:
        authorize_background(claimed, **access)
        if not claimed.get("_scheduled_instant") or claimed["_scheduled_instant"] != scheduled_instant(occurrence):
            raise Denied("wrong_slot")
        ok, _document, answer, _error = run_job(claimed, execution_id=execution)
        if not ok:
            raise Denied("agent_error")
        receive(sink, occurrence, answer)
        if lose_ack:
            raise TimeoutError("lost_local_ack")
    except Exception:
        if jobs.mark_job_run(job["id"], False, status="delivery_unknown", error="verify_local_receipt",
                             expected_fire_owner=owner, execution_id=execution):
            jobs.pause_job(job["id"], reason="verify_local_receipt")
        finish_execution(execution, success=False, error="verify_local_receipt")
        raise
    if not jobs.mark_job_run(job["id"], True, expected_fire_owner=owner, execution_id=execution):
        raise Denied("lost_claim")
    if not finish_execution(execution, success=True):
        raise Denied("missing_receipt")
