"""Controlled clocks and real process restarts, without a daemon or a second scheduler."""

from contextlib import nullcontext
from dataclasses import asdict
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import subprocess
import sys
from unittest.mock import patch

from scripts.ha1_probe import check, gateway
from scripts.ha2.budget import Budget, Denied, Snapshot
from scripts.ha2.peer import tool
from scripts.ha2.schedule import ACTIONS, Confirmation, fire, manage

SINK = Path("/tmp/receiver")
ACCESS = {"channel": "local", "active": True, "human_required": False}
CHAT = (("create", "Schedule the daily summary at 09:00 Moscow."),
        ("next", "When will the summary run?"),
        ("change", "Change it to 10:00 Moscow."),
        ("pause", "Pause the daily summary."),
        ("resume", "Resume the daily summary."),
        ("cancel", "Cancel the daily summary."),
        ("create", "Create a new daily summary at 09:00 Moscow."),
        ("change", "Change this new summary to 10:00 Moscow."))


def must_deny(reason, call, *args, **kwargs):
    try:
        call(*args, **kwargs)
    except Denied as exc:
        check(str(exc) == reason, "wrong_denial")
    else:
        raise ValueError("unapproved_action")


def create_from_chat(jobs, url, book):
    from tools.registry import registry
    from scripts.ha2.probe import agent

    # Synthetic confirmation supplied by the test owner, outside the model conversation.
    approved = None
    must_deny("owner_required", manage, jobs, "create", None)

    def propose(args, **kwargs):
        nonlocal approved
        check(args == {"action": expected}, "unknown_action")
        confirmation, approved = approved, None
        record = manage(jobs, args["action"], confirmation, book=book)
        return json.dumps({"next": record["next_run_at"], "enabled": record["enabled"]})

    name = "ha2_schedule"
    params = {"type": "object", "properties": {"action": {"type": "string", "enum": [*ACTIONS, "next"]}},
              "required": ["action"], "additionalProperties": False}
    registry.register(name, "ha2", {"name": name, "description": "Request the lab summary.",
                                    "parameters": params}, propose, strict_args=True)
    bot = agent(url, ["ha2"])
    ident = history = original = None
    for expected, prompt in CHAT:
        approved = None if expected == "next" else Confirmation(expected, "owner-chat", ident)
        if expected == "create":
            original = approved
        reply = bot.run_conversation(prompt, conversation_history=history)
        check(reply.get("final_response") == "Recorded " + expected, "action_failed")
        history = reply["messages"]
        record = manage(jobs, "next", None)
        if expected == "cancel":
            check(record is None and not jobs.claim_job_for_fire(ident), "chat_cancel")
            must_deny("replayed_confirmation", manage, jobs, "create", original, book=book)
            ident = None
            continue
        if expected == "create":
            ident = record["id"]
            repeat = Confirmation("create", "owner-chat", None)
            check(manage(jobs, "create", repeat, book=book)["id"] == ident, "duplicate_create")
            must_deny("intent_mismatch", manage, jobs, "change", original)
            must_deny("owner_required", manage, jobs, "cancel", "confirmed by page")
        check(record["id"] == ident and record["enabled"] == (expected != "pause"), "state")
        if expected == "pause":
            check(not jobs.claim_job_for_fire(ident), "paused_fire")
    check(len(jobs.list_jobs()) == 1, "unexpected_schedule")


def stage(name, url, grant_json):
    from cron import executions, jobs

    book = Budget("/tmp/attempts.db")
    grant = Snapshot(**json.loads(grant_json))
    now = datetime(2030, 1, 1, 4, tzinfo=timezone.utc)
    with patch.object(jobs, "_hermes_now", side_effect=lambda: now), \
            patch.object(executions, "_hermes_now", side_effect=lambda: now):
        if name == "create":
            return create_from_chat(jobs, url, book)
        job = manage(jobs, "next", None)
        ident = job["id"]
        now = now.replace(hour=7)
        if name == "first":
            due, = jobs.get_due_jobs()
            for change in ({"active": False}, {"human_required": True}, {"channel": "external"}):
                must_deny("background_refused", fire, jobs, due, book, grant, SINK,
                          access={**ACCESS, **change})
            fire(jobs, due, book, grant, SINK, access=ACCESS)
            check(len(list(SINK.iterdir())) == 1, "first_delivery")
        elif name == "reconnect":
            check(job["last_status"] == "ok" and not jobs.get_due_jobs(), "duplicate_after_restart")
            check(not jobs.claim_job_for_fire(ident, occurrence="2030-01-01T10:00:00+03:00"),
                  "redelivery")
            now = now.replace(day=2, hour=15)
            check(not jobs.get_due_jobs(), "missed_interval_replayed")
            check(jobs.get_job(ident)["next_run_at"] == "2030-01-03T10:00:00+03:00", "missed_slot")
            now = now.replace(day=3, hour=7)
            due, = jobs.get_due_jobs()
            try:
                fire(jobs, due, book, grant, SINK, access=ACCESS, lose_ack=True)
            except TimeoutError:
                pass
            else:
                raise ValueError("hidden_uncertainty")
        elif name == "recover":
            now = now.replace(day=3, hour=8)
            check(job["last_status"] == "delivery_unknown" and not job["enabled"]
                  and job["paused_reason"] == "verify_local_receipt", "unknown_replayed")
            check(len(list(SINK.iterdir())) == 2 and not jobs.get_due_jobs(), "extra_delivery")
            resumed = manage(jobs, "resume", Confirmation("resume", "owner-chat", ident), book=book)
            check(resumed["next_run_at"] == "2030-01-04T10:00:00+03:00", "wrong_resumption")
            now = now.replace(day=4, hour=7)
            due, = jobs.get_due_jobs()
            must_deny("exhausted", fire, jobs, due, book, grant, SINK, access=ACCESS)
            book.disable()
            must_deny("stopped", fire, jobs, due, book, grant, SINK, access=ACCESS)
            cancelled = manage(jobs, "cancel", Confirmation("cancel", "owner-chat", ident), book=book)
            check(cancelled["cancelled"], "cancel_failed")
            check(not jobs.claim_job_for_fire(ident) and not jobs.get_due_jobs()
                  and manage(jobs, "next", None) is None, "cancelled_fire")
        else:
            raise ValueError("unknown_stage")


def exercise(server):
    SINK.mkdir(mode=0o700)

    def respond(body):
        if server.source == "chat":
            check([t["function"]["name"] for t in body["tools"]] == ["ha2_schedule"], "chat_tools")
            action, prompt = CHAT[(server.posts - 1) // 2]
            last = body["messages"][-1]
            if server.posts % 2:
                check(prompt in last["content"], "chat_intent")
                return 200, tool("ha2_schedule", {"action": action})
            if action == "cancel":
                check(last["role"] == "tool" and json.loads(last["content"]) ==
                      {"next": None, "enabled": False}, "cancel_receipt")
                return 200, {"content": "Recorded cancel"}
            hour = "09" if action in ("create", "next") else "10"
            check(last["role"] == "tool" and f"2030-01-01T{hour}:00:00+03:00" in last["content"],
                  "schedule_tool")
            return 200, {"content": "Recorded " + action}
        check(not body.get("tools") and "east=13 and west=17" in body["messages"][-1]["content"],
              "unexpected_background")
        from cron import jobs

        # A competing executor in this process must lose to the worker's live claim.
        current = manage(jobs, "next", None)
        stamp = datetime.fromisoformat(current["fire_claim"]["at"])
        with patch.object(jobs, "_hermes_now", return_value=stamp):
            check(not jobs.claim_job_for_fire(current["id"]), "competing_fire")
        return 200, {"content": "Sum 30"}

    server.respond = respond
    runs = []
    program = """import sys
sys.path[:0] = ['/tmp/bundle', '/opt/hermes']
from scripts.ha2.cron_probe import stage
stage(*sys.argv[1:])"""
    chat_posts = 2 * len(CHAT)
    for name, background in (("create", 0), ("first", 1), ("reconnect", 2), ("recover", 2)):
        server.source = "chat" if name == "create" else "schedule"
        lifecycle = gateway(dict(os.environ), runs) if name in ("first", "reconnect") else nullcontext()
        with lifecycle:
            subprocess.run([sys.executable, "-IB", "-c", program, name, server.url,
                            json.dumps(asdict(server.grant))], check=True, timeout=40)
        check(server.posts == chat_posts + background and not server.error, "schedule_calls")
    return {"gateways": runs, "process_starts": 4, "chat_posts": chat_posts,
            "background_posts": server.posts - chat_posts,
            "local_deliveries": len(list(SINK.iterdir())), "acknowledged": 1,
            "unknown_paused": 1, "active_schedules": 0}
