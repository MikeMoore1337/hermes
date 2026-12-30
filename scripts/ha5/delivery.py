"""One confirmed destination per HA-2 lab account. No timers and no transport of its own."""

from dataclasses import dataclass
from datetime import datetime

from scripts.ha2.budget import Denied, MODEL
from scripts.ha2.schedule import ZONE

NAME = "ha5-owner-inbox"
PROMPT = "Return the supplied owner summary verbatim."
SCHEDULE = "0 9 * * *"
UNKNOWN = "delivery_unknown"


@dataclass(frozen=True)
class Approval:
    """Bound by the synthetic owner outside the conversation, never from a model parameter."""
    job: str
    recipient: str


def validate(job, approval, grant):
    grant.check(approval.recipient, scheduled=True)
    if (job.get("id") != approval.job or job.get("enabled") is not True
            or job.get("name") != NAME or job.get("prompt") != PROMPT
            or job.get("timezone") != ZONE or job.get("deliver") != "local"
            or job.get("model") != MODEL or job.get("provider") != "workers-ai"
            or job.get("enabled_toolsets") != [] or job.get("schedule", {}).get("kind") != "cron"
            or job.get("schedule", {}).get("expr") != SCHEDULE
            or any(job.get(key) for key in ("base_url", "script", "skills", "monitor_script", "origin",
                                            "monitor_url", "workdir", "context_from", "no_agent"))):
        raise Denied("invalid_job")


def instant(occurrence):
    at = datetime.fromisoformat(occurrence)
    if at.utcoffset() is None:
        raise Denied("clock")
    return int(at.timestamp())


def provision(book, approval):
    # Explicit, one-time commissioning. A missing receipt table cannot reset itself on restart.
    with book.transaction() as db:
        db.execute("CREATE TABLE destination(job TEXT PRIMARY KEY, recipient TEXT NOT NULL)")
        db.execute("INSERT INTO destination VALUES(?,?)", (approval.job, approval.recipient))
        db.execute("CREATE TABLE deliveries(slot INTEGER PRIMARY KEY, status TEXT NOT NULL)")


def admit(db, approval, slot):
    if db.execute("SELECT * FROM destination").fetchall() != [(approval.job, approval.recipient)]:
        raise Denied("unconfirmed_destination")
    if db.execute("SELECT 1 FROM deliveries WHERE status != 'sent'").fetchone():
        raise Denied(UNKNOWN)
    if db.execute("SELECT 1 FROM deliveries WHERE slot=?", (slot,)).fetchone():
        raise Denied("duplicate_slot")


def check_slot(book, approval, occurrence):
    with book.transaction() as db:
        admit(db, approval, instant(occurrence))


def deliver(book, approval, occurrence, recheck, send):
    """Commit uncertainty *before* handing off. Any intervening crash blocks all automated resends."""
    slot = instant(occurrence)
    with book.transaction() as db:
        admit(db, approval, slot)
        recheck()
        db.execute("INSERT INTO deliveries VALUES(?,?)", (slot, UNKNOWN))
    # Do not keep a shared quota database transaction open over I/O.
    recheck()
    receipt = send(approval.recipient)
    if (str(receipt.chat.id) != approval.recipient or type(receipt.message_id) is not int
            or receipt.message_id <= 0):
        raise Denied(UNKNOWN)
    with book.transaction() as db:
        changed = db.execute("UPDATE deliveries SET status='sent' WHERE slot=? AND status=?",
                             (slot, UNKNOWN))
        if changed.rowcount != 1:
            raise Denied(UNKNOWN)


def reconcile(book, occurrence, *, verified, owner_confirmed):
    """Lab-only manual reconciliation with a positive receiver receipt. Never schedule a resend."""
    if owner_confirmed is not True or verified is not True:
        raise Denied(UNKNOWN)
    with book.transaction() as db:
        if db.execute("UPDATE deliveries SET status='sent' WHERE slot=? AND status=?",
                      (instant(occurrence), UNKNOWN)).rowcount != 1:
            raise Denied("no_pending_slot")
