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
    # The Gateway pilot permits exactly one UTC minute. Fault fixtures use the daily schedule.
    occurrence: str | None = None
    binding: str = ""

    @property
    def expression(self):
        if self.occurrence is None:
            return SCHEDULE
        # The lab confirms local wall time with the Europe/Moscow offset at creation.
        at = datetime.fromisoformat(self.occurrence)
        return f"{at.minute} {at.hour} * * *"


def validate(job, approval, grant):
    grant.check(approval.recipient, scheduled=True)
    if approval.binding and grant.binding != approval.binding:
        raise Denied("unbound")
    if not isinstance(job, dict) or not isinstance(job.get("schedule"), dict):
        raise Denied("invalid_job")
    # v1.1.2 normalizes zero jitter to an absent key (cron/jobs_time.py).
    jitter = job.get("jitter_seconds", 0)
    if (job.get("id") != approval.job or job.get("enabled") is not True
            or job.get("name") != NAME or job.get("prompt") != PROMPT
            or job.get("timezone") != ZONE or job.get("deliver") != "local"
            or job.get("model") != MODEL or job.get("provider") != "workers-ai"
            or job.get("enabled_toolsets") != [] or job["schedule"].get("kind") != "cron"
            or job["schedule"].get("expr") != approval.expression
            or job.get("catch_up") is not False
            or type(jitter) is not int or jitter != 0
            or (approval.occurrence is not None and job.get("repeat") != {"times": 1, "completed": 0})
            or any(job.get(key) for key in ("base_url", "script", "skills", "monitor_script", "origin",
                                            "monitor_url", "workdir", "context_from", "no_agent",
                                            "failure_deliver", "attach_to_session"))):
        raise Denied("invalid_job")


def instant(occurrence):
    at = datetime.fromisoformat(occurrence)
    if at.utcoffset() is None or at.second or at.microsecond:
        raise Denied("clock")
    return int(at.timestamp())


def provision(book, approval):
    # Explicit, one-time commissioning. A missing receipt table cannot reset itself on restart.
    with book.transaction() as db:
        db.execute("""CREATE TABLE destination(job TEXT PRIMARY KEY, recipient TEXT NOT NULL,
                    occurrence TEXT, binding TEXT NOT NULL)""")
        db.execute("INSERT INTO destination VALUES(?,?,?,?)", (
            approval.job, approval.recipient, approval.occurrence, approval.binding))
        db.execute("""CREATE TABLE deliveries(slot INTEGER PRIMARY KEY, status TEXT NOT NULL,
                    message_id INTEGER, CHECK (
                     (status IN ('delivery_unknown','confirmed') AND message_id IS NULL) OR
                     (status='sent' AND message_id IS NOT NULL AND message_id > 0)))""")


def admit(db, approval, slot):
    if db.execute("SELECT * FROM destination").fetchall() != [
            (approval.job, approval.recipient, approval.occurrence, approval.binding)]:
        raise Denied("unconfirmed_destination")
    if approval.binding and db.execute("SELECT recipient,revision,active FROM binding").fetchall() != [
            (approval.recipient, approval.binding, 1)]:
        raise Denied("unbound")
    if db.execute("SELECT 1 FROM deliveries WHERE status NOT IN ('sent','confirmed')").fetchone():
        raise Denied(UNKNOWN)
    if approval.occurrence is not None and slot != instant(approval.occurrence):
        raise Denied("unconfirmed_slot")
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
        db.execute("INSERT INTO deliveries(slot,status) VALUES(?,?)", (slot, UNKNOWN))
    # Do not keep a shared quota database transaction open over I/O.
    recheck()
    receipt = send(approval.recipient)
    if (str(receipt.chat.id) != approval.recipient or type(receipt.message_id) is not int
            or receipt.message_id <= 0):
        raise Denied(UNKNOWN)
    with book.transaction() as db:
        changed = db.execute("UPDATE deliveries SET status='sent',message_id=? WHERE slot=? AND status=?",
                             (receipt.message_id, slot, UNKNOWN))
        if changed.rowcount != 1:
            raise Denied(UNKNOWN)


def reconcile(book, occurrence, *, verified, owner_confirmed):
    """Lab-only manual reconciliation with a positive receiver receipt. Never schedule a resend."""
    if owner_confirmed is not True or verified is not True:
        raise Denied(UNKNOWN)
    with book.transaction() as db:
        if db.execute("UPDATE deliveries SET status='confirmed' WHERE slot=? AND status=?",
                      (instant(occurrence), UNKNOWN)).rowcount != 1:
            raise Denied("no_pending_slot")
