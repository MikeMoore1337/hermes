"""One local, durable attempt ledger for the *simulated* Workers Free account.

No production transport, credentials or implicit quota. Provision once outside
agent processes. An ambiguous attempt stays charged, including after a crash.
"""

from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
import sqlite3

MODEL = "@cf/openai/gpt-oss-20b"
SOURCES = {"chat", "child", "schedule"}  # No auxiliary/title/implicit memory path.
OUTCOMES = {"ok", "auth", "quota", "provider", "timeout", "cancelled"}


class Denied(Exception):
    pass


def utc_day(now):
    return datetime.fromtimestamp(now, timezone.utc).date().isoformat()


@dataclass(frozen=True)
class Snapshot:
    observed: int
    attempts: int
    available: int
    protected: int
    per_attempt: int
    free_confirmed: bool

    def limit(self, now):
        if (type(self.observed) is not int or not 0 <= now - self.observed <= 300
                or utc_day(now) != utc_day(self.observed)):
            raise Denied("no_current_grant")
        # A current revocation or unknown measurement fences off earlier grants too.
        values = (self.attempts, self.available, self.protected, self.per_attempt)
        if self.free_confirmed is not True or any(type(x) is not int or x <= 0 for x in values):
            return 0
        # Synthetic upper bound in local units. Never report this as metered cost.
        return max(0, min(self.attempts, (self.available - self.protected) // self.per_attempt))


class Budget:
    def __init__(self, path):
        self.path = Path(path).resolve()

    def provision(self):
        # Explicit commissioning only. A missing ledger must not silently reset.
        self.path.touch(mode=0o600, exist_ok=False)
        with self.transaction() as db:
            db.execute("""CREATE TABLE policy (enabled INTEGER, stopped INTEGER,
                        day TEXT, observed INTEGER, ceiling INTEGER)""")
            db.execute("INSERT INTO policy VALUES(1,0,NULL,NULL,NULL)")
            db.execute("CREATE TABLE confirmations (nonce TEXT PRIMARY KEY NOT NULL)")
            db.execute("""CREATE TABLE attempts (
                day TEXT, source TEXT, outcome TEXT, elapsed_ms INTEGER)""")

    @contextmanager
    def transaction(self):
        db = sqlite3.connect(self.path.as_uri() + "?mode=rw", uri=True, timeout=5)
        try:
            with db:
                db.execute("BEGIN IMMEDIATE")
                yield db
        finally:
            db.close()

    def disable(self):
        with self.transaction() as db:
            db.execute("UPDATE policy SET enabled=0")

    def _admit(self, source, model, grant, now, *, charge):
        if source not in SOURCES or model != MODEL or not isinstance(grant, Snapshot):
            raise Denied("unapproved_route")
        with self.transaction() as db:
            policy = db.execute("SELECT * FROM policy").fetchall()
            if len(policy) != 1 or policy[0][:2] != (1, 0):
                raise Denied("stopped")
            day = utc_day(now)
            last, observed, ceiling = policy[0][2:]
            if last and day < last:
                raise Denied("clock_rollback")
            limit = grant.limit(now)
            if day == last:
                if grant.observed < observed:
                    raise Denied("superseded")
                limit = min(ceiling, limit)
            db.execute("UPDATE policy SET day=?, observed=?, ceiling=?", (day, grant.observed, limit))
            count, = db.execute("SELECT count(*) FROM attempts WHERE day=?", (day,)).fetchone()
            if count < limit:
                if not charge:
                    return
                return db.execute("INSERT INTO attempts VALUES(?,?,'unknown',NULL)",
                                  (day, source)).lastrowid
        # Commit a tighter ceiling even when this particular request was refused.
        raise Denied("exhausted")

    def preflight(self, source, model, grant, now):
        # Skip a scheduled wakeup entirely. The transport must still reserve atomically.
        self._admit(source, model, grant, now, charge=False)

    def reserve(self, source, model, grant, now):
        return self._admit(source, model, grant, now, charge=True)

    def finish(self, ticket, outcome, ms):
        if outcome not in OUTCOMES or type(ms) is not int or ms < 0:
            raise ValueError("invalid_receipt")
        with self.transaction() as db:
            changed = db.execute(
                "UPDATE attempts SET outcome=?, elapsed_ms=? WHERE rowid=? AND outcome='unknown'",
                (outcome, ms, ticket))
            if changed.rowcount != 1:
                raise Denied("duplicate_receipt")
            if outcome != "ok":
                db.execute("UPDATE policy SET stopped=1")

    def report(self):
        with self.transaction() as db:
            db.row_factory = sqlite3.Row
            rows = db.execute("SELECT day, source, outcome, elapsed_ms FROM attempts ORDER BY rowid")
            attempts = [dict(row) for row in rows]
            return {"local_attempts": len(attempts), "receipts": attempts,
                    "provider_neurons": None, "cost": "NOT_MEASURED"}
