"""Publish reduced owner diagnostics through the existing Ops Watch journal.

Only the producer opens the outbox and the private last-success marker. It
does not read the H-01 journal, select a release or assert a restore.
"""
from contextlib import closing
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
from typing import NamedTuple

from ops_watch.core import DESKTOP_QUOTA_CODES, INCIDENT_CODES

MARKER = Path("/var/lib/hermes-main-deploy/last-success.sha")
LIMIT = 50
CODES = sorted(INCIDENT_CODES)
VOCABULARY = sha256("\n".join(CODES).encode("ascii")).hexdigest()
INVALID = (OSError, sqlite3.Error, ValueError, TypeError, KeyError, AttributeError,
           OverflowError, RecursionError)


def timestamp(value):
    if type(value) is not str or len(value) > 40:
        raise ValueError("time")
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if parsed.tzinfo is None:
        raise ValueError("timezone")
    return parsed.astimezone(UTC)


def iso(moment):
    return moment.astimezone(UTC).isoformat().replace("+00:00", "Z")


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("duplicate key")
    return obj


def read_private(path, limit):
    """Check both sides of open, including metadata on hosts without O_NOFOLLOW."""
    if any(p.is_symlink() for p in path.parents):
        raise ValueError("indirect source")
    before = path.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_size > limit:
        raise ValueError("file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    with os.fdopen(os.open(path, flags | getattr(os, "O_BINARY", 0)), "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not os.path.samestat(before, info) or info.st_nlink != 1
                or not stat.S_ISREG(info.st_mode) or not 0 < info.st_size <= limit
                or (os.name == "posix" and (info.st_uid != os.geteuid()
                    or stat.S_IMODE(info.st_mode) != 0o600))):
            raise ValueError("unsafe metadata")
        raw = stream.read(limit + 1)
        if len(raw) != info.st_size:
            raise ValueError("changed file")
        return raw


def _event_id(value):
    if type(value) is not int or not 1 <= value < 2**63:
        raise ValueError("opening")
    return value


def _codes(items):
    if type(items) is not list or len(items) > len(INCIDENT_CODES):
        raise ValueError("current")
    codes = set()
    for item in items:
        code = item["code"]
        if code not in INCIDENT_CODES or code in codes or item["fingerprint"] != "ops:" + code:
            raise ValueError("incident")
        codes.add(code)
    return sorted(codes)


def _ack(row, created, now):
    status, lease, until, attempts, message, at = row
    if (status != "acknowledged" or type(lease) is not str or not re.fullmatch("[0-9a-f]{32}", lease)
            or type(attempts) is not int or not 1 <= attempts <= 5
            or type(message) is not int or message <= 0):
        return None
    try:
        received = timestamp(at)
        if created <= received <= min(now, timestamp(until)):
            return iso(received)
    except INVALID:
        pass
    return None  # An invalid ACK cannot erase the incident itself.


class _Transition(NamedTuple):
    ident: int
    code: str
    phase: str
    created: datetime


def _transition(row, now):
    ident, fingerprint, phase, at = row
    code = fingerprint.removeprefix("ops:")
    created = timestamp(at)
    if (code not in INCIDENT_CODES or fingerprint != "ops:" + code
            or phase not in ("new", "resolved") or created > now):
        raise ValueError("transition")
    return _Transition(_event_id(ident), code, phase, created)


def _prior_opening(db, code, before, start):
    # Seek the immediate predecessor, never search past a resolution for
    # an older 'new'. Adjacent duplicate openings are ambiguous.
    prior = db.execute(
        "SELECT id,fingerprint,phase,created_at FROM events "
        "WHERE fingerprint=? AND id<? ORDER BY id DESC LIMIT 2",
        ("ops:" + code, before)).fetchall()
    if not prior:
        return None
    try:
        opening = _transition(prior[0], start)
        if opening.phase != "new" or opening.created >= start:
            return None
        if len(prior) == 2 and _transition(prior[1], opening.created).phase != "resolved":
            return None
        return opening
    except INVALID:
        # Invalid optional context must not erase the validated recent rows.
        return None


def _history_window(db, now, active, held):
    """Keep the daily transitions and their actual openings in one bounded frame."""
    tail = db.execute("SELECT id,fingerprint,phase,created_at FROM events ORDER BY id DESC LIMIT ?",
                      (LIMIT + 1,)).fetchall()
    rows = [_transition(row, now) for row in reversed(tail[:LIMIT])]
    start = now - timedelta(days=1)
    if len(tail) <= LIMIT:
        return rows, False
    if timestamp(tail[LIMIT][3]) >= start:
        return rows, True

    # Only an expired recovery and its expired opening can give up slots.
    # Remove the opening first so its old recovery cannot close another episode.
    first, last, expired, conflicts = {}, {}, [], set()
    for row in rows:
        first.setdefault(row.code, row)
        prior = last.get(row.code)
        if prior and (prior.created > row.created or prior.phase == row.phase == "new"):
            conflicts.add(row.code)
        if row.phase == "resolved" and row.created < start:
            if prior and prior.phase == "new":
                expired.append(prior)
            expired.append(row)
        last[row.code] = row
    # Preserve contradictory evidence for replay without blocking other codes.
    slots = [row.ident for row in expired if row.code not in conflicts]

    # First protect active issues, then in-window recoveries, then paused
    # context. Replaying a missing opening must never manufacture a recovery.
    needed = [code for code in active if code not in first]
    for code, row in first.items():
        if row.phase != "resolved" or row.created < start or code in conflicts:
            continue
        expected = "new" if code in active or code in held else "resolved"
        if last[code].phase == expected:
            needed.append(code)
    needed.extend(code for code in held if code not in first)
    openings = []
    for code in needed:
        if len(openings) == len(slots):
            break
        opening = _prior_opening(db, code, rows[0].ident, start)
        if opening:
            openings.append(opening)
    omitted = set(slots[:len(openings)])
    return sorted(openings) + [row for row in rows if row.ident not in omitted], False


def incidents(directory, now, *, desktop_paused=False):
    if type(desktop_paused) is not bool:
        raise ValueError("invalid desktop pause")
    path = directory / "incidents.sqlite3"
    meta = path.lstat()
    if (any(p.is_symlink() for p in path.parents) or not stat.S_ISREG(meta.st_mode)
            or meta.st_nlink != 1 or (os.name == "posix" and
            (meta.st_uid != os.geteuid() or stat.S_IMODE(meta.st_mode) != 0o600))):
        raise ValueError("unsafe database")
    with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 32768)
        db.set_progress_handler(lambda: 1, 200000)
        db.execute("BEGIN")
        tables = {r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name IN ('state','events','delivery_receipts')")}
        if not {"state", "events"} <= tables:
            raise ValueError("schema")
        row = db.execute("SELECT findings_json FROM state WHERE id=1").fetchone()
        if not row:
            raise ValueError("no current state")
        unresolved = _codes(json.loads(row[0], object_pairs_hook=unique))
        held = [c for c in unresolved if c in DESKTOP_QUOTA_CODES] if desktop_paused else []
        active = [c for c in unresolved if c not in held]
        # persist() can leave SQLite byte-identical across successful quiet
        # ticks. Bind its current set to the collector's atomic heartbeat.
        heartbeat = directory / "findings.json"
        observed = heartbeat.lstat()
        findings = json.loads(read_private(heartbeat, 32768), object_pairs_hook=unique)
        if (_codes(findings) != active or not os.path.samestat(observed, heartbeat.lstat())
                or not os.path.samestat(meta, path.lstat())):
            raise ValueError("inconsistent observation")
        rows, more = _history_window(db, now, active, held)
        events, seen_acks = [], set()
        for ident, code, phase, created in rows:
            ack = None
            if "delivery_receipts" in tables:
                receipt = db.execute(
                    "SELECT status,lease_token,lease_until,attempts,telegram_message_id,acknowledged_at "
                    "FROM delivery_receipts WHERE event_id=?", (ident,)).fetchone()
                if receipt:
                    ack = _ack(receipt, created, now)
                    if ack is not None:
                        if receipt[4] in seen_acks:
                            ack = None  # One Telegram message cannot acknowledge two transitions.
                        seen_acks.add(receipt[4])
            events.append(dict(id=ident, code=code, phase=phase, at=iso(created), ack=ack))
    result = dict(observed_at=iso(datetime.fromtimestamp(observed.st_mtime, UTC)),
                  active=active, events=events, more=more)
    if desktop_paused:
        result["paused_desktop"] = held  # Empty still records an intentional pause.
    return result


def _micros(at):
    delta = timestamp(at) - datetime(1970, 1, 1, tzinfo=UTC)
    return delta // timedelta(microseconds=1)


def _compact(ops):
    # Signed, one-based vocabulary index denotes opening (+) or recovery (-).
    # At most 50 transitions fit in one journalctl JSON field (< 4096 bytes).
    events = [[e["id"], (CODES.index(e["code"])+1) * (1 if e["phase"] == "new" else -1),
               _micros(e["at"]), _micros(e["ack"]) if e["ack"] else None]
              for e in ops["events"]]
    result = dict(observed_at=ops["observed_at"], active=[CODES.index(c)+1 for c in ops["active"]],
                  events=events, more=ops["more"], vocabulary=VOCABULARY)
    if "paused_desktop" in ops:
        result["paused_desktop"] = [CODES.index(c)+1 for c in ops["paused_desktop"]]
    return result


def handoff(directory, now, *, marker=MARKER, successful=True, desktop_paused=False):
    """Emit only allowlisted facts. Neither source can suppress the other."""
    record = dict(schema="hermes-ops-handoff-v1", observed_at=iso(now), ops=None, source_sha=None)
    try:
        raw = read_private(marker, 41)
        if re.fullmatch(rb"[0-9a-f]{40}\n?", raw):
            record["source_sha"] = raw.strip().decode("ascii")
    except INVALID:
        pass
    if successful:
        try:
            record["ops"] = _compact(incidents(directory, now, desktop_paused=desktop_paused))
        except INVALID:
            pass
    line = json.dumps(record, separators=(",", ":"), allow_nan=False)
    if len(line) > 4000:
        record["ops"] = None
        return json.dumps(record, separators=(",", ":"))
    return line
