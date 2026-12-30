"""Hermes root filesystem only. No release admission, commands or cleanup."""
from contextlib import closing
from datetime import timedelta
import math
import re
import sqlite3
from statistics import median

from control_center.diagnostic_data import INVALID, iso, timestamp
from control_center.diagnostic_release import RESERVE, disk

WINDOW = timedelta(hours=6)
MIN_SPAN = 3 * 3600
HORIZON = 24 * 3600
MAX_ROWS = 400


def _key(at):
    # Fixed fractional precision keeps SQLite ordering valid at whole seconds.
    return at.isoformat(timespec="microseconds")


def _rows(db, at):
    return db.execute(
        "SELECT observed_at, total_bytes, available_bytes, warning FROM hermes_disk "
        "WHERE observed_at >= ? ORDER BY observed_at DESC LIMIT ?",
        (_key(at - WINDOW), MAX_ROWS + 1)).fetchall()


def record(db, observed, total, free):
    """Same transaction as samples. Old writers still insert exactly five fields."""
    at = timestamp(observed)
    db.execute("CREATE TABLE IF NOT EXISTS hermes_disk (observed_at TEXT PRIMARY KEY, "
               "total_bytes INTEGER NOT NULL, available_bytes INTEGER NOT NULL, "
               "warning INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID")
    last = db.execute("SELECT warning FROM hermes_disk ORDER BY observed_at DESC LIMIT 1").fetchone()
    db.execute("INSERT INTO hermes_disk(observed_at,total_bytes,available_bytes) VALUES(?,?,?)",
               (_key(at), total, free))
    rows = _rows(db, at)
    # Preserve the last unresolved ordinary-use warning across gaps and jumps.
    # A release plan is temporary and must never set this flag.
    prior = last and last[0] == 1
    try:
        trend = _trend(rows, at, total, free)
    except INVALID:
        trend = _unknown("invalid_history")
    if free < RESERVE or trend["status"] == "risk" or (prior and trend["status"] == "unknown"):
        db.execute("UPDATE hermes_disk SET warning=1 WHERE observed_at=?", (_key(at),))
    db.execute("DELETE FROM hermes_disk WHERE observed_at < ?", (_key(at - WINDOW),))


def _unknown(reason):
    return dict(status="unknown", reason=reason, bytes_per_hour=None,
                seconds_to_reserve=None, horizon_seconds=HORIZON)


def _trend(rows, at, total, free):
    if not rows or rows[0][:3] != (_key(at), total, free):
        return _unknown("snapshot_mismatch")
    if len(rows) > MAX_ROWS:
        return _unknown("too_many_samples")
    rows = list(reversed(rows))
    points = []
    for stamp, size, available, warning in rows:
        moment = timestamp(stamp)
        if (type(size) is not int or type(available) is not int or not 0 <= available <= size
                or warning not in (0, 1) or stamp != _key(moment)):
            return _unknown("invalid_history")
        if size != total:
            return _unknown("capacity_changed")
        points.append((moment, available))
    span = (at - points[0][0]).total_seconds()
    result = dict(start=iso(points[0][0]), end=iso(at), samples=len(rows), span_seconds=int(span))
    if span < MIN_SPAN:
        return dict(result, **_unknown("short_history"))

    # Rates between half-hour anchors smooth minute-level writes. A single
    # large copy or deletion must not be extrapolated to a full day.
    anchor, base = points[0]
    changes, rates = [], []
    for (before, previous), (current, value) in zip(points, points[1:]):
        if not 30 <= (current - before).total_seconds() <= 180:
            return dict(result, **_unknown("irregular_interval"))
        changes.append(abs(value - previous))
        elapsed = (current - anchor).total_seconds()
        if elapsed >= 1800:
            rates.append((value - base) * 3600 / elapsed)
            anchor, base = current, value
    if len(changes) * 60 < 0.8 * span:
        return dict(result, **_unknown("sparse_history"))
    largest = max(changes)
    if largest > max(64 << 20, 10 * median(changes)) or (largest and largest * 2 >= sum(changes)):
        return dict(result, **_unknown("step_change"))
    rate = median(rates)
    aligned = sum(r * rate > 0 if rate else r == 0 for r in rates)
    if aligned * 3 < 2 * len(rates):
        return dict(result, **_unknown("unstable_trend"))
    seconds = None
    if rate < 0 and free >= RESERVE:
        seconds = math.ceil((free - RESERVE) * 3600 / -rate)
    status = ("breached" if free < RESERVE else "risk" if seconds is not None and seconds <= HORIZON
              else "declining" if rate < 0 else "stable" if rate == 0 else "growing")
    return dict(result, status=status, reason=None, bytes_per_hour=round(rate, 3),
                seconds_to_reserve=seconds, horizon_seconds=HORIZON)


def _read(directory, at, total, free):
    path = directory / "history.sqlite3"
    try:
        if (directory.is_symlink() or path.is_symlink() or not path.is_file()
                or path.stat().st_size > 50_000_000 or path.stat().st_nlink != 1):
            return _unknown("history_unavailable")
        with closing(sqlite3.connect(path.absolute().as_uri() + "?mode=ro", uri=True, timeout=0.1)) as db:
            db.execute("PRAGMA trusted_schema=OFF")
            db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4096)
            db.set_progress_handler(lambda: 1, 50_000)
            rows = _rows(db, at)
        trend = _trend(rows, at, total, free)
        if rows and rows[0][3] == 1 and trend["status"] == "unknown":
            trend["unresolved_warning"] = True
        return trend
    except INVALID + (sqlite3.Error,):
        return _unknown("history_unavailable")


def release_impact(plan, source_sha, now, headroom):
    """Optional #1135 peak includes temporary copies, log and safety margin."""
    unknown = dict(status="unknown", peak_bytes=None, remaining_bytes=None, reason="missing_plan")
    if plan is None:
        return unknown
    try:
        if (headroom is None or type(plan) is not dict or set(plan) != {
                "schema", "source_sha", "target_sha", "observed_at", "peak_bytes"}
                or plan["schema"] != "hermes-release-peak-v1" or not source_sha
                or plan["source_sha"] != source_sha or plan["target_sha"] == source_sha
                or not re.fullmatch("[a-f0-9]{40}", plan["target_sha"])
                or type(plan["peak_bytes"]) is not int or not 0 < plan["peak_bytes"] < 10**18):
            raise ValueError("unverified plan")
        at = timestamp(plan["observed_at"])
        if not 0 <= (now - at).total_seconds() < 180:
            return dict(unknown, reason="expired_or_future")
        remaining = headroom - plan["peak_bytes"]
        return dict(status="insufficient" if remaining < 0 else "within_headroom",
                    target_sha=plan["target_sha"], peak_bytes=plan["peak_bytes"],
                    remaining_bytes=remaining, observed_at=iso(at),
                    expires_at=iso(at + timedelta(seconds=180)), reason=None)
    except INVALID:
        return dict(unknown, reason="unverified_plan")


def project(directory, now, *, plan=None, source_sha=None):
    facts = disk(directory, now)
    free = facts["free_bytes"]
    headroom = free - RESERVE if free is not None else None
    trend = (_read(directory, timestamp(facts["observed_at"]), facts["total_bytes"], free)
             if free is not None else _unknown("no_fresh_snapshot"))
    impact = release_impact(plan, source_sha, now, headroom)
    if facts["status"] == "ok":
        if trend["status"] == "risk" or impact["status"] == "insufficient":
            facts["status"] = "attention"
        elif trend.get("unresolved_warning"):
            facts["status"] = "partial"
    return dict(facts, headroom_bytes=headroom, forecast=trend, release_impact=impact)
