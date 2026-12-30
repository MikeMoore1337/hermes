"""A single bounded report from the current boot, never a private DB or path."""
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import re
import subprocess

from control_center.diagnostic_data import INVALID, iso, timestamp, unique
from control_center.diagnostic_history import DESKTOP_QUOTA_CODES, LIMIT, TITLES, paused_desktop

CODES = sorted(TITLES)
VOCABULARY = sha256("\n".join(CODES).encode("ascii")).hexdigest()
UNIT = "hermes-ops-watch.service"
ORIGIN = {"_UID": "0", "_SYSTEMD_UNIT": UNIT, "_TRANSPORT": "stdout"}
MAX_AGE = timedelta(seconds=900)  # Existing ten-minute Ops Watch timer plus jitter.


@dataclass(frozen=True)
class Marker:
    sha: str
    observed: datetime


def _time(micros):
    if type(micros) is not int or micros <= 0:
        raise ValueError
    return datetime(1970, 1, 1, tzinfo=UTC) + timedelta(microseconds=micros)


def _code(index):
    if type(index) is not int or not 1 <= index <= len(CODES):
        raise ValueError
    return CODES[index-1]


def _expand(ops, observed):
    required = {"observed_at", "active", "events", "more", "vocabulary"}
    if (type(ops) is not dict or set(ops) - {"paused_desktop"} != required
            or ops["vocabulary"] != VOCABULARY or type(ops["more"]) is not bool
            or type(ops["events"]) is not list or len(ops["events"]) > LIMIT
            or type(ops["active"]) is not list or len(ops["active"]) > len(CODES)):
        raise ValueError
    heartbeat = timestamp(ops["observed_at"])
    active = [_code(i) for i in ops["active"]]
    if heartbeat > observed or len(set(active)) != len(active):
        raise ValueError
    events, last = [], 0
    for row in ops["events"]:
        if type(row) is not list or len(row) != 4:
            raise ValueError
        ident, index, at, ack = row
        if type(ident) is not int or not last < ident < 2**63 or type(index) is not int:
            raise ValueError
        created = _time(at)
        received = _time(ack) if ack is not None else None
        if created > observed or (received and not created <= received <= observed):
            raise ValueError
        events.append(dict(id=ident, code=_code(abs(index)), phase="new" if index > 0 else "resolved",
                           at=iso(created), ack=iso(received) if received else None))
        last = ident
    result = dict(observed_at=iso(heartbeat), active=active, events=events, more=ops["more"])
    if "paused_desktop" in ops:
        held = ops["paused_desktop"]
        if type(held) is not list or len(held) > len(DESKTOP_QUOTA_CODES):
            raise ValueError
        result["paused_desktop"] = [_code(i) for i in held]
        paused_desktop(result)
    return result


def read_handoff(now, runner=subprocess.run):
    """The latest record wins, including refusals. Never search backwards for green."""
    try:
        result = runner(["/usr/bin/journalctl", "--quiet", "--no-pager", "--boot=0", "-n", "1",
                         "--output=json", "--output-fields=MESSAGE,_UID,_SYSTEMD_UNIT,_TRANSPORT",
                         *(f"{key}={value}" for key, value in ORIGIN.items())],
                        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                        stderr=subprocess.DEVNULL, timeout=3, check=False)
        if result.returncode or len(result.stdout) > 16384:
            raise ValueError
        entry = json.loads(result.stdout, object_pairs_hook=unique)
        if (any(entry.get(key) != value for key, value in ORIGIN.items())
                or type(entry["MESSAGE"]) is not str or len(entry["MESSAGE"]) > 4000
                or not re.fullmatch("[0-9]{1,18}", entry["__REALTIME_TIMESTAMP"])):
            raise ValueError
        recorded = _time(int(entry["__REALTIME_TIMESTAMP"]))
        data = json.loads(entry["MESSAGE"], object_pairs_hook=unique)
        if (type(data) is not dict or set(data) != {"schema", "observed_at", "ops", "source_sha"}
                or data["schema"] != "hermes-ops-handoff-v1"):
            raise ValueError
        observed = timestamp(data["observed_at"])
        if not now - MAX_AGE < observed <= recorded <= now or recorded - observed > timedelta(seconds=30):
            raise ValueError
    except INVALID + (subprocess.TimeoutExpired,):
        return None, None

    sha = data["source_sha"]
    marker = Marker(sha, observed) if type(sha) is str and re.fullmatch("[0-9a-f]{40}", sha) else None
    try:
        return _expand(data["ops"], observed), marker
    except INVALID:
        return None, marker
