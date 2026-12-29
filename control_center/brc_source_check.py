"""Bounded owner-only source validity check for the H455 Control Center panel.

Reads the same already-sanitized observation as the existing status endpoint.
This is NOT a direct MCP ping, tool invocation, permission grant or device audit.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
from pathlib import Path

from control_center.brc_snapshot import CATALOG, SCHEMA, STALE_AFTER_MS, read_snapshot

# Operational expectation from #297, independent of the observed roster. A
# later catalog needs a separate, reviewed match before reporting health.
CONFIRMED_PLAN = "h297-2026-12-28"
PLAN_HEADER = "X-Hermes-BRC-Plan"
REPORT_HEADER = "X-Hermes-BRC-Report"
SNAPSHOT_HEADER = "X-Hermes-BRC-Snapshot"


def snapshot_tag(snapshot: dict) -> str:
    """Correlate two owner reads of the same sanitized data, never grant access."""
    payload = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def plan_for(snapshot: dict, revision: str | None) -> str | None:
    plan = CATALOG["plan"]
    if (revision == plan["revision"] and snapshot["schema"] == plan["schema"]
            and len(snapshot["workspaces"]) == len(CATALOG["projects"])):
        return revision
    return None


def _presence(snapshot: dict, elapsed: dt.timedelta, revision: str | None) -> dict:
    """Compare only a freshly validated, owner-scoped snapshot."""
    rows = snapshot["devices"] + snapshot.get("personal_devices", []) + snapshot.get("native_devices", [])
    # The legacy devices array covers only the primary group. Bound the
    # whole report by the oldest online signal, including personal/native.
    age = elapsed // dt.timedelta(seconds=1)
    elapsed_ms = -(-elapsed // dt.timedelta(milliseconds=1))
    oldest = max((row["last_seen_age_seconds"] for row in rows if row["status"] == "online"), default=0)
    actual = {row["name"]: row for row in rows}
    plan = plan_for(snapshot, revision)
    expected = {p["name"]: p["expected"] for group in CATALOG["profiles"].values()
                for p in group} if plan else {}
    required = {name for name, state in expected.items() if state == "online"}
    missing = [name for name in expected if name not in actual]
    lost, unexpected, planned = [], [], 0
    for name, state in expected.items():
        row = actual.get(name)
        if not row:
            continue
        if row["status"] == state:
            planned += int(state != "online")
        elif name in required:
            last = row["last_seen_age_seconds"]
            # The observer also uses the day cap when no signal was recorded.
            lost.append({"name": name, "last_seen_age_seconds": None if last == 86400 else last + age})
        else:
            unexpected.append(name)
    if not plan:
        state = "unknown"
    elif missing:
        state = "incomplete"
    elif lost:
        state = "loss"
    elif unexpected:
        state = "deviation"
    else:
        state = "ok"
    return {
        "plan": plan, "state": state,
        "valid_for_ms": STALE_AFTER_MS - elapsed_ms - oldest * 1000,
        "online": sum(row["status"] == "online" for row in rows), "total": len(rows),
        "required_online": sum(name in actual and actual[name]["status"] == "online" for name in required),
        "required": len(required), "planned": planned,
        "lost": lost, "missing": missing, "unexpected": unexpected,
    }


def source_check(path: Path, *, now: dt.datetime | None = None, include_presence: bool = False,
                 revision: str | None = CONFIRMED_PLAN) -> dict:
    checked = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    snapshot = read_snapshot(path, now=checked)
    observed = dt.datetime.fromisoformat(
        snapshot["observed_at"].replace("Z", "+00:00")
    ).astimezone(dt.timezone.utc)
    elapsed = max(dt.timedelta(), checked - observed)
    age = elapsed // dt.timedelta(seconds=1)
    return {
        **({"presence": _presence(snapshot, elapsed, revision),
            "snapshot_tag": snapshot_tag(snapshot)} if include_presence else {}),
        "schema": snapshot["schema"],
        "source": "hermes_brc_validated_snapshot",
        "check": "snapshot_validity_only",
        "checked_at": checked.isoformat().replace("+00:00", "Z"),
        "snapshot_age_seconds": age,
        "status": snapshot["status"],
        "devices": [
            {
                "name": device["name"],
                "status": device["status"],
                "last_seen_age_seconds": min(86400, device["last_seen_age_seconds"] + age),
                "command_execution": "not_verified",
            }
            for device in snapshot["devices"]
        ],
        "verification": {
            "snapshot": "valid",
            "relay": "not_probed",
            "oauth": "not_probed",
            "tools": "not_probed",
            "git": "not_probed",
            "onboarding": "disabled",
            "native_host": "disabled" if snapshot["schema"] == SCHEMA else "not_probed",
        },
    }
