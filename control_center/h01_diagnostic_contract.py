"""Offline projection of existing Hermes snapshots; no collection or transport.

This module does not authenticate inputs or attest that they came from a host.
It deliberately leaves unavailable H-01 and service observations unknown.
"""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import math

MAX_AGE = timedelta(minutes=3)
MAX_FUTURE = timedelta(seconds=30)
STATES = frozenset(("active", "inactive", "failed", "unknown"))
UNITS = {
    "h01_timer": ("agent_bounded", "hermes-h01-ops-agent.timer"),
    "network_guard": ("network", "hermes-cloudflare-network-guard.service"),
    "ops_watch_timer": ("ops", "hermes-ops-watch.timer"),
}
OTHER_UNITS = ("h01_service", "docker_gc_service", "docker_gc_timer",
               "wss", "brc", "control_center")
IMAGE_STATES = frozenset(("present_matches_pin", "archive_only", "absent", "unknown"))
ERROR_CODES = frozenset(("none", "source_unavailable", "pin_not_verified", "service_failed", "unknown"))
PIN_STATES = frozenset(("verified", "archived_verified", "blocked", "unknown"))
DRY_RUN_STATES = frozenset(("pass", "blocked", "unknown"))


def _fresh(value: object, now: datetime) -> str | None:
    if not isinstance(value, str) or len(value) > 40:
        return None
    try:
        stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if stamp.tzinfo is None:
            return None
        stamp = stamp.astimezone(timezone.utc)
    except (ValueError, OverflowError):
        return None
    try:
        if not -MAX_FUTURE <= now - stamp <= MAX_AGE:
            return None
    except OverflowError:
        return None
    return stamp.isoformat().replace("+00:00", "Z")


def _nonnegative(value: object) -> bool:
    return type(value) is int and 0 <= value <= (1 << 63) - 1


def project(infrastructure: object, overview: object, *, now: datetime,
            runtime: object = None) -> dict:
    """Return only fixed, fresh fields; unknown never means healthy.

    The caller must separately authenticate inputs and their source. A source
    label in a JSON document is not host or installed-release attestation.
    Disk data refers to root, not necessarily the filesystem hosting Hermes.
    """
    if not isinstance(now, datetime) or now.tzinfo is None:
        raise ValueError("timezone_required")
    now = now.astimezone(timezone.utc)
    out = {
        "schema": "hermes-h01-diagnostic-v1",
        "provenance": "NOT_VERIFIED",
        "infrastructure": {"observed_at": None, "root_disk_available_bytes": None,
                           "ram_available_bytes": None, "swap_used_bytes": None, "load1": None},
        "services": {name: "unknown" for name in (*UNITS, *OTHER_UNITS)},
        "services_observed_at": None,
        "runtime_observed_at": None, "hermes_mount_available_bytes": None,
        "h01_guard_disk_available_bytes": None,
        "guard_limits": {"min_ram_bytes": None, "max_swap_bytes": None,
                         "min_disk_bytes": None, "max_load1": None},
        "gc_dry_run": {"observed_at": None, "state": "unknown", "pin": "unknown"},
        "h01_image": "unknown", "last_success": {"h01": None, "docker_gc": None},
        "errors": {"h01": "unknown", "docker_gc": "unknown"},
    }
    if isinstance(infrastructure, dict) and infrastructure.get("schema") == 1 and type(infrastructure.get("schema")) is int and infrastructure.get("host") == "hermes" and infrastructure.get("source") == "linux_procfs_local":
        stamp = _fresh(infrastructure.get("observed_at"), now)
        metrics = infrastructure.get("metrics")
        if stamp and isinstance(metrics, dict):
            out["infrastructure"]["observed_at"] = stamp
            for dest, total, used in (("root_disk_available_bytes", "disk_total_bytes", "disk_used_bytes"),
                                      ("ram_available_bytes", "ram_total_bytes", "ram_used_bytes")):
                a, b = metrics.get(total), metrics.get(used)
                if _nonnegative(a) and _nonnegative(b) and a > 0 and b <= a:
                    out["infrastructure"][dest] = a - b
            swap_total, swap_used = metrics.get("swap_total_bytes"), metrics.get("swap_used_bytes")
            if _nonnegative(swap_total) and _nonnegative(swap_used) and swap_used <= swap_total:
                out["infrastructure"]["swap_used_bytes"] = swap_used
            load = metrics.get("load1")
            if type(load) in (int, float) and 0 <= load <= 1_000_000 and math.isfinite(load):
                out["infrastructure"]["load1"] = load
    if isinstance(overview, dict) and type(overview.get("schema")) is int and overview.get("schema") == 1 and overview.get("source") == "systemd read-only snapshot":
        stamp = _fresh(overview.get("generated_at"), now)
        services = overview.get("services")
        if stamp and isinstance(services, list) and len(services) <= 64:
            out["services_observed_at"] = stamp
            for dest, (ident, unit) in UNITS.items():
                matches = [item for item in services if isinstance(item, dict) and item.get("id") == ident]
                if (len(matches) == 1 and matches[0].get("unit") == unit
                        and isinstance(matches[0].get("state"), str)
                        and matches[0]["state"] in STATES):
                    out["services"][dest] = matches[0]["state"]
    # Optional future producer contract. Its labels are declarations only;
    # no current producer or authenticity guarantee is supplied here.
    if (isinstance(runtime, dict) and type(runtime.get("schema")) is int
            and runtime.get("schema") == 1 and runtime.get("host") == "hermes"
            and runtime.get("source") == "hermes_h01_local_observation_v1"):
        stamp = _fresh(runtime.get("observed_at"), now)
        if stamp:
            out["runtime_observed_at"] = stamp
            space = runtime.get("hermes_mount_available_bytes")
            if _nonnegative(space):
                out["hermes_mount_available_bytes"] = space
            space = runtime.get("h01_guard_disk_available_bytes")
            if _nonnegative(space):
                out["h01_guard_disk_available_bytes"] = space
            limits = runtime.get("guard_limits")
            if isinstance(limits, dict):
                for name in ("min_ram_bytes", "max_swap_bytes", "min_disk_bytes"):
                    value = limits.get(name)
                    if _nonnegative(value):
                        out["guard_limits"][name] = value
                load = limits.get("max_load1")
                if type(load) in (int, float) and 0 <= load <= 1_000_000 and math.isfinite(load):
                    out["guard_limits"]["max_load1"] = load
            dry_run = runtime.get("gc_dry_run")
            if isinstance(dry_run, dict):
                dry_stamp = _fresh(dry_run.get("observed_at"), now)
                state, pin = dry_run.get("state"), dry_run.get("pin")
                if (dry_stamp and isinstance(state, str) and state in DRY_RUN_STATES
                        and isinstance(pin, str) and pin in PIN_STATES
                        and (state != "pass" or pin in ("verified", "archived_verified"))):
                    out["gc_dry_run"] = {"observed_at": dry_stamp, "state": state, "pin": pin}
            image = runtime.get("h01_image")
            if isinstance(image, str) and image in IMAGE_STATES:
                out["h01_image"] = image
            states = runtime.get("services")
            if isinstance(states, dict):
                for name in OTHER_UNITS:
                    state = states.get(name)
                    if isinstance(state, str) and state in STATES:
                        out["services"][name] = state
            errors = runtime.get("errors")
            if isinstance(errors, dict):
                for name in out["errors"]:
                    code = errors.get(name)
                    if isinstance(code, str) and code in ERROR_CODES:
                        out["errors"][name] = code
            successes = runtime.get("last_success")
            if isinstance(successes, dict):
                for name in out["last_success"]:
                    value = successes.get(name)
                    if isinstance(value, str) and len(value) <= 40:
                        try:
                            parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
                            if parsed.tzinfo is not None:
                                parsed = parsed.astimezone(timezone.utc)
                                if parsed <= now + MAX_FUTURE:
                                    out["last_success"][name] = parsed.isoformat().replace("+00:00", "Z")
                        except (ValueError, OverflowError):
                            pass
    return out
