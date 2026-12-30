"""Produce a bounded, sanitized systemd snapshot; never touch agent secrets or logs."""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import subprocess
import tempfile
import sys

# The UI is deployed as an immutable release behind an atomic 'current'
# symlink. Explicitly resolve the sibling research package against THIS code
# release: systemd's python -m startup must not depend on inherited PYTHONPATH
# or a current working directory that might resolve differently at restart.
_RELEASE_ROOT = str(Path(__file__).resolve().parent.parent)
if _RELEASE_ROOT not in sys.path:
    sys.path.insert(0, _RELEASE_ROOT)

from research_scout.report_view import read_owner_view
from control_center.diagnostic_history import collect_history, history
from control_center.diagnostic_handoff import read_handoff
from control_center.diagnostics import enabled as diagnostics_enabled
from control_center.diagnostic_release import collect_release
from control_center.infrastructure import collect as collect_host_metrics
from control_center.infrastructure import save as save_host_metrics
from control_center.github_observe_view import load as read_github_observe_feed, FeedRefused
from control_center.github_projects_view import load as read_public_projects_feed, ProjectFeedRefused
from control_center.engineering_view import load as read_engineering_feed, EngineeringViewRefused


DEFAULT_OUTPUT = Path("/var/lib/hermes-control-center/overview.json")
UNITS = (
    ("news", "Новости YFC", "hermes-discovery.timer", "schedule"),
    ("ops", "Ops Watch", "hermes-ops-watch.timer", "schedule"),
    ("alerts", "Telegram-уведомления", "hermes-ops-alerts.timer", "schedule"),
    ("qa", "QA Advisor", "hermes-qa-watch.timer", "schedule"),
    ("research", "Research Scout", "hermes-research-scout.timer", "schedule"),
    ("network", "Защита сети", "hermes-cloudflare-network-guard.service", "service"),
    ("agent_bounded", "H-01 Ops AI (ограниченный)", "hermes-h01-ops-agent.timer", "schedule"),
    ("agent", "Полный AI Agent (без допуска)", "hermes-agent-sandbox.service", "restricted"),
)
ALLOWED = {"active", "inactive", "failed", "unknown", "blocked", "unexpected_active"}
PROBE_REASONS = {
    "timeout": "systemd не ответил вовремя",
    "read_error": "Не удалось прочитать состояние службы",
    "load_unconfirmed": "Загрузка службы не подтверждена",
    "unknown_state": "systemd не подтвердил состояние службы",
}


def unit_state(unit: str, runner=subprocess.run) -> str:
    return _probe(unit, runner)[0]


def _probe(unit: str, runner) -> tuple[str, str | None]:
    """Call only the fixed systemd show command; no shell, journals or secrets."""
    try:
        proc = runner(
            ["systemctl", "show", "--no-pager", "--property=ActiveState",
             "--property=LoadState", unit],
            capture_output=True, text=True, timeout=3, check=False,
        )
    except subprocess.TimeoutExpired:
        return "unknown", "timeout"
    except (OSError, UnicodeError):
        return "unknown", "read_error"
    if proc.returncode != 0 or not isinstance(proc.stdout, str):
        return "unknown", "read_error"
    fields = {}
    for line in proc.stdout.splitlines():
        key, _, value = line.partition("=")
        if key in ("LoadState", "ActiveState"):
            if key in fields:
                return "unknown", "read_error"
            fields[key] = value
    if fields.get("LoadState") != "loaded":
        return "unknown", "load_unconfirmed"
    state = fields.get("ActiveState", "")
    if state not in {"active", "inactive", "failed"}:
        return "unknown", "unknown_state"
    return state, None


def collect(runner=subprocess.run, now=None) -> dict:
    time = now or dt.datetime.now(dt.timezone.utc)
    services = []
    for ident, label, unit, kind in UNITS:
        state, reason = _probe(unit, runner)
        if kind == "restricted" and state == "active":
            state = "unexpected_active"
        service = {"id": ident, "name": label, "unit": unit, "kind": kind, "state": state}
        if kind == "restricted" and reason:
            service["reason"] = reason
        services.append(service)
    # Root-owned sanitized feed projected by the existing snapshot collector.
    # The web server has no GitHub token or outbound network access.
    try:
        github_observe = read_github_observe_feed()
    except (FeedRefused, OSError, ValueError):
        github_observe = None
    # New public project observations share this exact root-owned collector.
    # Web process has no access to source 0600 files or GitHub network.
    try:
        public_projects = read_public_projects_feed()
    except (ProjectFeedRefused, OSError, ValueError):
        public_projects = None
    # Existing root collector only: no new network, token or scheduler.
    try:
        engineering = read_engineering_feed()
    except (EngineeringViewRefused, OSError, ValueError):
        engineering = None
    bounded_state = next(x["state"] for x in services if x["id"] == "agent_bounded")
    policy = ("Ограниченный H-01 Ops AI: расписание активно. " if bounded_state == "active"
              else "Ограниченный H-01 Ops AI: расписание не подтверждено. ")
    policy += "Полный AI Agent не допущен; успешность полезного цикла не доказана."
    return {
        "schema": 1,
        "generated_at": time.isoformat().replace("+00:00", "Z"),
        "source": "systemd read-only snapshot",
        "mode": "read_only",
        "services": services,
        "github_observe_feed": github_observe,
        "github_project_feed": public_projects,
        "engineering_feed": engineering,
        "research": read_owner_view(),
        "agent_policy": policy,
        "agent_runtime": {"scope": "bounded_event_driven", "scheduler_state": bounded_state,
                          "last_useful_cycle": "unknown", "full_agent_allowed": False},
    }


def save_snapshot(snapshot: dict, output: Path = DEFAULT_OUTPUT, group="hermes-control") -> None:
    """Atomic replacement within a root-owned directory, readable by the web group."""
    if os.geteuid() != 0:
        raise PermissionError("Snapshot collector must run as root")
    import grp
    gid = grp.getgrnam(group).gr_gid
    output.parent.mkdir(parents=True, exist_ok=True)
    os.chown(output.parent, 0, gid)
    os.chmod(output.parent, 0o750)
    name = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=output.parent,
                                         prefix=".overview-", delete=False) as f:
            name = f.name
            json.dump(snapshot, f, ensure_ascii=False, sort_keys=True)
            f.write("\n")
            f.flush()
            os.fsync(f.fileno())
        os.chown(name, 0, gid)
        os.chmod(name, 0o640)
        os.replace(name, output)
    finally:
        if name and os.path.exists(name):
            os.unlink(name)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()
    # Existing systemd timer already executes this collector once per minute.
    # Reuse it instead of installing a second timer during H-01 #33 burn-in.
    # Overview is committed first: unavailable metrics must never interrupt
    # the legacy control center or mark a host falsely healthy.
    overview = collect()
    evidence = None
    if diagnostics_enabled():
        evidence = _diagnostic_snapshot(overview)
    save_snapshot(overview, args.output)
    if evidence is not None:
        try:
            save_snapshot(evidence, args.output.with_name("diagnostics.json"))
        except (OSError, KeyError, ValueError, TypeError) as exc:
            print("DIAGNOSTICS_UNAVAILABLE category=" + type(exc).__name__, file=sys.stderr)
    try:
        save_host_metrics(collect_host_metrics("hermes"), group="hermes-control")
    except Exception as exc:
        # Only fixed exception type; never log paths, contents or credentials.
        print("INFRASTRUCTURE_SNAPSHOT=unavailable category=" + type(exc).__name__,
              file=sys.stderr)


def _diagnostic_snapshot(overview):
    try:
        # Keep reduced evidence off /api/overview. Ops Watch alone opens
        # the private outbox and last-success marker.
        now = dt.datetime.now(dt.timezone.utc)
        ops, marker = read_handoff(now)
        evidence = {"schema": "hermes-evidence-v1", **collect_history(now, ops=ops),
                    "release": collect_release(now, marker=marker)}
        last = history(evidence, now)["h01"]["last_useful_cycle"]
        if last:
            overview["agent_runtime"]["last_useful_cycle"] = last
            overview["agent_policy"] = ("Полный AI Agent не допущен. Зафиксирован результат "
                                        "разбора H-01. Приёмка проверяется отдельно.")
        return evidence
    except Exception as exc:
        print("DIAGNOSTICS_UNAVAILABLE category=" + type(exc).__name__, file=sys.stderr)
        return None


if __name__ == "__main__":
    main()
