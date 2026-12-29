"""Independent, synthetic wire examples shared by Python, Node and the TS producer test."""
from __future__ import annotations

import json


def observation(schema=1, projects=5, profiles=11):
    devices = [
        dict(name=name, status="online", last_seen_age_seconds=0, command_execution="not_verified")
        for name in ("H15 Windows permanent sandbox", "H15 Hermes VPS sandbox", "H15 YFC VPS sandbox")
    ]
    personal = [
        dict(name=f"H454 {host} personal Commander", status="online", last_seen_age_seconds=0,
             agent_version=None, worker_settings_observed_at_ms=None, settings=[], operations=None)
        for host in ("Windows", "Hermes VPS", "YFC VPS")
    ]
    native = [
        dict(name=name, status=status, last_seen_age_seconds=0, configured_access="read_only")
        for name, status in (
            ("H15 Windows native read-only", "paused"),
            ("H454 Windows native read-only", "online"),
            ("H454 Hermes VPS native read-only", "online"),
            ("H454 YFC VPS native read-only", "online"),
            ("H454 Windows SCM read-only", "offline"),
        )
    ]
    workspaces = [
        dict(name=name, branch=branch, root="/workspace/projects/" + name,
             state="reachable_not_git_verified", git_verified=False)
        for name, branch in (("hermes", "main"), ("your-fitness-coach", "master"),
                             ("second-brain", "main"), ("ai-development-toolkit", "main"),
                             ("financial-horizon", "main"))
    ]
    if schema == 2:
        for workspace in workspaces:
            workspace["device_name"] = devices[0]["name"]
    return dict(schema=schema, source="hermes_brc_mcp" if schema == 1 else "hermes_brc_fork",
                observed_at="2026-10-24T20:00:00.000Z", status="online", execution_verified=False,
                native_host_access=False if schema == 1 else "not_verified", onboarding_enabled=False,
                devices=devices, personal_devices=personal, native_devices=native[:profiles - 6],
                workspaces=workspaces[:projects])


def examples():
    for schema in (1, 2):
        for size in (4, 5):
            for count in (10, 11):
                value = observation(schema, size, count)
                yield f"{size} projects, {count} profiles", value, 0, True
            value = observation(schema, size)
            value["workspaces"].reverse()
            yield f"reordered {size}", value, 0, schema == 2
        for age in (299, 300, 301):
            yield f"age {age}", observation(schema), age, age <= 300
        for name, mutate in (
            ("duplicate project", lambda v: v["workspaces"][1].update(v["workspaces"][0])),
            ("duplicate profile", lambda v: v["native_devices"][0].update(name=v["native_devices"][1]["name"])),
            ("unknown profile", lambda v: v["personal_devices"][0].update(name="Unknown")),
            ("wrong role", lambda v: v["native_devices"][1].update(name=v["personal_devices"][0]["name"])),
            ("wrong primary role", lambda v: v["devices"][1].update(name=v["personal_devices"][0]["name"])),
            ("unexpected access", lambda v: v["native_devices"][1].update(configured_access="write")),
            ("private field", lambda v: v["devices"][0].update(deviceId="synthetic")),
            ("expired signal", lambda v: v["personal_devices"][0].update(last_seen_age_seconds=301)),
        ):
            value = observation(schema)
            mutate(value)
            yield name, value, 0, False
        value = observation(schema)
        value["workspaces"][0].update(name="another", root="/workspace/projects/another")
        yield "registry-only project", value, 0, schema == 2


def diagnostics():
    # The plan is selected by the owner service, never by counting profiles.
    revision = "h297-2026-12-28"
    yield "planned", observation(), revision, "ok"
    for role in ("personal_devices", "native_devices"):
        value = observation()
        value[role][1]["last_seen_age_seconds"] = 288
        yield f"expires {role}", value, revision, "ok"
    for plan in (None, "unconfirmed"):
        yield f"unknown {plan}", observation(), plan, "unknown"
    yield "legacy", observation(projects=4, profiles=10), revision, "unknown"
    yield "registry", observation(schema=2), revision, "unknown"
    yield "incomplete", observation(profiles=10), revision, "incomplete"
    value = observation()
    value["personal_devices"].pop()
    yield "missing required", value, revision, "incomplete"
    value = observation()
    value["native_devices"][-1].update(status="online")
    yield "unexpected connection", value, revision, "deviation"
    for name in ("lost", "substitution", "no timestamp", "stale heartbeat"):
        value = observation()
        value["personal_devices"][-1].update(
            status="stale" if name == "stale heartbeat" else "offline",
            last_seen_age_seconds={"no timestamp": 86400, "stale heartbeat": 310}.get(name, 125))
        if name == "substitution":
            value["native_devices"][-1].update(status="online")
        yield name, value, revision, "loss"
    value = observation()
    value["devices"][1].update(status="paused", last_seen_age_seconds=20)
    value["status"] = "partial"
    yield "sandbox", value, revision, "loss"


if __name__ == "__main__":
    import sys
    if "--reports" in sys.argv:
        import datetime as dt
        from pathlib import Path
        import tempfile

        sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
        from control_center.brc_source_check import source_check

        reports = []
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "snapshot.json"
            for name, value, revision, expected in diagnostics():
                path.write_text(json.dumps(value), encoding="utf-8")
                now = dt.datetime.fromisoformat(value["observed_at"]) + dt.timedelta(seconds=12)
                checked = source_check(path, now=now, include_presence=True, revision=revision)
                reports.append([name, value, revision, expected, checked])
        print(json.dumps(reports))
    else:
        print(json.dumps(list(examples())))
