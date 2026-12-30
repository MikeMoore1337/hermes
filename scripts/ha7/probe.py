"""Runs inside a fresh, verified Docker container. The only job is local and paused."""

from contextlib import closing
import json
import os
from pathlib import Path

from scripts import ha1_probe as ha1
from scripts.ha1_probe import check
from scripts.ha7 import faults, storage

HOME = Path("/tmp/upgrade")
SESSION = "upgrade-lab"
JOB = "ha7-offline"
PREFERENCE = "Prefer lilac"
INSTRUCTION = "Use short fictional labels."
SKILL = "skills/lab-format/SKILL.md"


def seed(token):
    from cron import jobs
    from hermes_state import SessionDB
    from tools.memory_tool import MemoryStore

    with closing(SessionDB()) as db:
        db.create_session(SESSION, source="cli")
        db.append_message(SESSION, "user", token)
        db.append_message(SESSION, "assistant", "Saved")
    memory = MemoryStore()
    memory.load_from_disk()
    check(memory.add("user", PREFERENCE)["success"], "memory_write")
    path = HOME / SKILL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("---\nname: lab-format\ndescription: Format lab data\n---\n" + INSTRUCTION + "\n")
    job = jobs.create_job("Synthetic summary", "0 9 * * *", name=JOB, deliver="local")
    jobs.pause_job(job["id"], reason="owner")
    (HOME / ".private-fixture").write_text("excluded")
    return job["id"]


def inspect_profile(token, job_id, stage):
    from cron import jobs
    from hermes_state import SessionDB
    from tools.memory_tool import MemoryStore

    with closing(SessionDB()) as db:
        messages = db.get_messages_as_conversation(SESSION)
        expected = [("user", token), ("assistant", "Saved")]
        if stage == "restart":
            expected.append(("user", "candidate-only"))
        check([(m["role"], m["content"]) for m in messages] == expected, "history")
        if stage == "migrate":
            db.append_message(SESSION, "user", "candidate-only")
    memory = MemoryStore()
    memory.load_from_disk()
    check(memory.user_entries == [PREFERENCE], "memory")
    check(INSTRUCTION in (HOME / SKILL).read_text(), "skill")
    if stage in ("migrate", "restart"):
        from tools.skills_tool import skill_view
        skill = json.loads(skill_view("lab-format", preprocess=False))
        check(skill.get("success") and INSTRUCTION in skill["content"], "skill_unavailable")
    job, = jobs.list_jobs(include_disabled=True)
    check(job["id"] == job_id and job["name"] == JOB and job["enabled"] is False
          and job["deliver"] == "local" and not jobs.get_due_jobs(), "job")
    check(not jobs.claim_job_for_fire(job_id), "paused_job_claimed")
    return {"messages": len(expected), "memory": True, "skill": True, "paused_jobs": 1,
            "eligible_deliveries": 0, "schema": storage.schema(HOME)}


def interfaces(env):
    help_text = ha1.client(env, "--help")
    check(help_text.returncode == 0, "cli_help")
    advertised = help_text.stdout.lower()
    return {"cli": True, "gateway": (ha1.ROOT / "gateway/run.py").is_file(),
            "mcp": (ha1.ROOT / "tools/mcp.py").is_file() or "mcp" in advertised,
            "plugins": (ha1.ROOT / "plugins").is_dir(),
            "webapp": (ha1.ROOT / "apps/desktop/dist-webapp/index.html").is_file()}


def initial_install():
    """Prove the return to no Gateway separately, without opening either checkpoint."""
    env = ha1.profile("first", "http://127.0.0.1:9/v1")
    runs = []
    with ha1.gateway(env, runs) as instance:
        failures = ha1.lifecycle(ha1.profile("failed", "http://127.0.0.1:9/v1"), (env, instance))
    try:
        ha1.identify(env)
    except (FileNotFoundError, ConnectionRefusedError):
        return {"gateway": runs, "readiness": failures, "gateway_after_return": "off"}
    raise ValueError("gateway_still_listening")


def run(stage, source, target, token, job_id, packet, manifest):
    check(stage in ("first", "seed", "migrate", "restart", "rollback"), "unknown_stage")
    candidate = stage in ("first", "migrate", "restart")
    if candidate:
        ha1.sandbox()
    else:
        ha1.isolation()
    os.umask(0o077)
    if stage == "first":
        check(packet is manifest is job_id is None, "profile_not_empty")
        return {"stage": stage, "facts": initial_install()}
    env = ha1.profile("template", "http://127.0.0.1:9/v1")
    template = Path(env["HERMES_HOME"])
    config = (template / "config.yaml").read_bytes()
    env["HERMES_HOME"] = str(HOME)
    os.environ.clear()
    os.environ.update(env)
    if stage == "migrate":
        failures = faults.exercise(packet, manifest, source)
    if stage == "seed":
        HOME.mkdir(mode=0o700)
        (HOME / "config.yaml").write_bytes(config)
        job_id = seed(token)
    else:
        storage.restore(HOME, packet, manifest, target if stage == "restart" else source)
        check(not (HOME / ".private-fixture").exists(), "unexpected_data")
    check((HOME / "config.yaml").read_bytes() == config, "settings_changed")
    check(json.loads(Path("/opt/hermes/install-stamp.json").read_text())["commit"] ==
          (target if candidate else source), "wrong_engine")
    check((HOME / storage.JOB_FILE).is_file(), "job_storage")
    facts = inspect_profile(token, job_id, stage)
    if stage in ("seed", "migrate"):
        facts["interfaces"] = interfaces(env)
        check((HOME / "config.yaml").read_bytes() == config, "cli_changed_settings")
    if stage == "migrate":
        runs = []
        cli = ha1.client(env, "--version")
        check(cli.returncode == 0 and "upstream " + target[:8] in cli.stdout, "candidate_cli")
        with ha1.gateway(env, runs):
            pass
        facts["interruptions"] = failures
        check(not (HOME / "gateway.sock").exists(), "gateway_still_listening")
        facts["gateway"] = runs
        facts["cli"] = True
    result = {"stage": stage, "facts": facts, "job": job_id}
    if stage in ("seed", "migrate"):
        result["packet"], result["manifest"] = storage.capture(HOME, target if candidate else source)
    return result
