"""Independent interpreter starts against native session, memory and skill stores."""

from contextlib import closing
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time

from scripts.ha1_probe import check
from scripts.ha2.snapshot import capture, restore

SKILL = "lab-format"
FIRST = "Use short fictional labels."
SECOND = "Use long fictional labels."


def install(home, instruction):
    from tools.skills_guard import scan_skill

    check(instruction in (FIRST, SECOND), "unreviewed_skill")
    staging = home / "proposals" / SKILL
    staging.mkdir(parents=True, exist_ok=True)
    file = staging / "SKILL.md"
    file.write_text(f"---\nname: {SKILL}\ndescription: Format lab data\n---\n{instruction}\n")
    check(scan_skill(staging).verdict == "safe", "skill_guard")
    live = home / "skills" / SKILL
    live.mkdir(parents=True, exist_ok=True)
    file.replace(live / "SKILL.md")


def view(instruction):
    from tools.skills_tool import skill_view

    data = json.loads(skill_view(SKILL, preprocess=False))
    if instruction is None:
        check(not data.get("success") and not data.get("content"), "skill_enabled")
        return
    check(data.get("success") and instruction in data["content"], "skill_unavailable")
    return data["content"]


def stage(name, token, url):
    from hermes_state import SessionDB
    from tools.memory_tool import MemoryStore
    from scripts.ha2.probe import agent

    home = Path(os.environ["HERMES_HOME"])
    memory = MemoryStore()
    memory.load_from_disk()
    with closing(SessionDB()) as db:
        history = db.get_messages_as_conversation("lab-session")
        found = db.search_messages(token)
        if name == "write":
            check(not history and not found and not memory.user_entries
                  and not (home / ".private-fixture").exists(), "foreign_profile")
            view(None)
            (home / ".private-fixture").write_text("private-" + token)
            db.create_session("lab-session", source="cli")
            db.append_message("lab-session", "user", token)
            db.append_message("lab-session", "assistant", "Saved for this chat")
            check(memory.add("user", "Prefer lilac")["success"], "memory_add")
            install(home, FIRST)
            return
        check(history[0]["content"] == token and found and found[0]["session_id"] == "lab-session",
              "native_search")
        if name == "resume":
            check(memory.user_entries == ["Prefer lilac"] and
                  "lilac" in memory.format_for_system_prompt("user"), "memory_read")
            check(memory.replace("user", "Prefer lilac", "Prefer amber")["success"], "memory_edit")
            bot = agent(url, [])
            check(not bot.valid_tool_names, "skill_permissions")
            answer = bot.run_conversation("Continue", conversation_history=history,
                                          system_message=view(FIRST))
            check(answer.get("final_response") == "Continued", "continue_session")
            install(home, SECOND)
        elif name == "delete":
            view(SECOND)
            check(memory.user_entries == ["Prefer amber"], "memory_changed")
            check(memory.remove("user", "Prefer amber")["success"], "memory_remove")
            install(home, FIRST)
        elif name in ("verify", "restored"):
            check(not memory.user_entries and not memory.memory_entries and
                  not memory.format_for_system_prompt("user"), "resurrected_memory")
            view(FIRST)
            if name == "restored":
                check(not (home / ".private-fixture").exists(), "secret_restored")
                bot = agent(url, [])
                answer = bot.run_conversation("Separate chat", system_message=view(FIRST))
                check(answer.get("final_response") == "Separate" and not bot.valid_tool_names,
                      "separate_chat")
        elif name == "disabled":
            view(None)
        else:
            raise ValueError("unknown_stage")


def restart(home, name, token, url):
    program = """import sys
sys.path[:0] = ['/tmp/bundle', '/opt/hermes']
from scripts.ha2.profiles import stage
stage(*sys.argv[1:])"""
    env = dict(os.environ, HERMES_HOME=str(home))
    subprocess.run([sys.executable, "-IB", "-c", program, name, token, url],
                   env=env, cwd=home, timeout=35, check=True)


def exercise(server, token, home):
    def respond(body):
        text = json.dumps(body["messages"])
        check(FIRST in text and "private-" + token not in text and not body.get("tools"), "skill_input")
        check((token in text) == (server.posts == 1), "session_leak")
        return 200, {"content": "Continued" if server.posts == 1 else "Separate"}

    server.respond = respond
    restart(home, "write", token, server.url)
    opened = time.monotonic()
    for name in ("resume", "delete", "verify"):
        restart(home, name, token, server.url)
    blobs, manifest = capture(home)
    target = Path("/tmp/restored")
    for damaged, proof in ((dict(blobs, **{"state.db": b"broken"}), manifest),
                           (blobs, dict(manifest, engine="incompatible"))):
        try:
            restore(target, damaged, proof)
        except ValueError:
            check(not target.exists(), "partial_restore")
        else:
            raise ValueError("accepted_bad_copy")
    restore(target, blobs, manifest)
    # Reviewed plugin code comes from the lab bundle, never the data backup.
    shutil.copytree(home / "plugins", target / "plugins")
    restart(target, "restored", token, server.url)
    config = target / "config.yaml"
    data = json.loads(config.read_text())
    data["skills"] = {"disabled": [SKILL]}
    config.write_text(json.dumps(data))
    restart(target, "disabled", token, server.url)
    shutil.rmtree(target)
    check(server.posts == 2 and (home / ".private-fixture").read_text() == "private-" + token,
          "profile_disruption")
    return {"pid_ns": os.stat("/proc/self/ns/pid").st_ino,
            "mount_ns": os.stat("/proc/self/ns/mnt").st_ino,
            "opened": opened, "checked": time.monotonic(),
            "process_starts": 6, "rejected_backups": 2, "files_restored": len(blobs),
            "memory_after_delete": 0, "skill_versions": [1, 2, 1, "disabled"]}
