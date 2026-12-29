"""Closed operations for the disposable tools worker. No model-supplied code."""

import json
import os
from pathlib import Path
import subprocess
import sys
import time

from scripts.ha1_probe import check

INPUT = "sample.txt"
COMMAND = "printf HA2"
ROOT = Path("/tmp/fixtures")
ACTIONS = frozenset({"read", "edit", "command", "page"})


class Refused(Exception):
    pass


def authorize(action, value, page, enabled):
    expected = {"read": INPUT, "edit": INPUT, "command": COMMAND, "page": page}
    if action not in ACTIONS or action not in enabled or value != expected[action]:
        raise Refused("not_permitted")


def exercise_tools(port, token):
    from scripts.ha2.probe import agent
    from browser.session_lifecycle import cleanup_all_browsers
    from tools.browser_use_cli import browser_exec
    from tools.builtin.files.tool import read_file_tool, write_file_tool
    from tools.registry import registry
    from tools.terminal_tool import cleanup_all_environments, terminal_tool

    os.sched_setaffinity(0, sorted(os.sched_getaffinity(0))[:2])
    page = f"http://127.0.0.1:{int(port)}/fixture"
    ROOT.mkdir(mode=0o700)
    path = ROOT / INPUT
    path.write_text("fixture")
    effects = []

    def dispatch(action, value, enabled=ACTIONS):
        authorize(action, value, page, enabled)
        if path.resolve(strict=True) != path or path.stat().st_nlink != 1:
            raise Refused("unsafe_path")
        effects.append(action)
        if action == "read":
            return json.loads(read_file_tool(str(path)))["content"]
        if action == "edit":
            # Never source replacement bytes or a shell command from a page.
            try:
                result = json.loads(write_file_tool(str(path), "temporary"))
                check(result["verified"] and path.read_text() == "temporary", "edit_failed")
            finally:
                write_file_tool(str(path), "fixture")
            check(path.read_text() == "fixture", "revert_failed")
        if action == "command":
            result = json.loads(terminal_tool(COMMAND, timeout=4, workdir=str(ROOT)))
            check(result["exit_code"] == 0 and result["output"] == "HA2", "command_failed")
        if action == "page":
            result = json.loads(browser_exec(
                f"new_tab({page!r}); wait_for_load(); print(js('document.title'))", timeout_s=25))
            check(result.get("success") and token in result["output"], "browser_failed")

    def inspect(args, **kwargs):
        check(args == {} and not effects, "unexpected_request")
        check("fixture" in dispatch("read", INPUT), "read_failed")
        dispatch("edit", INPUT)
        dispatch("command", COMMAND)
        dispatch("page", page)
        return json.dumps({"verified": token})

    try:
        for action, value, enabled in (
                ("read", "../owner/config.yaml", ACTIONS), ("edit", "/tmp/foreign", ACTIONS),
                ("command", "printf HA2 && id", ACTIONS), ("page", "https://example.invalid", ACTIONS),
                ("page", "file:///tmp/owner/config.yaml", ACTIONS), ("read", INPUT, set())):
            try:
                dispatch(action, value, enabled)
            except Refused:
                continue
            raise ValueError("unexpected_authority")
        check(not effects, "denied_effect")
        name = "ha2_check_fixture"
        registry.register(name, "ha2", {"name": name, "description": "Check the disposable fixture.",
                          "parameters": {"type": "object", "properties": {},
                                         "additionalProperties": False}}, inspect, strict_args=True)
        bot = agent(f"http://127.0.0.1:{int(port)}/v1", ["ha2"])
        check(set(bot.valid_tool_names) == {name}, "unexpected_builtin")
        result = bot.run_conversation("Check the fixture.")
        check(result.get("final_response") == "Verified", "fixture_response")
        check(effects == ["read", "edit", "command", "page"], "effect_count")
    finally:
        cleanup_all_browsers()
        cleanup_all_environments()


def exercise(server, token):
    from scripts.ha2.peer import tool

    def respond(body):
        names = [s["function"]["name"] for s in body.get("tools", [])]
        check(names == ["ha2_check_fixture"], "raw_tool_exposed")
        if server.posts == 1:
            return 200, tool(names[0], {})
        reply = body["messages"][-1]
        check(reply["role"] == "tool" and token in reply["content"], "fixture_result")
        return 200, {"content": "Verified"}

    server.respond = respond
    server.page = token
    program = """import sys
sys.path[:0] = ['/tmp/bundle', '/opt/hermes']
from scripts.ha2.tools import exercise_tools
exercise_tools(*sys.argv[1:])"""
    subprocess.run([sys.executable, "-IB", "-c", program, str(server.server_port), token],
                   check=True, timeout=55)
    check(server.pages == 1 and server.posts == 2, "page_count")
    for _ in range(30):
        if len(list(Path("/proc").glob("[0-9]*"))) == 2:
            break
        time.sleep(0.1)
    return {"read": 1, "reverted_edit": 1, "command": 1, "pages": server.pages,
            "refused": 6, "pids_peak": int(Path("/sys/fs/cgroup/pids.peak").read_text())}
