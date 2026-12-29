"""Container-only interaction with the original v1.1.2 OAuth, MCP and agent APIs."""

from contextlib import contextmanager
from dataclasses import replace
from importlib.metadata import version
import json
import os
from pathlib import Path
import secrets
import select
import subprocess
import time
from urllib.parse import urlsplit

from scripts.ha1_probe import check, sandbox
from scripts.ha2.peer import account, tool
from scripts.ha2.probe import HOME, agent, configure
from scripts.ha3.access import Caller, READS, Reader, Refused
from scripts.ha3.actions import Actions, PREPARE, GET, START, CANCEL
from scripts.ha3.loopback import fields, schema, serve

HERE = Path(__file__).parent
SERVER = "commander"
PREFIX = "mcp__" + SERVER + "__"


@contextmanager
def bridge():
    with subprocess.Popen(["node", str(HERE / "commander.mjs")], env={"PATH": os.environ["PATH"]},
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        def relay(name, args):
            if proc.poll() is not None:
                raise ConnectionError
            request_id = secrets.token_hex(8)
            proc.stdin.write(json.dumps({"id": request_id, "name": name, "args": args}) + "\n")
            proc.stdin.flush()
            if not select.select([proc.stdout], [], [], 6)[0]:
                raise TimeoutError
            line = proc.stdout.readline(65536)
            if not line.endswith("\n"):
                raise OSError
            try:
                reply = json.loads(line)
            except ValueError:
                raise ConnectionError from None
            # A late reply after a pipe timeout must never satisfy the next request.
            if (not isinstance(reply, dict) or reply.get("id") != request_id
                    or not isinstance(reply.get("result"), dict)):
                raise ConnectionError
            return reply["result"]

        try:
            yield relay
        finally:
            proc.stdin.close()
            try:
                check(proc.wait(timeout=5) == 0, "commander_exit")
            except subprocess.TimeoutExpired:
                proc.kill()
                raise


def login(http):
    import httpx
    from tui_gateway import mcp_oauth_sessions as sessions

    grant = http.grant
    cfg = {"url": grant.base + "/mcp", "auth": "oauth", "oauth": {"cimd": False, "timeout": 25},
           "tools": {"include": sorted(http.names)}}
    flow = sessions.start_flow(str(HOME), SERVER, cfg, url_timeout=20,
                               client_redirect_uri="http://127.0.0.1:38021/callback")
    sid = flow["session_id"]
    check(flow["auth_url"].startswith(grant.base + "/authorize?"), "issuer")
    check(not sessions.deliver_callback_flow(sid, SERVER, code="invalid", state="other")["ok"],
          "wrong_state")
    redirect = httpx.get(flow["auth_url"], follow_redirects=False, trust_env=False, timeout=4)
    check(redirect.status_code == 302, "authorize")
    args = fields(urlsplit(redirect.headers["Location"]).query)
    check(sessions.deliver_callback_flow(sid, SERVER, **args)["ok"], "callback")
    until = time.monotonic() + 22
    while time.monotonic() < until:
        result = sessions.poll_flow(sid, SERVER)
        if result["status"] != "pending":
            break
        time.sleep(0.05)
    check(result["status"] == "approved" and {t["name"] for t in result["tools"]} == http.names,
          "discovery")
    check(not sessions.deliver_callback_flow(sid, SERVER, **args)["ok"], "callback_replay")
    token = HOME / "mcp-tokens" / (SERVER + ".json")
    check(token.stat().st_mode & 0o777 == 0o600 and grant.events["pkce"] == 1, "private_token")
    return cfg


def client(http):
    from tools.mcp import register_mcp_servers

    cfg = login(http)
    grant = http.grant
    old = grant.access
    check(grant.events["issuer_metadata"] and grant.events["resource_metadata"], "metadata")
    time.sleep(max(0, grant.expiry - time.monotonic()) + 0.1)
    check(not grant.authenticate("Bearer " + old), "expiry")
    registered = register_mcp_servers({SERVER: cfg})
    check(set(registered) == {PREFIX + name for name in http.names}, "registration")
    check(grant.events["refresh"] == 1 and grant.access != old
          and not grant.authenticate("Bearer " + old), "refresh")


def chat(model, calls, bot, prompt):
    position = 0
    results = []

    def respond(body):
        nonlocal position
        if position:
            msg = body["messages"][-1]
            check(msg["role"] == "tool", "tool_message")
            content = msg["content"]
            check(content.startswith('<untrusted_tool_result source="' + PREFIX)
                  and content.endswith("</untrusted_tool_result>"), "untrusted_boundary")
            envelope = json.loads(content.split("\n\n", 1)[1].rsplit("\n", 1)[0])
            results.append(json.loads(envelope["result"]))
        if position < len(calls):
            name, args = calls[position]
            position += 1
            return 200, tool(PREFIX + name, args)
        return 200, {"content": json.dumps(results[-1])}

    model.respond = respond
    answer = bot.run_conversation(prompt)
    check(len(results) == len(calls) and json.loads(answer["final_response"]) == results[-1], "dialogue")
    return results


def denied(reason, action, *args):
    try:
        action(*args)
    except Refused as exc:
        check(str(exc) == reason, "wrong_denial")
    else:
        raise ValueError("unexpected_allow")


def check_source(reader, args, devices, workspaces, binding):
    catalog = reader.relay("list_workspaces", {})
    expected = [{"name": r["name"], "scope": r["scope"], "device_status": r["device_status"]}
                for r in catalog["workspaces"]]
    source = reader.relay("resolve_workspace", args)
    check(devices == reader.relay("list_devices", {})
          and workspaces == {"workspaces": expected}
          and any(row["scope"] == "native-personal" for row in workspaces["workspaces"])
          and any(row["device_status"] == "offline" for row in workspaces["workspaces"])
          and binding == {k: source[k] for k in ("workspace", "deviceId", "scope", "branch", "device_status")},
          "source_parity")


def read_probe(who, reader, model, http, bot):
    args = {"project": "hermes-sandbox"}
    replies = chat(model, [("list_devices", {}), ("list_workspaces", {}),
                           ("resolve_workspace", args)], bot,
                   "List devices, workspaces and the binding of hermes-sandbox.")
    check_source(reader, args, *replies)
    before = reader.counts.copy()
    for name in ("write_file", "start_process", "unlisted"):
        denied("read_only", reader.read, who, name, {})
    denied("access_denied", reader.read, replace(who, owner="other"), "list_devices", {})
    denied("invalid_arguments", reader.read, who, "list_devices", {"owner": "other"})
    for key, reason in (("hermes", "clarify_project"), ("yfc-dev", "personal_requires_separate_access"),
                        ("yfc-vps-dev", "device_unavailable")):
        denied(reason, reader.read, who, "resolve_workspace", {"project": key})
    check(before == reader.counts, "denied_dispatch")
    check(http.trace == [{"method": method, "outcome": "ok"} for method in READS], "read_trace")
    return {"matched_commander": True,
            "refused_before_dispatch": 8, "forwarded": dict(reader.counts)}


def recovery(who, reader):
    from tools.registry import registry

    def invoke(tool_name, args):
        return registry.dispatch(PREFIX + tool_name, args)

    args = {"project": "hermes-sandbox"}
    reader.clock = lambda: reader.snapshot[0] + reader.ttl
    denied("stale_catalog", reader.read, who, "resolve_workspace", args)
    reader.clock = time.monotonic
    source = reader.relay
    reader.relay = lambda name, data: {**source(name, data), "deviceId": "changed"}
    denied("unverified_binding", reader.read, who, "resolve_workspace", args)
    with bridge() as offline:
        reader.relay = offline
    denied("disconnected", reader.read, who, "list_devices", {})
    reader.relay = source
    denied("refresh_required", reader.read, who, "resolve_workspace", args)
    check("sandbox" in invoke("list_workspaces", {})
          and "ha3-fixture-windows" in invoke("resolve_workspace", args), "reconnected")
    return ["stale_catalog", "unverified_binding", "disconnected", "refresh_required", "recovered"]


def revoke(reader, http):
    from tools.registry import registry

    other = Reader(replace(reader.caller, client="independent"), reader.relay,
                   json.loads((HERE / "catalog.json").read_text()))
    other_devices = other.read(other.caller, "list_devices", {})
    before = reader.counts.copy()
    initial = http.grant.events["unauthorized"]
    http.grant.revoke()
    response = registry.dispatch(PREFIX + "list_devices", {})
    check(http.grant.events["unauthorized"] > initial and "ha3-fixture-windows" not in response
          and before == reader.counts, "revocation")
    reader.disable()
    denied("access_denied", reader.read, http.grant.who, "list_devices", {})
    check(other_devices["devices"] and other.read(other.caller, "list_devices", {}) == other_devices,
          "other_client")


def run():
    from scripts.ha3.action_probe import exercise

    result = {"sandbox": sandbox(), "mcp_sdk": version("mcp")}
    check(result["mcp_sdk"] == "2.3.0", "sdk")
    who = Caller("fixture", secrets.token_hex(16), secrets.token_hex(16))
    tools = [schema("list_devices"), schema("list_workspaces"), schema("resolve_workspace", project="string"),
             schema(PREPARE, deviceId="string"), schema(GET, operationId="string"),
             schema(START, operationId="string", tool="string", arguments="object"),
             schema(CANCEL, operationId="string")]
    with account(limit=75) as model, bridge() as relay:
        configure(model.url)
        from tools.mcp import shutdown_mcp_servers

        reader = Reader(who, relay, json.loads((HERE / "catalog.json").read_text()))
        actions = Actions(reader)
        with serve(who, actions.invoke, tools) as http:
            try:
                client(http)
                bot = agent(model.url, ["mcp-" + SERVER], session_id=who.session)
                check(bot.session_id == who.session and
                      set(bot.valid_tool_names) == {PREFIX + n for n in http.names}, "tool_surface")
                result.update(read_probe(who, reader, model, http, bot))
                result["recovery"] = recovery(who, reader)
                result["actions"] = exercise(who, actions, http, model, bot)
                revoke(reader, http)
                result.update(oauth=dict(http.grant.events), model_posts=model.posts, trace=http.trace)
                check(model.budget.report()["local_attempts"] == model.posts, "model_budget")
            finally:
                shutdown_mcp_servers()
    check(not [p for p in Path("/proc").glob("[0-9]*") if int(p.name) not in (1, os.getpid())],
          "remaining_process")
    result["children_remaining"] = 0
    return result
