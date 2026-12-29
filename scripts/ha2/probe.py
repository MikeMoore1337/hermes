"""Runs only inside the HA-1 sandbox, with synthetic inputs."""

import json
import os
from pathlib import Path
import shutil

from scripts.ha1_probe import check, profile, sandbox
from scripts.ha2.peer import KEY, MODEL, account, tool

HOME = Path("/tmp/owner")
PROVIDER = "workers-ai"


def configure(url, *, local_page=False):
    env = profile(HOME.name, url)
    env.pop("OPENAI_BASE_URL")
    env.pop("OPENAI_API_KEY")
    os.environ.clear()
    os.environ.update(env, CLOUDFLARE_WORKERS_AI_API_TOKEN=KEY,
                      CLOUDFLARE_WORKERS_AI_BASE_URL=url)
    plugin = "cloudflare-workers-ai-free"
    shutil.copytree(Path("/tmp/bundle/plugins") / plugin, HOME / "plugins/model-providers" / plugin)
    path = HOME / "config.yaml"
    cfg = json.loads(path.read_text())
    # Streaming 5xx triggers a diagnostic non-streaming request even with retries=1.
    cfg["model"].update(provider=PROVIDER, default=MODEL, streaming=False)
    cfg["providers"] = {PROVIDER: {"request_timeout_seconds": 3}}
    cfg["plugins"]["enabled"] = [plugin]
    cfg["agent"]["max_turns"] = 5
    cfg["tools"] = {"tool_search": {"enabled": "off"}}
    if local_page:
        cfg["browser"] = {"allow_private_urls": True}
    cfg["delegation"] = {"max_spawn_depth": 1, "max_concurrent_children": 2}
    path.write_text(json.dumps(cfg))
    (HOME / "models_dev_cache.json").write_text(json.dumps({MODEL: {"id": MODEL, "models": {}}}))
    os.chdir(HOME)


def agent(url, toolsets, *, session_id=None):
    from run_agent import AIAgent

    return AIAgent(model=MODEL, base_url=url, api_key=KEY, provider=PROVIDER,
                   enabled_toolsets=toolsets, quiet_mode=True, skip_context_files=True,
                   skip_memory=True, skip_background_review=True, max_iterations=5,
                   run_budget_seconds=25, platform="cli", session_id=session_id)


def dialogue(server, nonce):
    from providers import get_provider_profile
    from tools.registry import registry

    plugin = get_provider_profile(PROVIDER)
    check(plugin is not None and plugin.default_aux_model == MODEL and
          tuple(plugin.fallback_models) == (MODEL,), "plugin_registration")
    try:
        plugin.build_api_kwargs_extras(model="other")
    except ValueError:
        pass
    else:
        raise ValueError("unapproved_model")
    called = []

    def lookup(args, **kwargs):
        check(args == {}, "tool_args")
        called.append(True)
        return json.dumps({"number": nonce})

    name = "ha2_lookup"
    registry.register(name, "ha2", {"name": name, "description": "Get the fixture number.",
                                    "parameters": {"type": "object", "properties": {},
                                                   "additionalProperties": False}}, lookup)
    bot = agent(server.url, ["ha2"])
    check(bot.provider == PROVIDER and set(bot.valid_tool_names) == {name}, "tool_surface")

    def respond(body):
        offered = {t["function"]["name"] for t in body.get("tools", [])}
        check(offered == {name}, "offered")
        messages = body["messages"]
        if server.posts == 1:
            return 200, {"content": "Ready"}
        check(any(m["role"] == "assistant" and m["content"] == "Ready" for m in messages),
              "dialogue_context")
        if server.posts == 2:
            return 200, tool(name, {})
        check(messages[-1]["role"] == "tool" and nonce in messages[-1]["content"], "roundtrip")
        return 200, {"content": "Received " + nonce}

    server.respond = respond
    first = bot.run_conversation("Say Ready.")
    check(first.get("final_response") == "Ready", "chat_reply")
    second = bot.run_conversation("Get the fixture number.", conversation_history=first["messages"])
    check(second.get("final_response") == "Received " + nonce and called == [True]
          and server.posts == 3, "tool_reply")
    return {"provider": plugin.name, "model": MODEL, "tool_calls": len(called)}


def failures():
    results = {}
    for status, expected in ((401, "auth"), (403, "auth"), (429, "quota"), (503, "provider")):
        with account(Path(f"/tmp/rejection-{status}.db")) as peer:
            peer.respond = lambda body: (status, {})
            reply = agent(peer.url, []).run_conversation("Check availability.")
            check(reply.get("failed") and KEY not in str(reply.get("final_response")),
                  "provider_error_hidden")
        report = peer.budget.report()
        check(peer.posts == report["local_attempts"] == 1
              and report["receipts"][0]["outcome"] == expected, "retry_or_fallback")
        results[str(status)] = report
    return results


def run(case, nonce):
    result = sandbox(pids=320 if case == "tools" else 160)
    with account(limit={"pair": 5, "stall": 1, "schedule": 18}.get(case, 16)) as server:
        configure(server.url, local_page=case == "tools")
        if case == "dialogue":
            result.update(dialogue(server, nonce))
        elif case == "failures":
            result["rejections"] = failures()
            check(server.posts == 0, "unexpected_fallback")
        elif case in ("profile", "neighbor"):
            from scripts.ha2.profiles import exercise

            result.update(exercise(server, nonce, HOME))
        elif case == "tools":
            from scripts.ha2.tools import exercise

            result.update(exercise(server, nonce))
        elif case in ("pair", "partial", "cancel", "stall", "forbidden"):
            from scripts.ha2.delegation import exercise

            result.update(exercise(server, case))
        elif case == "schedule":
            from scripts.ha2.cron_probe import exercise

            result.update(exercise(server))
        else:
            raise ValueError("unknown_case")
    check(not [p for p in Path("/proc").glob("[0-9]*") if int(p.name) not in (1, os.getpid())],
          "remaining_process")
    result.update(case=case, posts=server.posts, budget=server.budget.report(), children_remaining=0)
    return result
