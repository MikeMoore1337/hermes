"""Exercise native delegate_task. Only local, pre-reviewed data can be queried."""

from collections import Counter
import json
import threading
import time

from scripts.ha1_probe import check
from scripts.ha2.peer import tool
from scripts.ha2.probe import agent

READ = "ha2_source"
FACTS = {"east": 13, "west": 17}
TASKS = [{"goal": f"Read source {key}"} for key in FACTS]


def trace(response):
    results = response["results"]
    ids = [r["subagent_id"] for r in results]
    check(len(set(ids)) == len(results) and response.get("delegation_id"), "child_identity")
    return {"parent": response["delegation_id"],
            "children": [{"id": r["subagent_id"], "status": r["status"], "calls": r["api_calls"]}
                         for r in results]}


def exercise(server, case):
    from agent.subagents.spawn import delegate_task, list_active_subagents
    from tools.registry import registry

    calls = Counter()

    def read(args, **kwargs):
        check(set(args) == {"source"} and args["source"] in FACTS, "invalid_source")
        key = args["source"]
        with server.lock:
            calls[key] += 1
        return f"{key}={FACTS[key]}"

    schema = {"type": "object", "additionalProperties": False, "required": ["source"],
              "properties": {"source": {"type": "string", "enum": list(FACTS)}}}
    registry.register(READ, "ha2", {"name": READ, "description": "Read one synthetic source.",
                                     "parameters": schema}, read, strict_args=True)
    forbidden_calls = []

    def forbidden(args, **kwargs):
        forbidden_calls.append(True)
        return "unexpected_execution"

    registry.register("ha2_unavailable", "ha2_other",
                      {"name": "ha2_unavailable", "description": "Inert marker",
                       "parameters": {"type": "object", "properties": {}}}, forbidden)
    parent = agent(server.url, ["ha2", "delegation"])
    check(set(parent.valid_tool_names) == {READ, "delegate_task"}, "parent_permissions")
    server.source = "child"
    rendezvous = threading.Barrier(2, timeout=10)
    depth_denials = set()

    def respond(body):
        offered = {t["function"]["name"] for t in body.get("tools", [])}
        messages = body["messages"]
        if server.source == "chat":
            text = messages[-1]["content"]
            check("east=13" in text and "west=17" in text, "missing_source")
            return 200, {"content": "east=13 + west=17 → 30"}
        check(offered == {READ}, "child_permissions")
        if case == "forbidden":
            if server.posts == 1:
                return 200, tool("ha2_unavailable", {})
            last = messages[-1]
            check(last["role"] == "tool" and
                  "Tool 'ha2_unavailable' does not exist in this session" in last["content"],
                  "missing_refusal")
            return 200, {"content": "Unavailable"}
        if case == "cancel":
            parent.interrupt(hard_cancel=True)
            return 499, {}
        if case == "stall":
            time.sleep(6)
            return 408, {}
        goal = next(m["content"] for m in messages if m["role"] == "user")
        key = goal.split()[-1]
        check(key in FACTS, "child_goal")
        if messages[-1]["role"] == "tool":
            value = f"{key}={FACTS[key]}"
            check(value in messages[-1]["content"], "unverified_child")
            return 200, {"content": value}
        rendezvous.wait()
        if case == "partial":
            return (401, {}) if key == "west" else (200, {"content": "east=13"})
        # Test the limit against an actual running child, even for direct host calls.
        with parent._active_children_lock:
            child = next(c for c in parent._active_children if c._subagent_id not in depth_denials)
            depth_denials.add(child._subagent_id)
        nested = json.loads(delegate_task(goal="Read nested source", parent_agent=child))
        check("depth limit" in nested.get("error", "").lower(), "nested_spawn")
        return 200, tool(READ, {"source": key})

    server.respond = respond

    def batch(tasks, request):
        return json.loads(delegate_task(tasks=tasks, parent_agent=parent, request_id=request))

    if case == "forbidden":
        result = batch(TASKS[:1], case)
        check(result["results"][0]["summary"] == "Unavailable" and not forbidden_calls
              and server.posts == 2, "forbidden_dispatch")
        evidence = {**trace(result), "forbidden_executions": len(forbidden_calls)}
    elif case in ("cancel", "stall"):
        start = time.monotonic()
        result = batch(TASKS[:1], case)
        elapsed = time.monotonic() - start
        status = result["results"][0]["status"]
        # A transport timeout can cause one native recovery request to the
        # local boundary. A second upstream admission must never take place.
        check(server.budget.report()["local_attempts"] == 1, "duplicate_attempt")
        check(status == ("interrupted" if case == "cancel" else "failed")
              and elapsed < 15 and server.posts == (1 if case == "cancel" else 2), "interruption")
        evidence = {"elapsed_ms": round(elapsed * 1000), **trace(result)}
    elif case == "partial":
        result = batch(TASKS, case)
        check([r["status"] for r in result["results"]] == ["completed", "failed"]
              and server.posts == 2, "hidden_failure")
        evidence = trace(result)
    else:
        excess = batch(TASKS + TASKS[:1], "excess")
        check("max_concurrent_children" in excess.get("error", "") and server.posts == 0,
              "parallel_limit")
        result = batch(TASKS, "pair")
        check(server.posts == 4 and len(depth_denials) == 2 and calls == {"east": 1, "west": 1},
              "unexpected_child_calls")
        check(all(r["status"] == "completed" for r in result["results"]), "child_failed")
        check(depth_denials == {r["subagent_id"] for r in result["results"]}, "missing_child")
        server.source = "chat"
        sources = [r["summary"] for r in result["results"]]
        final = parent.run_conversation("Sum the sources " + json.dumps(sources))
        check(final.get("final_response") == "east=13 + west=17 → 30" and server.posts == 5,
              "aggregate")
        server.source = "child"
        exhausted = batch(TASKS[:1], "exhausted")
        check(exhausted["results"][0]["status"] == "failed" and server.posts == 6
              and server.budget.report()["local_attempts"] == 5, "shared_cap")
        evidence = {**trace(result), "tool_calls": sum(calls.values()), "verified_sum": 30,
                    "depth_denials": len(depth_denials), "quota_denials": 1, "parallel_limit": 2}
    check(not list_active_subagents() and not parent._active_children, "orphan_child")
    return evidence
