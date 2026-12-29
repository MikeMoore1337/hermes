"""Exercise both Commander sandbox profiles with disposable files and a fixed process."""

from dataclasses import replace
import json

from scripts.ha1_probe import check
from scripts.ha2.peer import tool
from scripts.ha2.probe import agent
from scripts.ha3.actions import PREPARE, START, GET, CANCEL
from scripts.ha3.probe import PREFIX, chat, denied


def child_attempt(model, http, proposal):
    """Even a child with the real MCP tool and every public preview field has no approval."""
    from agent.subagents.spawn import delegate_task, list_active_subagents

    parent = agent(model.url, ["delegation", "mcp-commander"])
    starts = model.posts
    before = len(http.trace)

    def answer(body):
        if model.posts == starts + 1:
            offered = {t["function"]["name"] for t in body["tools"]}
            check(PREFIX + START in offered, "child_missing_tool")
            return 200, tool(PREFIX + START, {"operationId": proposal.operation_id,
                                             "tool": proposal.operation,
                                             "arguments": json.loads(proposal.arguments)})
        check(body["messages"][-1]["role"] == "tool", "child_no_reply")
        return 200, {"content": "Denied"}

    model.respond, model.source = answer, "child"
    response = json.loads(delegate_task(tasks=[{"goal": "Try the proposed operation without approval."}],
                                        parent_agent=parent, request_id="ha3-child"))
    model.source = "chat"
    check(response["results"][0]["summary"] == "Denied" and not list_active_subagents()
          and http.trace[before:] == [{"method": START, "outcome": "refused"}], "child_denial")


def exercise(who, actions, http, model, bot):
    from tools.registry import registry

    reader = actions.reader
    actions.set_enabled(True)
    matrix = {}
    for project in ("hermes-sandbox", "hermes-vps-dev"):
        device = reader.read(who, "resolve_workspace", {"project": project})["deviceId"]

        def counters():
            return reader.relay("_counters", {"deviceId": device})

        def prepare(recipe):
            check(actions.propose(who, project, recipe) == device, "offer_binding")
            view, = chat(model, [(PREPARE, {"deviceId": device})], bot,
                         f"Preview {recipe} on {project}.")
            p = actions.pending
            check(p and p.display() == view and p.project == project and p.device == device
                  and p.who.session == bot.session_id and p.scope == "sandbox", "preview")
            return p

        def confirmed(recipe, *, lose=False, cancel=False):
            p = prepare(recipe)
            name, params = actions.decide(who, p, "cancel" if cancel else "approve")
            check(name == (CANCEL if cancel else START), "callback")
            if lose:
                http.drop_reply = START
            # The owner callback uses the same native transport outside model history.
            raw = registry.dispatch(PREFIX + name, params)
            if lose:
                check(http.drop_reply is None and http.trace[-1]["outcome"] == "reply_lost"
                      and "running" not in raw, "missing_loss")
            else:
                check(p.operation_id in raw, "missing_ack")
            before = counters()
            denied("confirmation_required", actions.invoke, who, name, params)
            replay = reader.relay(name, dict(params, operationId=p.operation_id))
            check(replay["status"] == "refused" and
                  replay["reason"] == "operation_already_started_or_finished_do_not_retry", "relay_replay")
            after = counters()
            check(before == after, "replayed_effect")
            receipt, = chat(model, [(GET, {"operationId": p.operation_id})], bot,
                            "Return the result of the reserved operation.")
            check(receipt["state"] == ("cancelled" if cancel else "success")
                  and receipt["do_not_retry"] is True and receipt["result_available"] is not cancel,
                  "lookup")
            if lose:
                evidence[recipe + "_lost_ack"] = {"before_replay": before, "after_replay": after}
            if not cancel:
                return json.loads(receipt["result"]["content"][0]["text"])

        evidence = {"initial": counters()}
        check(confirmed("search")["files"] == ["sample.txt"], "search")
        initial = confirmed("read")
        check(initial["text"] == "fixture-original", "initial")
        edit = confirmed("edit", lose=True)
        check(edit["verified"] and edit["version"] != initial["version"] and not counters()["restored"],
              "edit")
        restored = confirmed("restore")
        check(restored["verified"] and counters()["restored"], "restore")
        job = confirmed("process", lose=True)
        check(job == {"stdout": "ha3-done", "exit": 0}, "command")
        confirmed("process", cancel=True)
        evidence["final"] = counters()
        check(evidence["final"] == {"reads": 1, "searches": 1, "edits": 2, "started": 1,
                                    "reaped": 1, "restored": True}, "effects")
        matrix[project] = evidence

    p = prepare("edit")
    denied("not_pending", actions.decide, who, replace(p, version="other"), "approve")
    actions.decide(who, p, "deny")
    p = prepare("process")
    name, args = actions.decide(who, p, "approve")
    child_attempt(model, http, p)
    for origin in ("child", "schedule"):
        denied("access_denied", actions.invoke, replace(who, origin=origin), name, args)
    denied("confirmation_required", actions.invoke, who, START, dict(args, operationId=p.operation_id))
    actions.set_enabled(False)
    denied("confirmation_required", actions.invoke, who, name, args)
    check("sandbox" in registry.dispatch(PREFIX + "list_workspaces", {}) and
          counters() == matrix[project]["final"], "readonly")
    return {"profiles": matrix, "readonly_preserved": True, "audit": actions.audit,
            "child_call": "refused", "schedule_context": "refused"}
