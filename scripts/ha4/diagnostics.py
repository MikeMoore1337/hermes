"""Opt-in comparison of the actual #1134 owner read model, its MCP adapter and Gateway."""

from datetime import timedelta
import json

from control_center import diagnostic_mcp as mcp
from control_center.operator_inbox import read_owner_inbox
from tests import diagnostics_cases as cases

from scripts.ha1_probe import check
from scripts.ha3.access import Refused, require
from scripts.ha3.loopback import serve
from scripts.ha3.probe import client as connect, PREFIX
from . import fixtures as f
from .inbox import LABELS, age
from .native import LAB

ROOT = LAB / "panel"
# Expectations are assertions, never responses to the model.
CASES = {
    # overall, timer, useful, active, resolved, deviations
    "normal": ("ok", 40, 0, 0, 0, []),
    "incident": ("attention", 40, 0, 1, 0, ["ops:drain_failures:1"]),
    "recovery": ("ok", 40, 1, 0, 1, []),
    "missing": ("attention", 40, 0, None, None, ["ops:missing"]),
    "stale": ("attention", None, None, None, None, ["h01:stale", "ops:stale"]),
    "partial": ("attention", None, None, 1, 0, ["ops:drain_failures:1", "h01:history"]),
}


def stage(case, observe=None):
    """Only synthetic inputs to the original Package 03 fixture writer."""
    check(f.NOW == cases.NOW, "clocks")
    ROOT.mkdir(exist_ok=True)
    cases.write_case(ROOT, "healthy")
    if observe is not None:
        overview = cases.overview()
        overview["github_observe_feed"] = observe
        (ROOT / "overview.json").write_text(json.dumps(overview))
    data = cases.evidence()
    if case in ("incident", "partial", "recovery"):
        ops = data["ops"]
        ops["events"] = [dict(id=1, code="drain_failures", phase="new", at=cases.stamp(4300), ack=None)]
        if case == "recovery":
            data["reservations"] = {"1": "pass"}
            data["journal"]["runs"][-1] = dict(observed_at=cases.stamp(2160), status="PASS", event_id=1)
            ops["events"].append(dict(id=2, code="drain_failures", phase="resolved", at=cases.stamp(600),
                                      ack=cases.stamp(599)))
        else:
            ops["active"] = ["drain_failures"]
    if case == "partial":
        data["journal"]["runs"] = []
    if case == "missing":
        data["ops"] = None
    if case == "stale":
        for key in ("journal", "ops"):
            data[key]["observed_at"] = cases.stamp(7200)
    (ROOT / "diagnostics.json").write_text(json.dumps(data))


def panel(*, now):
    return read_owner_inbox(snapshot_path=ROOT / "overview.json", brc_snapshot_path=ROOT / "brc.json",
                            infrastructure_dir=ROOT, now=now)


def facts(report):
    h01, ops = (report["sources"][k] for k in ("h01", "ops"))
    return (report["status"], h01["actual"], h01["useful"], ops["active"], ops["resolved"],
            [issue["key"] for issue in report["issues"]])


def compare_text(report, answer):
    check(f'Operator Inbox · {report["status"]} · {report["checked_at"]}' in answer, "overall")
    for key, row in report["sources"].items():
        marker = f'{LABELS[key]} · {row["status"]} · {row["freshness"]} · {age(row["observed_at"], f.NOW)}'
        check(marker in answer, "source_parity")
    for item in report["issues"]:
        check(item["reason"] in answer and item["action"] in answer, "issue_parity")
    _, actual, useful, active, resolved, _ = facts(report)
    for label, value in (("таймер за 24 ч", actual), ("полезных циклов", useful),
                         ("активных", active), ("восстановлений", resolved)):
        check(f"{label} {value if value is not None else 'нет данных'}" in answer, "count_parity")
    check(("восстановление подтверждено" in answer) == bool(resolved), "recovery")
    check(not any(k in answer for k in ("event_id", "opening", "acknowledged_at", "session_id")),
          "raw_event")


def comparison(who):
    """Real #1149 client in a separate driver. The Gateway never registers a raw MCP tool."""
    from tools.mcp import shutdown_mcp_servers
    from tools.registry import registry

    session = mcp.VerifiedSession(8, "codex", mcp.SCOPE, f.NOW + timedelta(minutes=5))
    owner = 8
    reads = 0

    def counted(*, now):
        nonlocal reads
        reads += 1
        return panel(now=now)

    adapter = mcp.OwnerDiagnostics(current_owner=lambda: owner, verify_session=lambda: session,
                                   client=session.client, read=counted, clock=lambda: f.NOW)

    def request(method, params):
        msg = dict(jsonrpc="2.0", id=1, method=method, params=params)
        return adapter.handle(json.dumps(msg).encode())

    def invoke(caller, name, args):
        require(caller == who and caller.origin == "chat", "access_denied")
        reply = request("tools/call", {"name": name, "arguments": args})
        if "error" in reply:
            raise Refused("access_denied")
        result = reply["result"]
        check(json.loads(result["content"][0]["text"]) == result["structuredContent"], "mcp_forms")
        return result["structuredContent"]

    tools = request("tools/list", {})["result"]["tools"]
    check([t["name"] for t in tools] == [mcp.NAME], "diagnostics_scope")
    compared = {}
    with serve(who, invoke, tools) as http:
        try:
            connect(http)
            for case, expected in CASES.items():
                stage(case)
                source = panel(now=f.NOW)["diagnostics"]
                check(facts(source) == expected, "source_" + case)
                raw = json.loads(registry.dispatch(PREFIX + mcp.NAME, {}))
                check(json.loads(raw["result"]) == source, "mcp_panel")
                compared[case] = source
            owner = 9
            registry.dispatch(PREFIX + mcp.NAME, {})
            check(http.trace[-1]["outcome"] == "refused" and reads == len(CASES)
                  and len(http.trace) == reads + 1, "mcp_owner_changed")
            http.grant.revoke()
        finally:
            shutdown_mcp_servers()
    return compared
