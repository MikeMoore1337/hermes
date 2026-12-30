"""Read-only HA-5.2 package for the disposable owner profile."""

from dataclasses import replace
import json
from pathlib import Path

from scripts.ha1_probe import check
from scripts.ha2.probe import HOME
from scripts.ha3.access import Caller
from scripts.ha4 import diagnostics as diag, fixtures, probe as ha4
from scripts.ha4.access import OPS
from scripts.ha4.inbox import LABELS

NAME = "ha5-inbox"
ROUTE = "/api/plugins/" + NAME + "/summary"


def compact(source):
    if (source.get("schema") != "hermes-diagnostics-v1" or source.get("actions_enabled") is not False
            or source["status"] not in ("ok", "attention")):
        raise ValueError("unavailable")
    recovered = [item["recovered_at"] for item in source["sources"]["ops"]["episodes"]
                 if item["recovered_at"]]
    fields = ("source", "severity", "reason", "action", "freshness", "observed_at", "expires_at", "confirmed")
    issues = [dict(label=LABELS[row["source"]], **{k: row[k] for k in fields}) for row in source["issues"]]
    sources = {name: {k: row[k] for k in ("status", "freshness", "observed_at", "expires_at")}
               for name, row in source["sources"].items()}
    release = source["sources"]["release"]
    sources["release"].update({key: release.get(key) for key in
                               ("pair_freshness", "pair_expires_at", "progress_expires_at")})
    return dict(recovered_at=max(recovered, default=None), schema=source["schema"],
                status=source["status"], checked_at=source["checked_at"],
                coverage={k: source["coverage"][k] for k in ("fresh", "total")}, issues=issues,
                sources=sources,
                truncated=source["truncated"], total=source["total"])


def install():
    package = HOME / "plugins" / NAME
    backend = package / "dashboard"
    backend.mkdir(parents=True)
    (package / "plugin.yaml").write_text(
        f'name: {NAME}\nversion: "1.0.0"\ndescription: Read-only lab probe\n')
    (package / "__init__.py").write_text("def register(ctx): pass\n")
    (backend / "manifest.json").write_text(json.dumps(
        dict(name=NAME, label="Control Center", version="1.0.0", api="plugin_api.py")))
    (backend / "plugin_api.py").write_text("from scripts.ha5.api import router\n")
    client = HOME / "desktop-plugins" / NAME
    client.mkdir(parents=True)
    src = Path(__file__).resolve().parents[2] / "plugins" / NAME / "desktop" / "plugin.js"
    (client / "plugin.js").write_bytes(src.read_bytes())
    config = HOME / "config.yaml"
    data = json.loads(config.read_text())
    data["plugins"]["enabled"].append(NAME)
    config.write_text(json.dumps(data))
    diag.stage("normal")


def compare(model, env, identity, password):
    import httpx
    from .clients import ORIGIN, PAGE, login

    sid = ha4.dialogue(model, env, "Begin the Inbox review.")
    who = Caller(**identity, session=sid)
    ha4.save("bound", sid)
    ha4.grant(who, (OPS,))
    rows = {}
    with httpx.Client(base_url=ORIGIN, trust_env=False, timeout=6) as browser:
        check(browser.get(ROUTE).status_code == 401, "anonymous_summary")
        login(browser, password)
        for case, expected in diag.CASES.items():
            diag.stage(case)
            source = diag.panel(now=fixtures.NOW)["diagnostics"]
            check(diag.facts(source) == expected, "source")
            response = browser.get(ROUTE)
            check(response.status_code == 200 and response.headers["cache-control"] == "no-store",
                  "plugin_read")
            actual = response.json()
            check(actual == compact(source) and actual["status"] == source["status"] and
                  actual["checked_at"] == source["checked_at"], "projection")
            for name, row in source["sources"].items():
                check(all(actual["sources"][name][key] == row[key] for key in
                          ("status", "freshness", "observed_at", "expires_at")), "source_freshness")
            check(len(actual["issues"]) == len(source["issues"]), "deviations")
            answer = ha4.dialogue(model, env, "Что требует вмешательства?", who, OPS, {})
            diag.compare_text(source, answer)
            for item in actual["issues"]:
                check(item["reason"] in answer and item["action"] in answer, "reason")
            rows[case] = dict(status=actual["status"], coverage=actual["coverage"],
                              deviations=actual["total"], sources=len(actual["sources"]))
        cookies = dict(browser.cookies.items())
        check(browser.post("/auth/logout", headers=PAGE).status_code == 302, "logout")
        with httpx.Client(base_url=ORIGIN, cookies=cookies, trust_env=False) as revoked:
            check(revoked.get(ROUTE).status_code == 401, "revoked_summary")
    ha4.grant(replace(who, owner="other"))
    ha4.dialogue(model, env, "Чужой сеанс", who, OPS, {}, deny=True)
    ha4.grant(who, ())
    ha4.dialogue(model, env, "Доступ отозван", who, OPS, {}, deny=True)
    return rows
