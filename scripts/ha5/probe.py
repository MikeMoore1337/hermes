"""Only inside the HA-1 sandbox."""

from contextlib import nullcontext
import os

from scripts.ha1_probe import check, gateway, sandbox
from scripts.ha2.peer import account
from scripts.ha4 import probe as ha4
from . import clients, cron, summary, transport


def run(neighbor):
    report = {"sandbox": sandbox(pids=320), "gateways": []}
    with account(limit=50) as model:
        identity = ha4.setup(model.url)
        password = clients.configure()
        if not neighbor:
            summary.install()
        env = dict(os.environ, PYTHONPATH="/tmp/bundle", HA4_LAB_CLIENT=identity["client"])
        with (nullcontext() if neighbor else transport.transport(env)) as peer:
            with gateway(env, report["gateways"]) as instance:
                if not neighbor:
                    report["telegram"] = transport.inbound(peer, model)
                result = clients.exercise(env, instance, model, password, neighbor)
                if not neighbor:
                    report["resume"] = result.pop("resume")
                    report["parity"] = summary.compare(model, env, identity, password)
                report["protocol"] = result
            if not neighbor:
                import httpx

                try:
                    httpx.get(clients.ORIGIN + summary.ROUTE, timeout=2, trust_env=False)
                except httpx.ConnectError:
                    report["offline"] = "unavailable"
                else:
                    raise ValueError("listener_after_shutdown")
                check(peer.messages == [transport.REPLY], "unexpected_background_message")
                report["schedule"] = cron.exercise(model, peer)
        budget = model.budget.report()
        check(model.posts == budget["local_attempts"] and all(
            row["outcome"] == "ok" for row in budget["receipts"]), "unexpected_budget")
        report["posts"] = model.posts
        report["budget"] = {"attempts": budget["local_attempts"], "cap": model.grant.attempts,
                            "cost": budget["cost"]}
    return report
