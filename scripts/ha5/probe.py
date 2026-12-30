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
                    initial_decisions = transport.TRACE.read_bytes()
                result, jars = clients.exercise(env, instance, model, password, neighbor)
            report["protocol"] = result
            if not neighbor:
                import httpx

                # Only the disposable container holds the two cookie jars. Never serialize them.
                report["resume"] = result.pop("resume")
                posts_before_restart = model.posts
                with gateway(env, report["gateways"]) as restarted:
                    check(instance != restarted, "gateway_restart")
                    result.update(clients.after_restart(restarted, model, password, report["resume"],
                                                        jars, result["logout"]))
                    check(model.posts == posts_before_restart + result["webapp"]["posts"], "restart_posts")
                    report["parity"] = summary.compare(model, env, identity, password)
                try:
                    httpx.get(clients.ORIGIN + summary.ROUTE, timeout=2, trust_env=False)
                except httpx.ConnectError:
                    report["offline"] = "unavailable"
                else:
                    raise ValueError("listener_after_shutdown")
                check(transport.TRACE.read_bytes() == initial_decisions, "telegram_replayed_on_restart")
                check(peer.messages == [transport.REPLY], "unexpected_background_message")
                report["schedule"] = cron.exercise(model, peer)
        budget = model.budget.report()
        check(model.posts == budget["local_attempts"] and all(
            row["outcome"] == "ok" for row in budget["receipts"]), "unexpected_budget")
        report["posts"] = model.posts
        report["budget"] = {"attempts": budget["local_attempts"], "cap": model.grant.attempts,
                            "cost": budget["cost"]}
    return report
