"""Only inside the HA-1 sandbox."""

import os

from scripts.ha1_probe import check, sandbox
from scripts.ha2.peer import account
from scripts.ha4 import probe as ha4
from . import clients, cron, pilot, summary, transport


def run(neighbor):
    report = {"sandbox": sandbox(pids=320), "gateways": []}
    with account(limit=50) as model:
        identity = ha4.setup(model.url)
        password = clients.configure()
        if not neighbor:
            summary.install()
        # The verified HA-1 sandbox has no host mounts. Only its synthetic run uses tmpfs.
        os.environ["HA5_STATE_DIRECTORY"] = "/tmp/ha5-private"
        env = dict(os.environ, PYTHONPATH="/tmp/bundle", HA4_LAB_CLIENT=identity["client"])
        with transport.transport(env, install=not neighbor) as peer:
            if not neighbor:
                report["binding"] = transport.pair(env, report["gateways"], peer, model)
                # A separate synthetic owner decision. Pairing alone confers no dialogue or delivery rights.
                transport.permit(transport.OWNER)
                approval = pilot.prepare(env, model, peer)
            with transport.private_gateway(env, report["gateways"], peer) as instance:
                if not neighbor:
                    report["pilot"] = pilot.observe(approval, peer, model)
                    report["telegram"] = transport.inbound(peer, model)
                    initial_decisions = transport.decisions()
                result, jars = clients.exercise(env, instance, model, password, neighbor)
            report["protocol"] = result
            if neighbor:
                check(not peer.calls and not peer.targets and not model.posts, "unguarded_adapter")
                report["missing_plugin_blocked"] = True
            else:
                import httpx

                # Only the disposable container holds the two cookie jars. Never serialize them.
                report["resume"] = result.pop("resume")
                posts_before_restart = model.posts
                with transport.private_gateway(env, report["gateways"], peer) as restarted:
                    check(instance != restarted, "gateway_restart")
                    result.update(clients.after_restart(restarted, model, password, report["resume"],
                                                        jars, result["logout"]))
                    check(model.posts == posts_before_restart + result["webapp"]["posts"], "restart_posts")
                    report["parity"] = summary.compare(model, env, identity, password)
                    report["telegram"].update(transport.after_restart(peer, model, initial_decisions))
                    pilot.after_restart(approval)
                    report["pilot"]["restart_blocked"] = True
                    # Explicit fresh synthetic grant for separate fault-injection jobs only.
                    transport.permit(transport.OWNER)
                    report["schedule"] = cron.exercise(model, peer)
                    check(peer.tls_versions, "unobserved_tls")
                    report["tls"] = sorted(peer.tls_versions)
                    journal = transport.owner_journal()
                    journal.revoke(approval.binding)
                    cron.refused("unbound", journal.binding, transport.BOT_ID, transport.OWNER.recipient)
                    report["binding"]["revoked"] = True
                try:
                    httpx.get(clients.ORIGIN + summary.ROUTE, timeout=2, trust_env=False)
                except httpx.ConnectError:
                    report["offline"] = "unavailable"
                else:
                    raise ValueError("listener_after_shutdown")
        budget = model.budget.report()
        check(model.posts == budget["local_attempts"] and all(
            row["outcome"] == "ok" for row in budget["receipts"]), "unexpected_budget")
        report["posts"] = model.posts
        report["budget"] = {"attempts": budget["local_attempts"], "cap": model.grant.attempts,
                            "cost": budget["cost"]}
    return report
