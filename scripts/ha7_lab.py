"""HA-7.2. Verify two pinned builds on a disposable, local Docker engine."""

import argparse
import json
import secrets
import signal
import sys
import time

from scripts import ha1_candidate as candidate, ha1_lab as lab
from scripts.ha1_candidate import require
from scripts.ha7 import baseline, runner

BUILDS = (baseline, candidate)


def verify(artifact, *, prepare=False):
    require(artifact in BUILDS, "unknown build")
    for mirror in (False, True):
        ref = artifact.image_ref(mirror)
        try:
            if prepare:
                lab.docker("pull", "--platform", "linux/amd64", ref, timeout=900)
            else:
                lab.docker("image", "inspect", ref)
        except RuntimeError:
            if not mirror:
                continue
            raise
        # A verification error is final. Only an unavailable image permits a mirror.
        result = lab._exercise(artifact, False, probe=None, mirror=mirror)
        return dict(result, tag=artifact.TAG, mirror=mirror)


def extensions(mirror):
    """Re-run the existing native checks on the target, with local fixtures only."""
    from scripts import ha2_lab, ha3_lab, ha4_lab

    def run(name, payload):
        print(f"Testing {name}", file=sys.stderr, flush=True)
        receipt = lab.exercise(True, probe=payload, mirror=mirror)
        require(receipt["engine"] == candidate.COMMIT and receipt["containers_remaining"] == 0
                and receipt["probe"]["children_remaining"] == 0, "extension cleanup")
        return receipt["probe"]

    cron = run("HA-2 schedule", ha2_lab.payload("schedule", secrets.token_hex(12)))
    require(cron["local_deliveries"] == 2 and cron["acknowledged"] == cron["unknown_paused"] == 1
            and cron["active_schedules"] == 0, "schedule replay")
    mcp = run("HA-3 MCP", ha3_lab.payload())
    require(mcp["matched_commander"] is True and mcp["refused_before_dispatch"] == 8,
            "unexpected tool permissions")
    plugin = run("HA-4 plugins", ha4_lab.payload())
    require(plugin["cold_disable"] is True and plugin["denials"]["disabled"] == 3,
            "extension remained active")
    return {"local_deliveries": cron["local_deliveries"], "unknown_paused": cron["unknown_paused"],
            "mcp_sdk": mcp["mcp_sdk"], "refused": mcp["refused_before_dispatch"],
            "disabled_tools": plugin["denials"]["disabled"], "cold_disable": plugin["cold_disable"]}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("prepare", "verify", "run"))
    args = parser.parse_args()
    before = lab.checkout()
    require(not before[1], "commit the lab before collecting evidence")
    lab.local_engine()
    started = time.monotonic()
    report = {"project_sha": before[0], "action": args.action, "production_authorized": False}
    for name, artifact in zip(("baseline", "candidate"), BUILDS):
        print(f"Checking {artifact.TAG}", file=sys.stderr, flush=True)
        report[name] = verify(artifact, prepare=args.action == "prepare")
    if args.action == "run":
        report["migration"] = runner.exercise({baseline: report["baseline"], candidate: report["candidate"]})
        report["extensions"] = extensions(report["candidate"]["mirror"])
        # HA-5.1 still reproduces an active WebSocket after logout in this exact build.
        report["clients"] = {"webapp_assets": "verified", "session_revocation": "known_failure_1154",
                             "iphone": "not_run"}
        report["decision"] = "hold"
    require(lab.checkout() == before, "checkout changed")
    report["elapsed_s"] = round(time.monotonic() - started, 3)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    main()
