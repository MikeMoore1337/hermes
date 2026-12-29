"""Opt-in HA-3 receipt. Everything except the pinned image is sent on stdin."""

import argparse
import json
from pathlib import Path
import signal
import time

from scripts import ha1_lab as lab
from scripts.h15_brc_harden_gateway import POLICY_SOURCE
from scripts.h15_workspace_router import load_registry

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("access", "loopback", "probe", "actions", "action_probe")


def workspaces():
    # Same registry transformation as #454. Never bundle terminal/Git helpers.
    cfg = load_registry()
    rows = [{"name": x["name"], "aliases": x["aliases"], "branch": x["branch"],
             "root": cfg["workspace_root"] + "/" + x["name"],
             "origin": "https://github.com/MikeMoore1337/" + x["repository"] + ".git"}
            for x in cfg["workspaces"]]
    code = (ROOT / "deploy/h15/hermes-workspaces.template.ts").read_text(encoding="utf-8")
    fields = {"DEVICE_NAME": cfg["device_name"], "CATALOG": rows, "SUPPORT_IDS": [],
              "SANDBOX_HELPER": "", "PERSONAL_GIT_HELPER": "", "WINDOWS_GIT_HELPER": ""}
    for name, value in fields.items():
        marker = f"__HERMES_{name}__"
        lab.pin.require(code.count(marker) == 1, "workspace template changed")
        code = code.replace(marker, json.dumps(value))
    return code


def payload():
    files = ["scripts/ha1_probe.py", *[f"scripts/ha2/{m}.py" for m in ("budget", "peer", "probe")],
             *[f"scripts/ha3/{m}.py" for m in MODULES], "scripts/ha3/commander.mjs",
             "plugins/cloudflare-workers-ai-free/__init__.py",
             "plugins/cloudflare-workers-ai-free/plugin.yaml"]
    data = {name: (ROOT / name).read_text(encoding="utf-8") for name in files}
    data["scripts/ha3/workspaces.mts"] = workspaces()
    operations = (ROOT / "deploy/h15/hermes-operations.template.ts").read_text(encoding="utf-8")
    dependency = "from './hermes-policy.js'"
    lab.pin.require(operations.count(dependency) == 1, "operations template changed")
    data["scripts/ha3/operations.mts"] = operations.replace(dependency, "from './policy.mts'")
    data["scripts/ha3/policy.mts"] = POLICY_SOURCE
    data["scripts/ha3/executor.mjs"] = (ROOT / "scripts/ha3/executor.mjs").read_text(encoding="utf-8")
    data["scripts/ha3/catalog.json"] = (ROOT / "control_center/commander_catalog.json").read_text()
    return f"""
import json, os, sys, signal, logging
from pathlib import Path
signal.alarm(200)
root = Path('/tmp/bundle')
root.mkdir(mode=0o700)
for name, data in {data!r}.items():
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)
sys.path[:0] = [str(root), '/opt/hermes']
out = os.fdopen(os.dup(1), 'w')
os.dup2(2, 1)
logging.disable(logging.CRITICAL)
from scripts.ha3.probe import run
print(json.dumps(run()), file=out, flush=True)
""".encode()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mirror", action="store_true", help="use the same digest from mirror.gcr.io")
    args = parser.parse_args()
    before = lab.checkout()
    lab.pin.require(not before[1], "commit the lab before collecting evidence")
    lab.local_engine()
    started = time.monotonic()
    report = lab.exercise(True, probe=payload(), mirror=args.mirror)
    lab.pin.require(lab.checkout() == before, "checkout changed")
    report.update(project_sha=before[0], elapsed_s=round(time.monotonic() - started, 3))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    main()
