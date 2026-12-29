"""Run opt-in HA-2 receipts using HA-1's verified, offline container."""

from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import secrets
import signal
import time

from scripts import ha1_lab as lab

ROOT = Path(__file__).resolve().parents[1]
MODULES = ("budget", "peer", "probe", "profiles", "snapshot", "tools", "delegation",
           "schedule", "cron_probe")
CASES = ("dialogue", "failures", "profile", "neighbor", "tools", "pair", "partial", "cancel",
         "stall", "forbidden", "schedule")


def payload(case, nonce):
    # Explicit file list. Never mount the checkout, a host profile or the Docker socket.
    files = ["scripts/ha1_probe.py", *[f"scripts/ha2/{m}.py" for m in MODULES],
             "plugins/cloudflare-workers-ai-free/__init__.py",
             "plugins/cloudflare-workers-ai-free/plugin.yaml"]
    data = {name: (ROOT / name).read_text(encoding="utf-8") for name in files}
    return f"""
import json, os, sys, signal
from pathlib import Path
signal.alarm(215)
root = Path('/tmp/bundle')
root.mkdir(mode=0o700)
for name, data in {data!r}.items():
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)
sys.path[:0] = [str(root), '/opt/hermes']
out = os.fdopen(os.dup(1), 'w')
os.dup2(2, 1)
from scripts.ha2.probe import run
print(json.dumps(run({case!r}, {nonce!r})), file=out, flush=True)
""".encode()


def collect(case):
    try:
        receipt = lab.exercise(True, probe=payload(case, secrets.token_hex(12)),
                               pids=320 if case == "tools" else 160)
    except Exception as exc:
        raise RuntimeError(f"HA-2 {case} failed") from exc
    lab.pin.require(receipt["probe"]["case"] == case, "wrong case")
    return receipt


def paired_profiles():
    # Same absolute paths, different markers and kernel namespaces, overlapping lifetimes.
    with ThreadPoolExecutor(2) as pool:
        primary = pool.submit(collect, "profile")
        neighbor = collect("neighbor")
        owner = primary.result()
    a, b = owner["probe"], neighbor["probe"]
    lab.pin.require(all(a[k] != b[k] for k in ("pid_ns", "mount_ns")) and
                    max(a["opened"], b["opened"]) < min(a["checked"], b["checked"]),
                    "profile separation not witnessed")
    return {"profile": owner, "neighbor": neighbor}


def main():
    before = lab.checkout()
    lab.pin.require(not before[1], "commit the lab before collecting evidence")
    lab.local_engine()
    started = time.monotonic()
    cases = {}
    for case in CASES:
        if case in cases:
            continue
        if case == "profile":
            cases.update(paired_profiles())
        else:
            cases[case] = collect(case)
    lab.pin.require(lab.checkout() == before, "checkout changed")
    print(json.dumps({"project_sha": before[0], "cases": cases,
                      "elapsed_s": round(time.monotonic() - started, 3)}, indent=2, sort_keys=True))


if __name__ == "__main__":
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    main()
