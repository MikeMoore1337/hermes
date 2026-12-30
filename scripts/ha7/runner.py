"""One-way migration and cold rollback with independent, disposable engine processes."""

import json
from pathlib import Path
import secrets
import sys
import time

from scripts import ha1_candidate as candidate, ha1_lab as lab
from scripts.ha1_candidate import require
from scripts.ha7 import baseline

ROOT = Path(__file__).resolve().parents[2]
FILES = ("ha1_probe", "ha2/snapshot", "ha7/storage", "ha7/probe", "ha7/faults")
# Observed at d4d0a363, before and after the first Gateway start on this exact pair.
SOURCE_SCHEMA = "81cb313bf0327bc28f372849987e5628f34cad34285b71fb67d41604e829f19b"
OPEN_SCHEMA = "2a6ab7312a8f747662a8321335fa366f5cdc155c0e421755e0d01d1045079ee7"
GATEWAY_SCHEMA = "1936c54c6c46c778b2065c0f5266d1772dd3997c60453a2dd16c62e8da95aaed"
INTERFACES = frozenset(("cli", "gateway", "mcp", "plugins", "webapp"))


def payload(stage, token, job=None, checkpoint=None):
    data = {"scripts/" + name + ".py": (ROOT / "scripts" / (name + ".py")).read_text(encoding="utf-8")
            for name in FILES}
    packet, manifest = checkpoint or (None, None)
    args = json.dumps([stage, baseline.COMMIT, candidate.COMMIT, token, job, packet, manifest])
    return f"""
import json, os, sys, signal, traceback, logging
from pathlib import Path
signal.alarm(205)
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
try:
    from scripts.ha7.probe import run
    report = run(*json.loads({args!r}))
except Exception as exc:
    frames = traceback.extract_tb(exc.__traceback__)[-5:]
    report = dict(error=type(exc).__name__, location=[
        [Path(f.filename).name, f.lineno, f.name] for f in frames])
print(json.dumps(report), file=out, flush=True)
""".encode()


def exercise(images):
    token = secrets.token_hex(16)
    results = {}

    def stage(name, artifact, job=None, checkpoint=None):
        print(f"Testing {name} with {artifact.TAG}", file=sys.stderr, flush=True)
        started = time.monotonic()
        result = lab._exercise(artifact, True, probe=payload(name, token, job, checkpoint),
                               mirror=images[artifact]["mirror"])
        probe = result["probe"]
        if "error" in probe:
            raise RuntimeError(f"{name}: {probe['error']} in {probe['location']}")
        require(probe["stage"] == name and (job is None or probe["job"] == job), "unexpected receipt")
        results[name] = dict(probe["facts"], elapsed_ms=round((time.monotonic() - started) * 1000),
                             containers_remaining=result["containers_remaining"])
        return probe

    original = stage("seed", baseline)
    job = original["job"]
    cold = original["packet"], original["manifest"]
    require(cold[1]["engine"] == baseline.COMMIT and cold[1]["schema"] == SOURCE_SCHEMA,
            "unrecognized baseline")
    try:
        new = stage("migrate", candidate, job, cold)
        require(new["manifest"]["engine"] == candidate.COMMIT
                and results["migrate"]["schema"] == OPEN_SCHEMA
                and new["manifest"]["schema"] == GATEWAY_SCHEMA, "unexpected migration")
        stage("restart", candidate, job, (new["packet"], new["manifest"]))
        require(results["restart"]["schema"] == GATEWAY_SCHEMA, "drift after restart")
    finally:
        stage("rollback", baseline, job, cold)
    require(results["seed"]["schema"] == results["rollback"]["schema"] == SOURCE_SCHEMA, "rollback mismatch")
    interfaces = results["migrate"]["interfaces"]
    require(set(interfaces) == INTERFACES and all(v is True for v in interfaces.values()),
            "candidate interface missing")
    stage("first", candidate)
    return results
