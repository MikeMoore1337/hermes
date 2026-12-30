"""HA-7.2. Verify two pinned builds on a disposable, local Docker engine."""

import argparse
import json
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
    require(lab.checkout() == before, "checkout changed")
    report["elapsed_s"] = round(time.monotonic() - started, 3)
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    main()
