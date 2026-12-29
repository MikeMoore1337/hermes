"""Opt-in HA-4. Run only the reviewed bundle on the verified HA-1 image."""

import json
from pathlib import Path
import signal
import subprocess
import time

from scripts import ha1_lab as lab

ROOT = Path(__file__).resolve().parents[1]
# Code from the separate Package 03 PR is only executed in the verified networkless
# container. Do not copy its implementation into this branch or follow a moving ref.
DIAGNOSTICS = "912765487643b327c9260b1a5901f18cc318dc9d"
DEPENDENCY = ("control_center/diagnostic_data.py", "control_center/diagnostic_history.py",
              "control_center/diagnostic_release.py", "control_center/diagnostics.py",
              "control_center/diagnostic_mcp.py", "control_center/operator_inbox.py",
              "control_center/snapshot.py", "tests/diagnostics_cases.py")
MODULES = {
    "scripts": "ha1_probe",
    "scripts/ha2": "budget peer probe",
    "scripts/ha3": "access actions loopback probe",
    "scripts/ha4": "access diagnostics fixtures inbox native probe quality scout",
    "tests": "commander_cases",
    "control_center": ("engineering_view github_observe_view github_projects_view infrastructure "
                       "brc_snapshot brc_source_check"),
    "qa_advisor": ("ci_snapshot watch_once public_project_observe "
                   "core deppilot engineering_feed github_event_observe github_observe_feed "
                   "github_public merge_control no_follow opensource_radar release_guard signal_store"),
    "research_scout": ("abstract_quality article_integrity core crossref daily_digest europe_pmc "
                       "pubmed_fetch report_view review_draft"),
}


def dependency():
    return {path: subprocess.check_output(["git", "show", f"{DIAGNOSTICS}:{path}"],
                                          cwd=ROOT, timeout=10).decode() for path in DEPENDENCY}


def payload():
    files = [f"{folder}/{name}.py" for folder, names in MODULES.items() for name in names.split()]
    files += ["scripts/ha4/skill/SKILL.md", "plugins/cloudflare-workers-ai-free/__init__.py",
              "plugins/cloudflare-workers-ai-free/plugin.yaml"]
    data = {path: (ROOT / path).read_text(encoding="utf-8") for path in files}
    data["control_center/commander_catalog.json"] = (ROOT / "control_center/commander_catalog.json").read_text()
    data["tests/__init__.py"] = ""
    data.update(dependency())
    return f"""
import json, os, sys, signal, logging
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
logging.disable(logging.CRITICAL)
from scripts.ha4.probe import run
print(json.dumps(run()), file=out, flush=True)
""".encode()


def main():
    before = lab.checkout()
    lab.pin.require(not before[1], "commit the lab before collecting evidence")
    lab.local_engine()
    started = time.monotonic()
    report = lab.exercise(True, probe=payload())
    lab.pin.require(lab.checkout() == before, "checkout changed")
    report.update(project_sha=before[0], diagnostics_sha=DIAGNOSTICS, version=lab.pin.TAG,
                  elapsed_s=round(time.monotonic() - started, 3))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    main()
