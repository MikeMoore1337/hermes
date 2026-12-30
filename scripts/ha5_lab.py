"""Run the HA-5 disposable client and channel probes on the verified HA-1 image."""

import argparse
import base64
import hashlib
import json
from pathlib import Path
import signal
import time

from scripts import ha1_lab as lab
from scripts.ha4_lab import ROOT, bundle
from scripts.ha5 import clients

MODULES = ("clients", "probe", "telegram", "transport", "channel", "pilot", "delivery", "cron", "api", "summary",
           "owner", "journal", "secure", "approved", "operator")


def playwright(archive):
    """Reuse the pinned test dependency without installing a browser or running npm in the lab."""
    package = json.loads((ROOT / "control_center/frontend/package-lock.json").read_text())
    expected = package["packages"]["node_modules/playwright-core"]["integrity"]
    with archive.open("rb") as stream:
        raw = stream.read(4_000_001)
    integrity = "sha512-" + base64.b64encode(hashlib.sha512(raw).digest()).decode()
    lab.pin.require(integrity == expected and len(raw) <= 4_000_000, "playwright archive mismatch")
    return base64.b64encode(raw).decode()


def payload(neighbor=None, archive=None, *, owner_probe=None):
    data = bundle()
    if owner_probe is not None:
        path = "scripts/ha5/approved_probe.py"
        data[path] = (ROOT / path).read_text(encoding="utf-8")
    data["scripts/ha5_auth.py"] = (ROOT / "scripts/ha5_auth.py").read_text(encoding="utf-8")
    data["scripts/ha5_operator.py"] = (ROOT / "scripts/ha5_operator.py").read_text(encoding="utf-8")
    entry = "plugins/ha5-inbox/desktop/plugin.js"
    data[entry] = (ROOT / entry).read_text(encoding="utf-8")
    data["scripts/ha2/schedule.py"] = (ROOT / "scripts/ha2/schedule.py").read_text(encoding="utf-8")
    for module in MODULES:
        path = f"scripts/ha5/{module}.py"
        data[path] = (ROOT / path).read_text(encoding="utf-8")
    encoded = playwright(archive) if archive and not neighbor else ""
    if encoded:
        for name in ("index.html", "app.js", "style.css"):
            path = "control_center/web/" + name
            data[path] = (ROOT / path).read_text(encoding="utf-8")
        data["scripts/ha5/browser.cjs"] = (ROOT / "scripts/ha5/browser.cjs").read_text(encoding="utf-8")
    return f"""
import json, logging, os, signal, sys, traceback
from pathlib import Path
signal.alarm(215)
root = Path('/tmp/bundle')
root.mkdir(mode=0o700)
for name, data in {data!r}.items():
    path = root / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(data)
if encoded := {encoded!r}:
    import base64, io, tarfile
    with tarfile.open(fileobj=io.BytesIO(base64.b64decode(encoded)), mode="r:gz") as tg:
        tg.extractall('/tmp', filter="data")
sys.path[:0] = [str(root), '/opt/hermes']
out = os.fdopen(os.dup(1), 'w')
with open('/dev/null', 'w') as null:
    os.dup2(null.fileno(), 1)
    os.dup2(null.fileno(), 2)
logging.disable(logging.CRITICAL)
try:
    from scripts.ha5.{"approved_probe" if owner_probe is not None else "probe"} import run
    report = run({(owner_probe if owner_probe is not None else neighbor)!r})
except Exception as error:
    # No logs, argument values, connection strings or supplied error text.
    frames = traceback.extract_tb(error.__traceback__)
    report = dict(failed=type(error).__name__, lines=[
        [Path(f.filename).name, f.lineno] for f in frames if '/tmp/bundle/' in f.filename])
print(json.dumps(report), file=out, flush=True)
""".encode()


def exercise(neighbor=None, archive=None):
    report = lab.exercise(True, probe=payload(neighbor, archive), pids=320)
    if "failed" in report["probe"]:
        raise RuntimeError(report["probe"])
    return report


def logout_passed(protocol):
    logout = protocol["logout"]
    return (clients.socket_revoked(logout["socket"]) and protocol["open_socket_revoked"]
            and protocol["relogin"] and protocol["sibling_kept"] and protocol["old_login_denied"]
            and logout["saved_ticket_status"] in (401, 403) and logout["sibling_ticket_accepted"]
            and 0 <= logout["saved_ticket_check_ms"] < (logout["saved_ticket_ttl_s"] - 1) * 1000
            and logout["sibling_http"] and logout["sibling_same_socket"] and logout["sibling_after_restart"]
            and all(row["sessions"] == row["refresh"] == 401 and row["new_ticket"] in (401, 403)
                    for row in (logout["before_restart"], logout["after_restart"])))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--owner-probe", choices=("sent", "lost_ack"), help="Offline approval flow only")
    parser.add_argument("--mirror", action="store_true", help="Use the local pinned mirror for --owner-probe")
    parser.add_argument("--playwright-core", type=Path, help="Local npm tarball matching the frontend lock")
    parser.add_argument("--screenshots", type=Path, help="New folder for synthetic card PNGs")
    args = parser.parse_args()
    if args.mirror and not args.owner_probe or args.owner_probe and (args.screenshots or args.playwright_core):
        parser.error("--owner-probe is separate from the browser probe and required for --mirror")
    if args.screenshots and not args.playwright_core:
        parser.error("--screenshots needs --playwright-core")
    before = lab.checkout()
    lab.pin.require(not before[1], "commit the lab before collecting evidence")
    lab.local_engine()
    if args.owner_probe:
        result = lab.exercise(True, probe=payload(owner_probe=args.owner_probe == "lost_ack"),
                              pids=320, mirror=args.mirror)
        if "failed" in result["probe"]:
            raise RuntimeError(result["probe"])
        lab.pin.require(lab.checkout() == before, "checkout changed")
        print(json.dumps(dict(project_sha=before[0], **result), indent=2))
        return
    started = time.monotonic()
    report = exercise(archive=args.playwright_core)
    # Pass only the synthetic conversation identifier to an independent empty home.
    other = exercise(report["probe"].pop("resume"))
    report["neighbor"] = other["probe"]
    protocol = report["probe"]["protocol"]
    screens = protocol["webapp"].pop("screens", {})
    report["acceptance"] = dict(
        native_desktop="NOT_RUN", native_iphone="NOT_RUN", live_telegram="NOT_RUN",
        open_socket_logout="PASS" if logout_passed(protocol) else "FAIL",
        owner_selective_revoke="NOT_RUN",
        webapp="PASS" if protocol["webapp"].get("seen_on_return") else "NOT_RUN",
    )
    if args.screenshots:
        args.screenshots.mkdir(parents=True, exist_ok=False)
        for width in (1440, 390, 320):
            for case in ("normal", "incident", "missing", "stale", "partial", "loading", "error", "recovery"):
                name = f"{width}-{case}"
                raw = base64.b64decode(screens[name], validate=True)
                lab.pin.require(raw.startswith(b"\x89PNG\r\n\x1a\n") and len(raw) < 400000, "invalid PNG")
                (args.screenshots / (name + ".png")).write_bytes(raw)
    lab.pin.require(lab.checkout() == before, "checkout changed")
    report.update(project_sha=before[0], version=lab.pin.TAG,
                  elapsed_s=round(time.monotonic() - started, 3))
    print(json.dumps(report, indent=2, sort_keys=True))


if __name__ == "__main__":
    def interrupted(*_):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, interrupted)
    main()
