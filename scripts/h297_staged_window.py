"""One new, independently approved window for the never-started #297 pair.

The original intent binds the old decision, container labels and original
snapshot. A new approval and a fresh backup are mandatory. Never replay the
first command, rewrite its journal or restore a database into production.
"""
from datetime import datetime
import json
import os
from pathlib import Path
import re
import select
import subprocess
import sys
import time

from scripts import h297_observer_rollout as first
from scripts.h297_observer_rollout import gc, host, legacy, pair, plan, require, rotation, tx, v2

ORIGINAL = "b5b6befd814f7c0ed46798c72b508df893f352cb"
# Reviewed source revision of the second window. Never infer an approved
# release from the journal being checked.
WINDOW_RELEASE = "65f951dac4f223392619e03b0b0b0c97050bd0e8"
INTENT = "e07524117cde3128cc7f7d623420cfff0e42564c7c28230ca2c0aa0280c3ca8c"
STAGED_INVENTORY = "32b746e099366c1c3ff01ec966bcf8d28b558ca72ee1d1dc523346cc3172a0a2"
STATE = pair.ROOT / "h297-staged-window"
OWNER = STATE / "decision"
SETTLE = first.previous.SETTLE


def release_gate(release):
    require(release != ORIGINAL and rotation.installed_release(release, Path(__file__).resolve().parents[1])
            and tx.RELEASE.read_text().strip() == release, "RELEASE_DRIFT")


def delivery(release):
    # This gate is only for a new switch. A broken UI must not prevent a return.
    base = Path(__file__).resolve().parents[1]
    ui = Path("/opt/hermes-control-center")

    def read(root):
        path = root / ".deployment-receipt.txt"
        info = path.lstat()
        require(info.st_uid == 0 and info.st_mode in (0o100400, 0o100440, 0o100444)
                and info.st_nlink == 1 and info.st_size < 4096, "RECEIPT_MODE")
        lines = path.read_text().splitlines()
        fields = dict(line.split("=", 1) for line in lines)
        require(len(lines) == len(fields) and fields["SHA"] == root.name[5:]
                and fields["RESIDENT_ACTIVATED"] == "no", "RECEIPT_DRIFT")
        return fields

    current = read(base)
    previous = read(base.parent / ("main-" + ORIGINAL))
    backup = Path(current["BACKUP"])
    old = ui / "releases" / ("main-" + ORIGINAL)
    require(current["GC_MODE"] == previous["GC_MODE"] in ("owner_disabled_pinned", "source")
            and re.fullmatch("[a-f0-9]{64}", current["ARCHIVE_SHA256"])
            and (ui / "current").resolve(strict=True) == ui / "releases" / ("main-" + release)
            and current["PREVIOUS_UI"] == str(old) and old.resolve(strict=True) == old and old.is_dir()
            and backup.parent == base.parent and backup.name.startswith(".backup-" + release[:12] + "-")
            and backup.resolve(strict=True) == backup and (backup / "scripts").is_dir(), "ROLLBACK_DRIFT")
    units = ["hermes-control-center.service"] + [
        "hermes-" + name + ".timer" for name in ("discovery", "ops-watch", "ops-alerts", "qa-watch",
                                                "research-scout", "control-center-snapshot")]
    health = subprocess.run(["/usr/bin/systemctl", "is-active", *units], stdin=subprocess.DEVNULL,
                            capture_output=True, timeout=10)
    require(health.returncode == 0 and health.stdout.splitlines() == [b"active"] * len(units), "UNITS")


def check_backup(record):
    name = record["backup"]
    path = legacy.BACKUPS / name
    require(path.parent == legacy.BACKUPS and path.name == name and name.startswith("relay-")
            and name.endswith(".sqlite3"), "SNAPSHOT_NAME")
    st = path.lstat()
    require(st.st_uid == 0 and st.st_mode == 0o100600 and st.st_nlink == 1
            and 0 < st.st_size <= 16 << 20 and pair.digest(path.read_bytes()) == record["backup_sha"],
            "SNAPSHOT_DRIFT")


def source():
    gc.private_dir(first.STATE, mode=0o700)
    require({p.name for p in first.STATE.iterdir()} == {"intent", "relay", "proxy"}, "FIRST_STATE")
    raw = pair.private_record(first.STATE / "intent")
    require(pair.digest(raw) == INTENT, "INTENT_DRIFT")
    record = json.loads(raw)
    prior = first.predecessor()
    previous = gc.private_json(first.OWNER, mode=0o600)
    require(previous["release"] == ORIGINAL and previous["start_utc"] == 1798473960
            and previous["scope"] == "h297-observer-only" and previous["runtime"] == first.MANIFEST
            and v2.fingerprint(previous) == record["approval"], "FIRST_DECISION")
    require(raw == v2.encode(dict(old=prior["new"], clients=prior["clients"], image=first.MANIFEST,
                                  approval=record["approval"], backup=record["backup"],
                                  backup_sha=record["backup_sha"])), "FIRST_BINDING")
    check_backup(record)
    record["new"] = [pair.private_record(first.STATE / role).decode("ascii") for role in ("relay", "proxy")]
    # PairContainers checks the syntax and disjointness of all four immutable IDs.
    pair.PairContainers(host.docker, host.inspect, tuple(record["old"]), tuple(record["new"]), transaction="h297")
    return record


def ready(record):
    plan.capacity()
    plan.artifacts()
    require(rotation.runtime_pin() == first.RUNTIME and
            v2.fingerprint(rotation.collect()[0]) == STAGED_INVENTORY, "INVENTORY_DRIFT")
    prior = first.predecessor()
    tx.verify_ids(prior)
    require(record["old"] == prior["new"] and first.candidate() == first.MANIFEST, "IMAGE_DRIFT")
    actions = first.verify(record, staged=True)
    require(plan.up.current_gate(host.inspect(pair.NAMES[0]), first.MANIFEST, h371=True) == plan.MANIFEST
            and plan.probe_wss(tuple(record["old"])) is True and legacy.devices() == 9, "LIVE_PAIR")
    return actions


def document(release, record, start):
    return dict(scope="h297-created-pair-only", release=release, start_utc=start, intent=INTENT,
                first_binding=v2.fingerprint(record), inventory=STAGED_INVENTORY, baseline=first.RUNTIME,
                runtime=first.MANIFEST, source=first.SOURCE, archive=first.ARCHIVE, wss=plan.PROXY_SHA,
                report=first.REPORT, ledger=first.LEDGER, accepted_residual_cves=list(first.RISK),
                reconnect_seconds=SETTLE, security_qa_approved=True, authorize_switch_and_rollback=True)


def decision(release, record, *, recovery=False, historical=False):
    gc.private_dir(STATE, mode=0o700)
    doc = gc.private_json(OWNER, mode=0o600)
    start = doc["start_utc"]
    if historical:
        require(recovery, "AUDIT_ONLY")
    expected = WINDOW_RELEASE if historical and doc.get("release") != release else release
    require(type(start) is int and start > 0 and v2.encode(doc) == v2.encode(document(expected, record, start)),
            "DECISION_DRIFT")
    release_gate(release)
    if not recovery:
        require(start <= time.time() < start + 1200, "WINDOW_CLOSED")
    return v2.fingerprint(doc)


def authorize(release, record):
    require(sys.stdin.isatty() and sys.stdout.isatty(), "OWNER_TTY")
    phrase = "SWITCH H297 " + release[:12]
    print("H297 owner decision. Release", release, "image", first.MANIFEST)
    print("One hour, nine existing clients, rollback, 14 residual Debian CVEs, no enrollment.")
    require(input("Type " + phrase + " to approve: ") == phrase, "OWNER_REFUSED")
    release_gate(release)
    require(not rotation.present(STATE) and source() == record, "EXISTING_WINDOW")
    start = int(time.time())
    doc = document(release, record, start)
    STATE.mkdir(mode=0o700)
    gc.sync_dir(STATE.parent)
    pair.PairJournal(STATE, v2.fingerprint(doc))._append("decision", v2.encode(doc))
    decision(release, record)
    return dict(status="H297_AUTHORIZED", start_utc=start, end_utc=start + 3600)


def load_checkpoint(release, record, terminal=None, *, historical=False):
    require(not historical or terminal == "committed", "AUDIT_ONLY")
    approval = decision(release, record, recovery=True, historical=historical)
    expected = {"decision", "prepared"}
    if terminal:
        require(terminal in ("restored", "committed"), "UNKNOWN_TERMINAL")
        expected.add(terminal)
    require({p.name for p in STATE.iterdir()} == expected, "CHECKPOINT_STATE")
    raw = pair.private_record(STATE / "prepared")
    if terminal:
        require(pair.private_record(STATE / terminal) == raw, "TERMINAL_DRIFT")
    saved = json.loads(raw)
    check = dict(record, window=approval, backup=saved["backup"], backup_sha=saved["backup_sha"])
    require(check["backup"] != record["backup"] and raw == v2.encode(check), "CHECKPOINT_DRIFT")
    check_backup(check)
    return check


def recover(release, reader):
    record = source()
    check = load_checkpoint(release, record)
    plan.artifacts()
    actions = first.verify(check, staged=False)
    tx.auth_check(check, recovery=True)
    for identity in reversed(check["new"]):
        actions.unstage(identity)
    for identity in check["old"]:
        actions.restore(identity)
    tx.reconnect(reader, check["old"], check["clients"], plan.MANIFEST, budget=SETTLE)
    pair.PairJournal(STATE, check["window"])._append("restored", v2.encode(check))


def observation(since):
    view = first.wait_observation(since)
    rows = view["devices"] + view["personal_devices"] + view["native_devices"]
    stamp = datetime.fromisoformat(view["observed_at"].replace("Z", "+00:00")).timestamp()
    native = {item["name"]: item["status"] for item in view["native_devices"]}
    require(view["schema"] == 1 and since <= stamp <= time.time() and len(rows) == 11 and len(view["workspaces"]) == 5
            and len(native) == 5 and native.get("H454 Windows SCM read-only") == "offline"
            and native.get("H15 Windows native read-only") == "paused"
            and sum(d["status"] == "online" for d in rows) == 9
            and not any(k in json.dumps(view) for k in ("deviceId", "device_id", "token_hash", "user_id")),
            "SNAPSHOT_DRIFT")
    return stamp


def switch(release, reader):
    record = source()
    approval = decision(release, record)
    require({p.name for p in STATE.iterdir()} == {"decision"}, "EXISTING_TRANSACTION")
    ready(record)
    sessions = tuple(record["clients"])
    require(reader.online_fingerprints() == sessions, "CLIENT_DRIFT")
    backup = Path(legacy.snapshot())
    require(backup.name != record["backup"], "FRESH_SNAPSHOT")
    check = dict(record, window=approval, backup=backup.name, backup_sha=pair.digest(backup.read_bytes()))
    tx.auth_check(check)
    actions = ready(record)
    require(source() == record and reader.online_fingerprints() == sessions
            and decision(release, record) == approval, "PRE_SWITCH_DRIFT")
    journal = pair.PairJournal(STATE, approval)
    journal._append("prepared", v2.encode(check))
    require(load_checkpoint(release, record) == check, "CHECKPOINT")
    try:
        for identity in reversed(record["old"]):
            actions.park(identity)
        since = time.time()
        for identity in record["new"]:
            actions.activate(identity)
        tx.reconnect(reader, record["new"], sessions, first.MANIFEST, budget=SETTLE)
        initial = observation(since)
        following = observation(initial + 0.000001)
        tx.auth_check(check)
        plan.capacity()
        tx.reconnect(reader, record["new"], sessions, first.MANIFEST)
    except BaseException:
        recover(release, reader)
        return dict(status="H297_RESTORED", free_bytes=plan.capacity(recovery=True))
    # A failed publication may already have linked the terminal receipt.
    journal._append("committed", v2.encode(check))
    try:
        return dict(audit(release), observations=[initial, following])
    except Exception:
        raise ValueError("COMMITTED_AUDIT_REQUIRED") from None


def audit(release, *, historical=False):
    record = source()
    terminal = "restored" if rotation.present(STATE / "restored") else "committed"
    check = load_checkpoint(release, record, terminal, historical=historical)
    plan.artifacts()
    first.verify(check, staged=False)
    committed = terminal == "committed"
    live, spare, suffix = (("new", "old", first.PARKED) if committed else ("old", "new", first.STAGED))
    for name, active, parked in zip(pair.NAMES, check[live], check[spare], strict=True):
        a, b = host.inspect(name), host.inspect(name + suffix)
        require(a["Id"] == active and a["State"]["Status"] == "running" and b["Id"] == parked
                and b["State"]["Status"] in (("exited",) if committed else ("created", "exited")),
                "TERMINAL_PAIR")
    require(plan.probe_wss(tuple(check[live])) and legacy.devices() == 9, "TERMINAL_HEALTH")
    result = dict(status="H297_" + terminal.upper(), free_bytes=plan.capacity(recovery=True),
                  rollback=True, wss=True, devices=9)
    if committed:
        result.update(panel_stamp=observation(time.time() - 300), profiles=11, projects=5)
    return result


class ReconnectedOwner:
    """Let a cold client start *after* the old relay returns, before the first nonce."""

    def __init__(self, owner):
        self.owner = owner
        self.healthy = owner.healthy
        self.started = False

    def online_fingerprints(self):
        if not self.started:
            print("H297_CONNECT_MCP", flush=True)
            deadline = time.monotonic() + 120
            expected = b'"READY"\n'
            received = bytearray()
            while received != expected:
                left = deadline - time.monotonic()
                require(left > 0 and select.select([0], [], [], left)[0], "CLIENT_NOT_READY")
                fragment = os.read(0, 64)
                received.extend(fragment)
                require(fragment and expected.startswith(received), "CLIENT_NOT_READY")
            self.started = True
        return self.owner.online_fingerprints()


def status(release):
    # Report incomplete states without opening MCP or modifying anything.
    record = source()
    if not rotation.present(STATE):
        return dict(status="H297_UNUSED")
    gc.private_dir(STATE, mode=0o700)
    names = {p.name for p in STATE.iterdir()}
    if names == {"decision", "prepared", "committed"}:
        # Only the read-only status path may distinguish the installed
        # source release from the release that authorized the committed pair.
        return audit(release, historical=True)
    decision(release, record, recovery=True)
    if names == {"decision"}:
        return dict(status="H297_DECISION_ONLY")
    if names == {"decision", "prepared"}:
        load_checkpoint(release, record)
        return dict(status="H297_PREPARED")
    return audit(release)


def execute(mode, release):
    require(mode in ("--plan", "--authorize", "--switch", "--recover", "--audit"), "BAD_MODE")
    plan.owner_host()
    release_gate(release)
    with gc.locked(apply=mode not in ("--plan", "--audit")):
        if mode == "--audit":
            return status(release)
        if mode in ("--plan", "--authorize", "--switch"):
            delivery(release)
        if mode in ("--plan", "--authorize"):
            require(not rotation.present(STATE), "EXISTING_WINDOW")
            record = source()
            ready(record)
            if mode == "--authorize":
                return authorize(release, record)
            return dict(status="H297_READY", free_bytes=plan.capacity(), devices=9)
        reader = tx.connected_owner(0, 1)
        if mode == "--recover":
            recover(release, ReconnectedOwner(reader))
            return audit(release)
        return switch(release, reader)


if __name__ == "__main__":
    try:
        os.umask(0o077)
        print(json.dumps(execute(*sys.argv[1:])), flush=True)
    except Exception as exc:
        reason = str(exc)
        print("H297_HOLD", reason if re.fullmatch("[A-Z_]{1,60}", reason) else type(exc).__name__)
        raise SystemExit(2) from None
