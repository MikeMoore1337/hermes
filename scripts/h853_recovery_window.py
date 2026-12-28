"""One separately authorized second #853 window, reusing only the restored pair.

No new container, lease, credential, port, registry or replacement of old records.
A stalled first operation must complete its original recovery before this plan.
"""
import json
import os
from pathlib import Path
import sys
import time

from scripts import h853_pair_plan as plan
from scripts import h853_pair_transition as tx
from scripts.h853_pair_plan import gc, host, legacy, pair, require, rotation, v2

FIRST = "dd4298dde24413a2fe87b0f73c0236d0dd49fa2c4b697525eab93ae63e773f80"
FIRST_OWNER = "fc7f8bac0d40de2569256e0dfa4155d4c6d2d129ba9b6ece823a72dc8a043b64"
AFTER = "8549713a191eddf2e33357c8505a600061584de453fb80ebb2a1873aa9302818"
RUNTIME = "3c14b1a762f1fa189892be798ffbb0dcd7000f98249dc7171be1f2b2d436cdc5"
STATE = pair.ROOT / "h853-restored-window-2"
OWNER = tx.APPROVAL.with_name("h853-restored-window-2.json")
SETTLE = 900


def first_receipt():
    gc.private_dir(plan.STATE, mode=0o700)
    before = pair.private_record(plan.STATE / "prepared")
    require(pair.digest(before) == FIRST and pair.private_record(plan.STATE / "restored") == before
            and not rotation.present(plan.STATE / "committed"), "FIRST_NOT_RESTORED")
    record = json.loads(before)
    ids = tuple(pair.private_record(plan.STATE / role).decode("ascii") for role in ("relay", "proxy"))
    require(tuple(record["new"]) == ids and record["image"] == plan.MANIFEST
            and record["approval"] == FIRST_OWNER
            and pair.digest(pair.private_record(tx.APPROVAL)) == FIRST_OWNER
            and pair.private_record(plan.STATE / "intent") ==
            v2.encode(dict(old=record["old"], approval=FIRST_OWNER)), "FIRST_BINDING")
    sessions = tuple(record["clients"])
    tx.session_check(sessions)
    require(len(sessions) == 9, "FIRST_SESSIONS")
    backup = legacy.BACKUPS / record["backup"]
    st = backup.lstat()
    require(backup.parent == legacy.BACKUPS and st.st_uid == 0 and st.st_nlink == 1
            and st.st_mode == 0o100600 and 0 < st.st_size <= 16 << 20
            and pair.digest(backup.read_bytes()) == record["backup_sha"], "FIRST_BACKUP")
    return record


def inventory():
    # Keep both exact digests. The only approved changes are the two stopped
    # candidates, the two old stop times, and the extra protected image ID.
    expected = plan.accepted_history()
    current = rotation.collect()[0]
    require(v2.fingerprint(current) == AFTER and rotation.runtime_pin() == RUNTIME,
            "RESTORED_INVENTORY")
    for name in pair.NAMES:
        current["items"].pop(name + "-h853-staged")
        current["items"][name]["finished"] = expected["items"][name]["finished"]
    current["protected"].remove(plan.MANIFEST[7:])
    require(v2.encode(current) == v2.encode(expected), "HISTORY_CHANGED")


def ready(record):
    plan.artifacts()
    inventory()
    require(plan.candidate() == record["image"], "CANDIDATE")
    actions = tx.verify_ids(record)
    for ids, suffix, status in ((record["new"], "-h853-staged", "exited"),
                                (record["old"], "", "running")):
        for name, identity in zip(pair.NAMES, ids, strict=True):
            obj = host.inspect(name + suffix)
            require(obj["Id"] == identity and obj["State"]["Status"] == status,
                    "REUSE_STATE")
    tx.check_module(record["new"][0])
    require(plan.up.current_gate(host.inspect(record["old"][0]), plan.CONFIG, h371=True)
            == host.IMAGE and plan.probe_wss(tuple(record["old"])) is True
            and legacy.devices() == len(record["clients"]), "LIVE_PAIR")
    return actions


def preflight():
    plan.owner_host()
    with gc.locked(apply=False):
        require(not rotation.present(STATE), "EXISTING_SECOND_WINDOW")
        plan.capacity()
        ready(first_receipt())
        return dict(status="RESTORED_PAIR_VERIFIED", devices=9, free_bytes=plan.capacity(),
                    activation=False, approved=False)


def decision(*, recovery=False):
    # A prior approval never authorizes reuse. All old and new artifacts have
    # distinct names. At least 40 min remain for two 15 min waits and checks.
    doc = gc.private_json(OWNER, mode=0o600)
    start, release = doc["start_utc"], doc["release"]
    require(type(start) is int and start > 0 and release != "ccbe6cc12476fbf868864dbc2004b8e45a64006a"
            and rotation.installed_release(release, Path(__file__).resolve().parents[1])
            and tx.RELEASE.read_text().strip() == release, "RELEASE_DRIFT")
    if not recovery:
        require(start <= time.time() < start + 1200, "WINDOW_CLOSED")
    expected = dict(scope="h853-reuse-restored-pair-no-enrollment", release=release,
                    start_utc=start, first_receipt=FIRST, first_decision=FIRST_OWNER,
                    inventory=AFTER, baseline=RUNTIME, runtime=plan.MANIFEST,
                    wss=plan.PROXY_SHA, reconnect_seconds=SETTLE, triage=tx.TRIAGE,
                    accepted_residual_cves=list(tx.RISK), security_qa_approved=True,
                    authorize_reuse_and_rollback=True)
    require(v2.encode(doc) == v2.encode(expected), "SECOND_DECISION")
    return v2.fingerprint(expected)


def recover(reader):
    gc.private_dir(STATE, mode=0o700)
    require(not any(rotation.present(STATE / name) for name in ("restored", "committed")),
            "TERMINAL_RECEIPT")
    record = gc.private_json(STATE / "prepared", mode=0o600)
    prior = first_receipt()
    approval = decision(recovery=True)
    expected = dict(prior, window=approval, backup=record["backup"], backup_sha=record["backup_sha"])
    require(record["backup"] != prior["backup"] and pair.private_record(STATE / "prepared")
            == v2.encode(expected), "SECOND_RECEIPT")
    plan.artifacts()
    actions = tx.verify_ids(record)
    tx.auth_check(record, recovery=True)
    for identity in reversed(record["new"]):
        actions.unstage(identity)
    for identity in record["old"]:
        actions.restore(identity)
    tx.reconnect(reader, record["old"], record["clients"], host.IMAGE, budget=SETTLE)
    pair.PairJournal(STATE, approval)._append("restored", v2.encode(record))


def apply(reader):
    require(not rotation.present(STATE), "EXISTING_SECOND_WINDOW")
    plan.capacity()
    prior = first_receipt()
    approval = decision()
    ready(prior)
    sessions = tuple(prior["clients"])
    require(reader.online_fingerprints() == sessions, "CLIENT_DRIFT")
    backup = Path(legacy.snapshot())
    require(backup.name != prior["backup"], "FRESH_SNAPSHOT")
    record = dict(prior, window=approval, backup=backup.name,
                  backup_sha=pair.digest(backup.read_bytes()))
    tx.auth_check(record)
    actions = ready(prior)
    plan.capacity()
    require(first_receipt() == prior and reader.online_fingerprints() == sessions
            and decision() == approval, "PRE_SWITCH_DRIFT")
    STATE.mkdir(mode=0o700)
    gc.sync_dir(STATE.parent)
    journal = pair.PairJournal(STATE, approval)
    journal._append("prepared", v2.encode(record))
    require(pair.private_record(STATE / "prepared") == v2.encode(record), "CHECKPOINT")
    try:
        for identity in reversed(record["old"]):
            actions.park(identity)
        for identity in record["new"]:
            actions.activate(identity)
        tx.reconnect(reader, record["new"], sessions, plan.MANIFEST, budget=SETTLE)
        tx.auth_check(record)
        plan.capacity()
        tx.reconnect(reader, record["new"], sessions, plan.MANIFEST)
    except BaseException:
        recover(reader)
        raise
    journal._append("committed", v2.encode(record))


def execute(reader, *, rollback=False):
    plan.owner_host()
    with gc.locked(apply=True):
        if rollback:
            return recover(reader)
        return apply(reader)


if __name__ == "__main__":
    if sys.argv[1:] not in (["--plan"], ["--apply"], ["--recover"]):
        raise SystemExit(2)
    try:
        os.umask(0o077)
        if sys.argv[1] == "--plan":
            print(json.dumps(preflight()))
        else:
            execute(tx.connected_owner(0, 1), rollback=sys.argv[1] == "--recover")
            print("H853_REUSE_RESTORED" if sys.argv[1] == "--recover" else "H853_REUSE_COMMITTED")
    except Exception as exc:
        print("H853_REUSE_HOLD", type(exc).__name__)
        raise SystemExit(2) from None
