"""One owner-approved observer rollout from the committed #853 pair.

The old containers and all checkpoints survive. Use the private H371 pipe for
live MCP samples. No credentials, registration, schema migration or DB rewind.
"""
from datetime import datetime
import grp
import io
import json
import os
from pathlib import Path
import sys
import tarfile
import time

from control_center.brc_snapshot import SnapshotRejected, read_snapshot
from control_center.brc_snapshot_bridge import TARGET
from scripts import h853_recovery_window as previous
from scripts.h853_recovery_window import plan, tx, host, gc, pair, legacy, require, rotation, v2

SOURCE = "150a09388cf50f40bfdb604f4487a244ba6a9b83"
CONFIG = "sha256:da0b8a5f4e12904bdf6a920140d1d1cd952111983ee5cbeb6bce831cbdca8e88"
ARCHIVE = "71f793ae43d8613e12dbe5f54b70d12f07be9a6a90561ba242abf420e509c2c6"
MANIFEST = "sha256:f1f9737cbf5c2187d13db4d3b0e75f95b72df1e97852c8c1d1566beed049c276"
OBSERVER = "/opt/brc/packages/relay/dist/hermes-brc-observer.js"
OBSERVER_SHA = "58f24bc6505439835994d432b714ff3d941dc33e8b00b160074c072c07bf24bc"
OBSERVER_BYTES = 10987
REPORT = "5c609934dd6d223f1fce5e9223c1b42f0aea6059f6bd2f7e477ad0b3e485849c"
LEDGER = "6cae79df3ff695c704e667193f14f5f8a43fef488174c696845580fc7c2d317a"
RISK = tx.RISK
OS_COUNT = 88
BUNDLE = Path("/var/lib/hermes-h297-" + SOURCE[:8])
STATE = pair.ROOT / "h297-observer"
OWNER = Path("/etc/hermes-agent/h297-observer.json")
COMMITTED = "e2c85819dd6b92af21b3167a5c9bdc0993bf4f5cd38bc03fec43724b3f28128a"
INVENTORY = "39dae595caf9654f314786b11839c53508383d2a0778085a29c0ceb4a01461a0"
RUNTIME = "da47ef96697635357bf4278e8a5b7b39e64f40ad3723f3b74a86a746ba3f2afc"
STAGED, PARKED = "-h297-staged", "-h297-rollback"


def predecessor():
    gc.private_dir(previous.STATE, mode=0o700)
    receipt = pair.private_record(previous.STATE / "committed")
    require(pair.digest(receipt) == COMMITTED and receipt == pair.private_record(previous.STATE / "prepared")
            and not rotation.present(previous.STATE / "restored"), "PREVIOUS_COMMIT")
    record = json.loads(receipt)
    require(record["image"] == plan.MANIFEST and len(record["clients"]) == 9
            and pair.digest(pair.private_record(previous.OWNER)) == record["window"], "PREVIOUS_WINDOW")
    tx.session_check(tuple(record["clients"]))
    return record


def baseline():
    require(not rotation.present(STATE), "EXISTING_TRANSACTION")
    plan.capacity()
    prior = predecessor()
    plan.artifacts()
    require(v2.fingerprint(rotation.collect()[0]) == INVENTORY and rotation.runtime_pin() == RUNTIME,
            "INVENTORY_DRIFT")
    tx.verify_ids(prior)
    for ids, suffix, status in ((prior["old"], "-h853-rollback", "exited"), (prior["new"], "", "running")):
        for name, identity in zip(pair.NAMES, ids, strict=True):
            obj = host.inspect(name + suffix)
            require(obj["Id"] == identity and obj["State"]["Status"] == status, "OLD_PAIR_STATE")
    require(not any(legacy.exists(name + suffix) for name in pair.NAMES for suffix in (STAGED, PARKED)),
            "NAME_CONFLICT")
    require(plan.up.current_gate(host.inspect(pair.NAMES[0]), CONFIG, h371=True) == plan.MANIFEST
            and plan.probe_wss(tuple(prior["new"])) and legacy.devices() == len(prior["clients"]), "LIVE_PAIR")
    return prior


def candidate():
    gc.private_dir(BUNDLE, mode=0o700)
    manifest = plan.bundle.verify(directory=BUNDLE, expected_archive_sha=ARCHIVE,
                                  expected_image_id=CONFIG, expected_hermes_sha=SOURCE)
    require(manifest["schema"] == 2 and manifest["os_package_count"] == OS_COUNT, "BUNDLE_SCOPE")
    image, runtime = plan.up.candidate_runtime_image(BUNDLE, CONFIG, SOURCE)
    require(runtime in (CONFIG, MANIFEST) and runtime != plan.MANIFEST, "UNEXPECTED_RUNTIME")
    plan.up.candidate_gate(image, runtime)
    return runtime


def decision(runtime, *, recovery=False):
    doc = gc.private_json(OWNER, mode=0o600)
    start, release = doc["start_utc"], doc["release"]
    require(runtime in (CONFIG, MANIFEST), "UNEXPECTED_RUNTIME")
    require(type(start) is int and start > 0 and rotation.installed_release(release, Path(__file__).resolve().parents[1])
            and tx.RELEASE.read_text().strip() == release, "RELEASE_DRIFT")
    if not recovery:
        require(start <= time.time() < start + 1200, "WINDOW_CLOSED")
    expected = dict(scope="h297-observer-only", release=release, start_utc=start, source=SOURCE,
                    config=CONFIG, archive=ARCHIVE, runtime=runtime, predecessor=COMMITTED, inventory=INVENTORY,
                    baseline=RUNTIME, wss=plan.PROXY_SHA, reconnect_seconds=previous.SETTLE,
                    report=REPORT, ledger=LEDGER, accepted_residual_cves=list(RISK),
                    security_qa_approved=True, authorize_switch_and_rollback=True)
    require(v2.encode(doc) == v2.encode(expected), "OWNER_DECISION")
    return v2.fingerprint(expected)


def check_observer(identity):
    raw = host.docker("cp", identity + ":" + OBSERVER, "-")
    require(len(raw) <= 64 * 1024, "OBSERVER_ARCHIVE_SIZE")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        entry, = archive.getmembers()
        require(entry.name == Path(OBSERVER).name and entry.isreg() and entry.size == OBSERVER_BYTES,
                "OBSERVER_ENTRY")
        require(pair.digest(archive.extractfile(entry).read()) == OBSERVER_SHA, "OBSERVER_DRIFT")


def verify(record, *, staged):
    old, new = tuple(record["old"]), tuple(record["new"])
    actions = pair.PairContainers(host.docker, host.inspect, old, new, transaction="h297")
    before, after = tuple(map(host.inspect, old)), tuple(map(host.inspect, new))
    for ids, objects, suffix, image in ((old, before, PARKED, plan.MANIFEST), (new, after, STAGED, record["image"])):
        require(objects[0]["Image"] == image and objects[0]["HostConfig"]["NetworkMode"] == "hermes-brc-internal",
                "RELAY_DRIFT")
        plan.check_logs(objects)
        plan.check_proxy(objects[1], ids[0])
        for obj, identity, name in zip(objects, ids, pair.NAMES, strict=True):
            is_new = objects is after
            require(obj["Id"] == identity and obj["Name"] in ("/" + name, "/" + name + suffix)
                    and not obj["State"]["Paused"] and (obj["State"]["Status"] in ("running", "created", "exited")
                    or (is_new and not staged and obj["State"]["Status"] == "restarting")), "PAIR_STATE")
            if is_new:
                require(obj["Config"]["Labels"][tx.LABEL] == record["approval"], "TRANSACTION_LABEL")
            if staged:
                expected = ("/" + name + STAGED, "created") if is_new else ("/" + name, "running")
                require((obj["Name"], obj["State"]["Status"]) == expected, "STAGING_DRIFT")
    for left, right in zip(before, after, strict=True):
        tx.same_policy(left, right)
    if staged:
        tx.check_module(new[0])
        check_observer(new[0])
    return actions

def bridge_snapshot():
    parent = TARGET.parent.lstat()
    info = TARGET.lstat()
    gid = grp.getgrnam("hermes-control").gr_gid
    require(TARGET.resolve(strict=True) == TARGET and parent.st_mode == 0o40750 and info.st_mode == 0o100640
            and parent.st_uid == info.st_uid == 979 and parent.st_gid == info.st_gid == gid,
            "OBSERVER_PERMISSIONS")
    return read_snapshot(TARGET)


def wait_observation(since):
    """Wait for a new, owner-bridge-validated projection of all eleven profiles."""
    end = time.monotonic() + 120
    expected = {name: "online" for name in (
        "H454 Windows native read-only", "H454 Hermes VPS native read-only", "H454 YFC VPS native read-only")}
    expected.update({"H15 Windows native read-only": "paused", "H454 Windows SCM read-only": "offline"})
    while time.monotonic() < end:
        try:
            snapshot = bridge_snapshot()
            native = {d["name"]: d["status"] for d in snapshot.get("native_devices", [])}
            active = snapshot["devices"] + snapshot.get("personal_devices", [])
            observed = datetime.fromisoformat(snapshot["observed_at"].replace("Z", "+00:00")).timestamp()
            if (since <= observed <= time.time() and snapshot["schema"] == 1 and native == expected
                    and len(snapshot["workspaces"]) == 5 and len(active) == 6
                    and all(d["status"] == "online" for d in active)):
                return snapshot
        except (SnapshotRejected, FileNotFoundError):
            pass
        time.sleep(2)
    raise ValueError("OBSERVER_NOT_RECOVERED")


def recover(reader):
    gc.private_dir(STATE, mode=0o700)
    require(not any(rotation.present(STATE / n) for n in ("restored", "committed")), "TERMINAL_RECEIPT")
    prior = predecessor()
    record = gc.private_json(STATE / "prepared", mode=0o600)
    approval = decision(record["image"], recovery=True)
    ids = [pair.private_record(STATE / name).decode("ascii") for name in ("relay", "proxy")]
    expected = dict(old=prior["new"], new=ids, image=record["image"], clients=prior["clients"], approval=approval,
                    backup=record["backup"], backup_sha=record["backup_sha"])
    intent = {k: v for k, v in expected.items() if k != "new"}
    require(pair.private_record(STATE / "prepared") == v2.encode(expected)
            and pair.private_record(STATE / "intent") == v2.encode(intent), "PREPARED_DRIFT")
    plan.artifacts()
    actions = verify(record, staged=False)
    tx.auth_check(record, recovery=True)
    for identity in reversed(ids):
        actions.unstage(identity)
    for identity in record["old"]:
        actions.restore(identity)
    tx.reconnect(reader, record["old"], record["clients"], plan.MANIFEST, budget=previous.SETTLE)
    pair.PairJournal(STATE, approval)._append("restored", v2.encode(record))


def stage(record, journal):
    relay = tx.owner.relay_args(legacy)
    relay[3], relay[-1] = pair.NAMES[0] + STAGED, record["image"]
    relay_id = tx.owner.create(tx.staged_args(relay, record["approval"]))
    journal._append("relay", relay_id.encode())
    labels = host.inspect(record["old"][1])["Config"]["Labels"]
    proxy = tx.owner.proxy_args(relay_id, labels)
    proxy[3] = pair.NAMES[1] + STAGED
    mount = f"type=bind,src={host.STAGE}/proxy.mjs,dst=/run/h454-wss/proxy.mjs,readonly"
    require(proxy.count(mount) == 1, "WSS_ARGS")
    proxy[proxy.index(mount)] = mount.replace(str(host.STAGE), str(plan.PROXY.parent))
    proxy_id = tx.owner.create(tx.staged_args(proxy, record["approval"]))
    journal._append("proxy", proxy_id.encode())
    return [relay_id, proxy_id]


def apply(reader):
    prior = baseline()
    runtime = candidate()
    approval = decision(runtime)
    sessions = tuple(prior["clients"])
    require(reader.online_fingerprints() == sessions, "CLIENT_DRIFT")
    backup = Path(legacy.snapshot())
    require(backup.name != prior["backup"], "FRESH_SNAPSHOT")
    record = dict(old=prior["new"], image=runtime, clients=prior["clients"], approval=approval,
                  backup=backup.name, backup_sha=pair.digest(backup.read_bytes()))
    tx.auth_check(record)
    require(baseline() == prior and decision(runtime) == approval, "BASELINE_DRIFT")
    STATE.mkdir(mode=0o700)
    gc.sync_dir(STATE.parent)
    journal = pair.PairJournal(STATE, approval)
    journal._append("intent", v2.encode(record))
    record["new"] = stage(record, journal)
    actions = verify(record, staged=True)
    plan.capacity()
    plan.artifacts()
    require(candidate() == runtime and rotation.runtime_pin() == RUNTIME and predecessor() == prior
            and reader.online_fingerprints() == sessions and decision(runtime) == approval, "PRE_SWITCH_DRIFT")
    journal._append("prepared", v2.encode(record))
    require(pair.private_record(STATE / "prepared") == v2.encode(record), "CHECKPOINT")
    try:
        for identity in reversed(record["old"]):
            actions.park(identity)
        since = time.time()
        for identity in record["new"]:
            actions.activate(identity)
        tx.reconnect(reader, record["new"], sessions, runtime, budget=previous.SETTLE)
        wait_observation(since)
        tx.auth_check(record)
        plan.capacity()
        tx.reconnect(reader, record["new"], sessions, runtime)
    except BaseException:
        recover(reader)
        raise
    # A failed publication/fsync may already have linked the final receipt.
    journal._append("committed", v2.encode(record))


def execute(mode):
    require(mode in ("--plan", "--staged", "--apply", "--recover"), "UNKNOWN_MODE")
    plan.owner_host()
    with gc.locked(apply=mode in ("--apply", "--recover")):
        if mode in ("--plan", "--staged"):
            prior = baseline()
            return dict(devices=len(prior["clients"]), free_bytes=plan.capacity(), activation=False,
                        runtime=candidate() if mode == "--staged" else None, approved=False)
        reader = tx.connected_owner(0, 1)
        if mode == "--recover":
            recover(reader)
            return dict(status="H297_RESTORED")
        apply(reader)
        return dict(status="H297_COMMITTED")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(2)
    try:
        os.umask(0o077)
        print(json.dumps(execute(sys.argv[1])))
    except Exception as exc:
        print("H297_HOLD", type(exc).__name__)
        raise SystemExit(2) from None
