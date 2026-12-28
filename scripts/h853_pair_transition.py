"""One owner-controlled Hermes BRC/WSS transaction. No credential or SQLite restore.

The only accepted input channel is the existing private H371 MCP bridge. The
root decision is independent of CI and of the command used to run this module.
"""
import io
import os
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile
import time

from scripts import h15_brc_state_rollback_guard as guard
from scripts import h371_pair_owner as owner
from scripts import h853_pair_plan as plan
from scripts.h371_mcp_bridge import connected_owner
from scripts.h371_reconcile import LABEL, staged_args
from scripts.h853_pair_plan import gc, host, legacy, pair, require, v2

APPROVAL = Path("/etc/hermes-brc-relay/h853-pair-approval.json")
RELEASE = Path("/var/lib/hermes-main-deploy/last-success.sha")
TRIAGE = "67a965a2af024cd42275449ce3153c4b4e761268939df9b02693d54c5dc6269c"
MODULE = "/opt/brc/packages/relay/dist/mcp/hermes-native-three-read.js"
MODULE_SHA = "9f5d62bb9c6123ec862d9fcae0a551f3cae59becbd98532944dd7da1e156a2ef"
RISK = (
    "CVE-2023-45853", "CVE-2025-6020", "CVE-2025-69720", "CVE-2026-9538",
    "CVE-2026-16742", "CVE-2026-41992", "CVE-2026-53613", "CVE-2026-54369",
    "CVE-2026-85091", "CVE-2026-91094", "CVE-2026-124851", "CVE-2026-136270",
    "CVE-2026-146838", "CVE-2026-150246",
)


def decision(runtime, sessions, *, recovering=False):
    doc = gc.private_json(APPROVAL, mode=0o600)
    start, release = doc["start_utc"], doc["release"]
    require(type(start) is int and start > 0 and runtime in (plan.CONFIG, plan.MANIFEST),
            "WINDOW_OR_IMAGE")
    require(plan.rotation.installed_release(release, Path(__file__).resolve().parents[1])
            and RELEASE.read_text().strip() == release, "RELEASE_DRIFT")
    if not recovering:
        require(start <= time.time() < start + 3600 - 300, "WINDOW_CLOSED")
    expected = dict(scope="h853-single-pair-no-enrollment", release=release,
                    start_utc=start, source=plan.OCI_SOURCE, archive=plan.ARCHIVE,
                    config=plan.CONFIG, runtime=runtime, inventory=plan.INVENTORY,
                    before=plan.PAIR, wss=plan.PROXY_SHA, clients=v2.fingerprint(sessions),
                    trivy="f30be528e1a9a4e45a4acde47e1fabcc0ea433667bacfc3bbe54a5e485febcfb",
                    triage=TRIAGE, accepted_residual_cves=list(RISK), security_qa_approved=True,
                    authorize_switch_and_rollback=True)
    require(v2.encode(doc) == v2.encode(expected), "OWNER_DECISION")
    return v2.fingerprint(expected)


def session_check(clients):
    require(0 < len(clients) <= 25 and tuple(sorted(set(clients))) == clients
            and all(re.fullmatch("[a-f0-9]{64}", s) for s in clients), "CLIENT_BASELINE")


def args(runtime, relay_id, labels):
    require(runtime in (plan.CONFIG, plan.MANIFEST), "IMAGE_DRIFT")
    relay = owner.relay_args(legacy)
    relay[3], relay[-1] = pair.NAMES[0] + "-h853-staged", runtime
    proxy = owner.proxy_args(relay_id, labels)
    proxy[3] = pair.NAMES[1] + "-h853-staged"
    mount = f"type=bind,src={host.STAGE}/proxy.mjs,dst=/run/h454-wss/proxy.mjs,readonly"
    require(proxy.count(mount) == 1, "WSS_ARGS")
    proxy[proxy.index(mount)] = mount.replace(str(host.STAGE), str(plan.PROXY.parent))
    return relay, proxy


def same_policy(before, after):
    for key in ("ReadonlyRootfs", "Privileged", "CapAdd", "CapDrop", "SecurityOpt",
                "PidsLimit", "Memory", "NanoCpus", "Devices", "Tmpfs", "PortBindings",
                "Binds", "RestartPolicy", "PidMode", "UsernsMode", "IpcMode", "LogConfig"):
        if key == "Tmpfs" and key not in before["HostConfig"] and key not in after["HostConfig"]:
            continue
        require(key in before["HostConfig"] and key in after["HostConfig"]
                and before["HostConfig"][key] == after["HostConfig"][key], "HOST_POLICY")
    for key in ("User", "Entrypoint", "Cmd", "WorkingDir", "Env"):
        require(before["Config"][key] == after["Config"][key], "CONTAINER_POLICY")
    require(sorted(before["Mounts"], key=lambda m: m["Destination"]) ==
            sorted(after["Mounts"], key=lambda m: m["Destination"]), "MOUNT_POLICY")


def check_module(identity):
    # Only the single compiled dispatcher from the stopped, ID-bound candidate.
    raw = host.docker("cp", identity + ":" + MODULE, "-")
    require(len(raw) <= 64 * 1024, "MODULE_SIZE")
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
        entry, = archive.getmembers()
        require(entry.name == Path(MODULE).name and entry.isreg() and entry.size == 21432,
                "MODULE_ENTRY")
        require(pair.digest(archive.extractfile(entry).read()) == MODULE_SHA, "MODULE_DRIFT")


def verify_ids(record, staged=False):
    old, new = tuple(record["old"]), tuple(record["new"])
    actions = pair.PairContainers(host.docker, host.inspect, old, new, transaction="h853")
    left, right = tuple(map(host.inspect, old)), tuple(map(host.inspect, new))
    require(plan.identifiers(left) == old and left[0]["Image"] == host.IMAGE, "OLD_DRIFT")
    require(right[0]["Image"] == record["image"], "CANDIDATE_DRIFT")
    for objects, ids, suffix in ((left, old, "-h853-rollback"), (right, new, "-h853-staged")):
        plan.check_logs(objects)
        plan.check_proxy(objects[1], ids[0])
        require(objects[0]["HostConfig"]["NetworkMode"] == "hermes-brc-internal", "NETWORK")
        for obj, name, identity in zip(objects, pair.NAMES, ids, strict=True):
            require(obj["Id"] == identity and obj["Name"] in ("/" + name, "/" + name + suffix)
                    and (obj["State"]["Status"] in ("running", "created", "exited")
                         or (objects is right and not staged and obj["State"]["Status"] == "restarting"))
                    and not obj["State"]["Paused"], "PAIR_STATE")
            if objects is right:
                require(obj["Config"]["Labels"][LABEL] == record["approval"], "LABEL_DRIFT")
            if staged:
                expected = ("", "running") if objects is left else (suffix, "created")
                require((obj["Name"], obj["State"]["Status"]) == ("/" + name + expected[0],
                                                               expected[1]), "STAGE_DRIFT")
    for before, after in zip(left, right, strict=True):
        same_policy(before, after)
    if staged:
        check_module(new[0])
    return actions


def auth_check(record, *, recovery=False):
    # Both files passed to the guard are disposable. No database is ever copied back.
    plan.capacity(recovery=recovery)
    name = record["backup"]
    require(Path(name).name == name and name.startswith("relay-") and name.endswith(".sqlite3"),
            "BACKUP_NAME")
    original = legacy.BACKUPS / name
    st = original.lstat()
    require(st.st_uid == os.geteuid() and st.st_mode == 0o100600 and st.st_nlink == 1
            and 0 < st.st_size <= 16 << 20, "BACKUP_SCOPE")
    with tempfile.TemporaryDirectory(dir=legacy.BACKUPS) as folder:
        paths = (Path(folder) / "before", Path(folder) / "current")
        for source, target in zip((original, Path(legacy.snapshot())), paths, strict=True):
            shutil.copyfile(source, target)
            target.chmod(0o600)
        require(pair.digest(paths[0].read_bytes()) == record["backup_sha"], "BACKUP_DRIFT")
        require(guard.compare_disposable_copies(*paths) ==
                "PASS_READ_ONLY_NO_CREDENTIAL_REINTRODUCTION", "AUTH_STATE")


def reconnect(reader, ids, sessions, image, *, budget=120):
    require(type(budget) is int and budget in (120, 900), "RECONNECT_BUDGET")
    deadline = time.monotonic() + budget
    while time.monotonic() < deadline:
        live = tuple(map(host.inspect, pair.NAMES))
        require(tuple(obj["Id"] for obj in live) == tuple(ids) and live[0]["Image"] == image
                and all(o["State"]["Status"] == "running" and not o["State"].get("Paused")
                        for o in live), "RUNNING_PAIR")
        plan.check_logs(live)
        plan.check_proxy(live[1], ids[0])
        previous = host.IMAGE if image != host.IMAGE else plan.CONFIG
        require(plan.up.current_gate(live[0], previous, h371=True) == image, "RUNNING_POLICY")
        try:
            if (legacy.devices() == len(sessions) and reader.healthy(tuple(ids), 32) is True
                    and tuple(sessions) == reader.online_fingerprints()):
                require(time.monotonic() < deadline, "RECONNECT_REQUIRED")
                return
        except ValueError as exc:
            # One session may rotate between the list and the second health read.
            if exc.args != ("INCOMPLETE_LIST",):
                raise
        except (OSError, TimeoutError, legacy.CutoverDenied):
            pass
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            break
        time.sleep(min(2, remaining))
    raise ValueError("RECONNECT_REQUIRED")


def rollback(reader, journal, record):
    require(pair.private_record(plan.STATE / "prepared") == v2.encode(record)
            and not any(plan.rotation.present(plan.STATE / n) for n in ("restored", "committed")),
            "NO_PENDING_TRANSACTION")
    plan.artifacts()
    require(tuple(pair.private_record(plan.STATE / role).decode("ascii") for role in ("relay", "proxy"))
            == tuple(record["new"]), "STAGE_ID_DRIFT")
    actions = verify_ids(record)
    auth_check(record, recovery=True)
    for identity in reversed(record["new"]):
        actions.unstage(identity)
    for identity in record["old"]:
        actions.restore(identity)
    reconnect(reader, record["old"], record["clients"], host.IMAGE)
    journal._append("restored", v2.encode(record))


def switch(reader, journal, record):
    actions = verify_ids(record, staged=True)
    require(decision(record["image"], tuple(record["clients"])) == record["approval"],
            "DECISION_DRIFT")
    journal._append("prepared", v2.encode(record))
    gc.sync_dir(plan.STATE.parent)
    require(pair.private_record(plan.STATE / "prepared") == v2.encode(record), "CHECKPOINT")
    try:
        for identity in reversed(record["old"]):
            actions.park(identity)
        for identity in record["new"]:
            actions.activate(identity)
        reconnect(reader, record["new"], record["clients"], record["image"])
        auth_check(record)
        plan.capacity()
        # The SQLite rehearsal can outlive a worker or a connection.
        reconnect(reader, record["new"], record["clients"], record["image"])
    except BaseException:
        rollback(reader, journal, record)
        raise
    # A failed publication/fsync is ambiguous. Never reverse a durable commit.
    journal._append("committed", v2.encode(record))


def execute(reader, *, recover=False):
    plan.owner_host()
    with gc.locked(apply=True):
        if recover:
            gc.private_dir(plan.STATE, mode=0o700)
            record = gc.private_json(plan.STATE / "prepared", mode=0o600)
            sessions = tuple(record["clients"])
            session_check(sessions)
            approval = decision(record["image"], sessions, recovering=True)
            require(record["approval"] == approval, "RECOVERY_ADMISSION")
            return rollback(reader, pair.PairJournal(plan.STATE, approval), record)

        image = plan.candidate()
        old, count = plan.inspect_source()
        sessions = reader.online_fingerprints()
        session_check(sessions)
        require(len(sessions) == count, "DEVICE_COUNT")
        approval = decision(image, sessions)
        labels = host.inspect(old[1])["Config"]["Labels"]
        relay_args, _ = args(image, old[0], labels)
        plan.STATE.mkdir(mode=0o700)
        gc.sync_dir(plan.STATE.parent)
        journal = pair.PairJournal(plan.STATE, approval)
        journal._append("intent", v2.encode(dict(old=old, approval=approval)))
        backup = Path(legacy.snapshot())
        record = dict(old=old, image=image, approval=approval, clients=sessions,
                      backup=backup.name, backup_sha=pair.digest(backup.read_bytes()))
        auth_check(record)
        relay = owner.create(staged_args(relay_args, approval))
        journal._append("relay", relay.encode())
        _, proxy_args = args(image, relay, labels)
        proxy = owner.create(staged_args(proxy_args, approval))
        journal._append("proxy", proxy.encode())
        record["new"] = (relay, proxy)
        plan.capacity()
        plan.artifacts()
        require(plan.rotation.runtime_pin() == plan.rotation.RUNTIME
                and plan.candidate() == image and reader.online_fingerprints() == sessions
                and decision(image, sessions) == approval, "PRE_SWITCH_DRIFT")
        switch(reader, journal, record)


if __name__ == "__main__":
    if sys.argv[1:] not in (["--apply"], ["--recover"]):
        raise SystemExit(2)
    try:
        os.umask(0o077)
        execute(connected_owner(0, 1), recover=sys.argv[1] == "--recover")
        print("H853_RESTORED" if sys.argv[1] == "--recover" else "H853_COMMITTED")
    except Exception as exc:
        print("H853_HOLD", type(exc).__name__)
        raise SystemExit(2) from None
