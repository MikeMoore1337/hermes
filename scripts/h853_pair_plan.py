"""Read-only admission of the exact post-rotation Hermes pair for #853.

Run as a module. No download, image load, enrollment, lock creation or service action.
"""
import json
import os
from pathlib import Path
import socket
import sys

from scripts import h15_brc_offline_image_bundle as bundle
from scripts import h15_brc_transactional_upgrade as legacy
from scripts import h15_brc_upgrade_preflight as up
from scripts import h371_docker_host as host
from scripts import h371_pair_upgrade as pair
from scripts import h371_rotation as rotation
from scripts import h454_paired_rollback_gc as gc
from scripts.h371_mcp_bridge import probe_wss
from scripts.h371_scm_proxy_candidate import build_rearmable

require = pair.require
v2 = rotation.v2
OCI_SOURCE = "625ce2b8f4134ebab42dd35c7f37f24c97f319fd"
CONFIG = "sha256:7f642421b825fe535a919991ef637864f8cfe2fbe6cadb0494193881d86d0da5"
MANIFEST = "sha256:2f20962ccbc1f94155bc779fb5c004a55355220522f8a1f64b85b11ce43272b7"
ARCHIVE = "30b1755d240918e74350edd502afd4a8fa2e3c0e1a43c04b8661534da0b16cae"
BUNDLE = Path("/var/lib/hermes-h853-625ce2b8")
STATE = pair.ROOT / "h853-625ce2b8"
PAIR = "a818cf35b6f4ab74557bb53bc8563f591b297240b673993940c38a38ef8be599"
INVENTORY = "7af7e240e4171be5a82667e940ed90c46a145b8465e0f488e84157916e270c54"
SECOND = "c3e94918f63f9724875ffff60ab4b5129e10e75f3147e97683583b9c0efb525a"
PROXY = pair.ROOT / "h371-rearm-ff726178" / "proxy.mjs"
ROUTE = host.STAGE / "h371_scm_route.mjs"
PROXY_SHA = "f8257dbe8d72c18652ad1d08652532989bd91ec669cfb648a95634be1ea74d3b"
RESERVE = 5 << 30


def capacity(*, recovery=False):
    # The initial allowance covers staging and both rehearsals. During recovery
    # keep the hard floor plus four full-size SQLite copies and 128 MiB for
    # bounded container logs, filesystem overhead and concurrent writers.
    db_limit = 16 << 20
    require(0 < legacy.DB.stat().st_size <= db_limit, "DATABASE_SIZE")
    allowance = 4 * db_limit + (128 << 20) if recovery else 256 << 20
    free = []
    for path in ("/", "/var/lib/docker", pair.ROOT, legacy.BACKUPS, legacy.DB.parent):
        volume = os.statvfs(path)
        free.append(volume.f_bavail * volume.f_frsize)
    require(min(free) >= RESERVE + allowance, "DISK_RESERVE")
    return min(free)


def owner_host():
    require(os.geteuid() == 0 and socket.gethostname() == gc.HOST, "HOST_OR_PRIVILEGE")
    for path in (pair.ROOT, gc.STATE, rotation.STATE, legacy.BACKUPS):
        gc.private_dir(path, mode=0o700)
    legacy.check_files()


def accepted_history():
    """Replay both accepted rotations. Never reconstruct pins from live names."""
    root = rotation.STATE
    require(not rotation.present(gc.STATE / "pending.json"), "ROTATION_PENDING")
    snapshot = gc.private_json(root / "snapshot.json", mode=0o600, expected_sha256=v2.SNAPSHOT)
    review = gc.private_json(root / "review.json", mode=0o600, expected_sha256=rotation.REVIEW)
    chain = rotation.proposal(snapshot, review, 1)
    approval = gc.private_json(rotation.SECOND_OWNER, mode=0o600)
    rotation.verify_previous(approval, review["groups"][0], chain[1])
    second = pair.private_record(root / "committed-2")
    require(pair.private_record(root / "prepared-2") == v2.encode(approval)
            and pair.digest(second) == SECOND and second == rotation.commitment(approval, chain[2]),
            "SECOND_RECEIPT_DRIFT")
    expected = dict(snapshot, items=json.loads(chain[2])["inventory"])
    require(v2.fingerprint(expected) == INVENTORY, "INVENTORY_DRIFT")
    return expected


def history():
    expected = accepted_history()
    observed = rotation.collect()[0]  # checks legacy markers, pins and retained anchors
    require(v2.encode(observed) == v2.encode(expected),
            "INVENTORY_DRIFT")


def artifacts():
    source = Path(pair.__file__).with_name("h454_wss_relay_proxy.mjs")
    proxy = build_rearmable(source.read_bytes().replace(b"\r\n", b"\n"))
    route = pair.artifacts()[1]
    require(pair.digest(proxy) == PROXY_SHA, "REARM_SOURCE_DRIFT")
    for path, data in ((PROXY, proxy), (ROUTE, route)):
        gc.private_dir(path.parent, mode=0o700)
        st = path.lstat()
        require(st.st_uid == 0 and st.st_mode == 0o100444 and st.st_nlink == 1
                and path.read_bytes() == data, "WSS_FILE_DRIFT")
    for path, pin in pair.FILES.items():
        require(path.resolve(strict=True) == path and path.is_file()
                and pair.digest(path.read_bytes()) == pin, "HISTORY_FILE_DRIFT")


def identifiers(objects):
    ids = tuple(o["Id"] for o in objects)
    require(pair.digest("".join(i + "\n" for i in ids).encode()) == PAIR, "PAIR_DRIFT")
    return ids


def check_logs(objects):
    expected = {"Type": "json-file", "Config": {"max-file": "3", "max-size": "10m"}}
    require(all(obj["HostConfig"].get("LogConfig") == expected for obj in objects), "LOG_BUDGET")


def check_proxy(obj, relay):
    sources = (PROXY, ROUTE, *(pair.ROOT.parent / "hermes-h454-wss-tls" / name
                              for name in ("relay.key", "relay.crt")))
    expected = sorted(("/run/h454-wss/" + p.name, str(p), "bind", False) for p in sources)
    mounts = sorted((m["Destination"], m["Source"], m["Type"], m["RW"]) for m in obj["Mounts"])
    cfg = obj["HostConfig"]
    require(obj["Image"] == pair.IMAGES[1] and cfg["NetworkMode"] == "container:" + relay
            and mounts == expected and obj["Config"]["User"] == "65534:65534"
            and cfg["ReadonlyRootfs"] is True and cfg["Privileged"] is False
            and not cfg["CapAdd"] and cfg["CapDrop"] == ["ALL"]
            and cfg["SecurityOpt"] == ["no-new-privileges"] and not cfg["PortBindings"]
            and cfg["RestartPolicy"]["Name"] == "unless-stopped", "PROXY_DRIFT")


def candidate():
    gc.private_dir(BUNDLE, mode=0o700)
    proof = bundle.verify(directory=BUNDLE, expected_archive_sha=ARCHIVE,
                          expected_image_id=CONFIG, expected_hermes_sha=OCI_SOURCE)
    require(proof["schema"] == 2 and proof["os_package_count"] == 88, "BUNDLE_SCOPE")
    image, runtime = up.candidate_runtime_image(BUNDLE, CONFIG, OCI_SOURCE)
    require(runtime in (CONFIG, MANIFEST), "RUNTIME_DIGEST")
    up.candidate_gate(image, runtime)
    return runtime


def inspect_source():
    require(not rotation.present(STATE), "EXISTING_TRANSACTION")
    capacity()
    history()
    artifacts()
    names = host.docker("ps", "-a", "--format", "{{.Names}}").decode().splitlines()
    require(not any(n + "-h853-" + suffix in names for n in pair.NAMES
                    for suffix in ("rollback", "staged")), "RESERVED_NAME")
    require(rotation.runtime_pin() == rotation.RUNTIME, "RUNTIME_DRIFT")
    objects = tuple(map(host.inspect, pair.NAMES))
    ids = identifiers(objects)
    check_logs(objects)
    require(up.current_gate(objects[0], CONFIG, h371=True) == host.IMAGE, "RELAY_DRIFT")
    check_proxy(objects[1], ids[0])
    count = legacy.devices()
    require(0 < count <= 25 and probe_wss(ids) is True, "LIVE_PROBE")
    return ids, count


def plan(staged=False):
    owner_host()
    with gc.locked(apply=False):
        runtime = candidate() if staged else None
        _, count = inspect_source()
        return dict(status="STAGED_VERIFIED" if staged else "BASELINE_VERIFIED",
                    free_bytes=capacity(), devices=count, runtime=runtime,
                    activation=False, approved=False)


if __name__ == "__main__":
    if sys.argv[1:] not in ([], ["--staged"]):
        raise SystemExit(2)
    try:
        print(json.dumps(plan(bool(sys.argv[1:]))))
    except Exception as exc:
        print("H853_PLAN_HOLD", type(exc).__name__)
        raise SystemExit(2) from None
