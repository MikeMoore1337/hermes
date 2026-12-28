"""Owner-host H371 pair admission and reversible transition. CLI is audit only."""
import hashlib
import json
from pathlib import Path
import subprocess

from scripts.h371_scm_proxy_candidate import build

ROOT = Path("/var/lib/hermes-h454-wss-sidecar")
REGISTRY = Path("/var/lib/hermes-h454-workspace-registry/workspace-registry-8253e69b.json")
LIVE = ROOT / "proxy-personal-capacity-3b306dc9.mjs"
NAMES = ("hermes-brc-relay", "hermes-h454-wss-proxy")
IMAGES = ("sha256:ddfc58a70711d3109a63f939efff4f3d6ca0c70c855bd098a91b2125cca08082",
          "sha256:6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754")
PAIR = "2e012b780e22d0f0b880a89f804383839c9cec21ee5e1075916f553c69556642"
FILES = {
    LIVE: "63efe21e1f9c9877b7c86915ea59f55a6f502f3dc5c98ae4dac029410c6a64e6",
    REGISTRY: "8253e69bf43597e4d76dbba941588c930e1ce3fbb14e7daf5426f3ab8f482e85",
    ROOT / "pins.json": "304169f8f98796e544b1ec36c0fbf5755e6ec37496c42940511b15ddc7986d0b",
    ROOT / "capacity-1031-cutover.pending":
        "0c8f62bf9feb781b2426a5abcbef29b1a94ad4661b77f2ebeb33eaa4bedb0c9d",
}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def digest(data):
    return hashlib.sha256(data).hexdigest()


CANDIDATE_COMMIT = "73612ecaceebd617a49ad094b2a1ac3b280d27bd"
CANDIDATE_CONFIG = "sha256:f1a1ebdf9c70da0aa25566a0d363bbe5195c09b416e481de957bf9bc9d10aa6a"
ARCHIVE = "9f6745b21a409aa7f738a99121d2f88a0ff49f5cbc1e77738ded8a9aa13ed030"


def verify_bundle(directory):
    from scripts.h15_brc_offline_image_bundle import verify
    receipt = verify(directory=directory, expected_archive_sha=ARCHIVE,
                     expected_image_id=CANDIDATE_CONFIG, expected_hermes_sha=CANDIDATE_COMMIT)
    require(receipt.get("owner_agents_paired") is False
            and receipt.get("production_mcp_enabled") is False, "INVALID_OFFLINE_SCOPE")
    return receipt


def artifacts():
    base = Path(__file__).parent
    proxy = build((base / "h454_wss_relay_proxy.mjs").read_bytes().replace(b"\r\n", b"\n"))
    route = (base / "h371_scm_route.mjs").read_bytes().replace(b"\r\n", b"\n")
    require(digest(proxy) == "ddc4f02fb0f268f4482dfe01b3de819559ba85d4c1e2f2e691477197424b3e87"
            and proxy.count(b"server.maxConnections = 32;") == 1, "PROXY_DRIFT")
    require(digest(route) == "40c132ec6a33f6ab6ec8c4c34c1fa732da441bd0291573dcac41befe1404e02f",
            "ROUTE_DRIFT")
    return proxy, route


def baseline(pair):
    relay, proxy = pair
    require(digest("".join(c["Id"] + "\n" for c in pair).encode()) == PAIR, "PAIR_DRIFT")
    for obj, name, image in zip(pair, NAMES, IMAGES):
        require(obj["Name"] == "/" + name and obj["Image"] == image
                and obj["State"]["Status"] == "running"
                and obj["HostConfig"]["RestartPolicy"]["Name"] == "unless-stopped",
                "CONTAINER_DRIFT")
    require(proxy["HostConfig"]["NetworkMode"] == "container:" + relay["Id"]
            and relay["HostConfig"]["NetworkMode"] == "hermes-brc-internal", "NETWORK_DRIFT")
    for obj, path, target in ((relay, REGISTRY, "/run/h454/workspace-registry.json"),
                              (proxy, LIVE, "/run/h454-wss/proxy.mjs")):
        mounts = [m for m in obj["Mounts"] if m["Destination"] == target]
        require(len(mounts) == 1 and mounts[0]["Type"] == "bind"
                and mounts[0]["Source"] == str(path) and mounts[0]["RW"] is False,
                "MOUNT_DRIFT")


HISTORY = "2f06228cc52a65ae061955c5a01df56c3f63a2cd2cfb5d30dbe7ab8e64065f24"


def private_record(path):
    import os
    import stat
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(info.st_mode == stat.S_IFREG | 0o600 and info.st_uid == 0
                and info.st_nlink == 1 and 0 < info.st_size <= 131072, "UNSAFE_HISTORY")
        data = stream.read(131073)
        require(len(data) == info.st_size, "HISTORY_CHANGED")
        return data


def verify_inventory(record, rows):
    require(rows == record["inventory"], "CHECKPOINT_DRIFT")
    for name in NAMES:
        require(rows[name] == record["live"][name] and rows[name][2] == "running",
                "LIVE_DRIFT")
    relay, proxy = (rows[name + "-h454-" + record["rollback"]] for name in NAMES)
    require(relay[2] == proxy[2] == "exited" and proxy[3] == "container:" + relay[0],
            "ROLLBACK_DRIFT")


def history(*, restoring=None):
    """Only consume the exact private receipt. No stale pin replacement or cleanup."""
    import stat
    info = ROOT.lstat()
    require(info.st_uid == 0 and info.st_mode == stat.S_IFDIR | 0o700, "UNSAFE_HISTORY_ROOT")
    raw = private_record(ROOT / ("h371-reconciled-" + HISTORY + ".json"))
    require(digest(raw) == HISTORY, "HISTORY_DIGEST")
    record = json.loads(raw)
    require(record["schema"] == "hermes.h371.history.v1" and record["capacity"] == 32
            and record["activation"] is False and record["gc"] is False, "INVALID_SCOPE")
    markers = list(ROOT.parent.glob("hermes-h454-*-cutover.pending"))
    markers.append(ROOT / "capacity-1031-cutover.pending")
    require({p.name: digest(private_record(p)) for p in markers} ==
            {k: v["sha256"] for k, v in record["markers"].items()}, "MARKER_DRIFT")
    require({p.name: digest(private_record(p)) for p in ROOT.glob("*pins.json")} ==
            record["legacy"], "LEGACY_DRIFT")
    for source, expected in record["readonly_mounts"].items():
        path = Path(source)
        require(not path.is_symlink() and path.is_file() and digest(path.read_bytes()) == expected,
                "ROLLBACK_SOURCE_DRIFT")
    names = subprocess.check_output(
        ["/usr/bin/docker", "ps", "-a", "--format", "{{.Names}}"], text=True, timeout=15)
    selected = sorted(n for n in names.splitlines() if n.startswith(NAMES))
    require(selected == sorted(record["inventory"]), "CONTAINER_SET_DRIFT")
    fmt = ("[{{json .Name}},{{json .Id}},{{json .Image}},{{json .State.Status}},"
           "{{json .HostConfig.NetworkMode}},{{json .HostConfig.RestartPolicy.Name}},"
           "{{json .State.FinishedAt}}]")
    output = subprocess.check_output(
        ["/usr/bin/docker", "inspect", "--type", "container", "-f", fmt, *selected],
        text=True, timeout=30)
    rows = {name[1:]: row for name, *row in map(json.loads, output.splitlines())}
    times = [rows[n][-1] for n in NAMES]
    if times != [record["live"][n][-1] for n in NAMES]:
        if restoring is None:
            data = json.dumps([HISTORY, PAIR, times]).encode()
            require(private_record(ROOT / ("h371-restored-" + digest(data))) == data,
                    "UNRECORDED_RESTART")
        else:
            require(times == restoring, "RESTART_RACE")
        for name in NAMES:
            record["inventory"][name][-1] = record["live"][name][-1] = rows[name][-1]
    verify_inventory(record, rows)


def audit():
    artifacts()
    for path, expected in FILES.items():
        require(not path.is_symlink() and path.is_file()
                and digest(path.read_bytes()) == expected, "HOST_FILE_DRIFT")
    baseline(json.loads(subprocess.check_output(
        ["/usr/bin/docker", "container", "inspect", *NAMES], timeout=10)))
    # Historical records are evidence only, never production authority.
    history()
    print("BASELINE_MATCH CAPACITY=32 HISTORY_MATCH EXECUTE=HOLD OWNER_ADMISSION_REQUIRED")


def staged_plan():
    """Check only the owner-staged pair. Never create or restart containers."""
    from scripts import h15_brc_upgrade_preflight as up
    audit()
    directory = Path("/run/h371-oci-73612eca")
    info = directory.lstat()
    require(info.st_uid == 0 and info.st_mode == 0o40700, "UNSAFE_BUNDLE_DIRECTORY")
    verify_bundle(directory)
    image, runtime = up.candidate_runtime_image(directory, CANDIDATE_CONFIG, CANDIDATE_COMMIT)
    up.candidate_gate(image, runtime)
    live = up.inspect(["container", "inspect", NAMES[0]])
    require(up.current_gate(live, runtime, h371=True) == IMAGES[0], "LIVE_RELAY_DRIFT")
    staged = ROOT / "h371-staged-d9b115ea"
    info = staged.lstat()
    require(info.st_mode == 0o40700 and info.st_uid == 0, "STAGING_DIR_DRIFT")
    for name, content in zip(("proxy.mjs", "h371_scm_route.mjs"), artifacts()):
        path = staged / name
        info = path.lstat()
        require(info.st_mode == 0o100444 and info.st_uid == 0 and info.st_nlink == 1
                and path.read_bytes() == content, "STAGED_PROXY_DRIFT")
    print("H371_STAGED_PLAN=PASS EXECUTE=HOLD")


class PairContainers:
    """ID-bound Docker actions for a locked, admitted transaction.

    The caller owns the durable journal, approval and admission checks.
    Never resolve an operation target by mutable name or remove a container.
    """

    def __init__(self, docker, inspect, old, new, *, transaction='h371'):
        import re
        require(transaction in ("h371", "h853", "h297"), "UNKNOWN_TRANSACTION")
        self.transaction = transaction
        identities = (*old, *new)
        require(len(old) == len(new) == 2 and len(set(identities)) == 4
                and all(re.fullmatch("[0-9a-f]{64}", i) for i in identities),
                "INVALID_CONTAINER_IDS")
        self.docker, self.inspect = docker, inspect
        self.old = dict(zip(old, NAMES))
        self.new = dict(zip(new, NAMES))

    def _move(self, identity, names, active):
        name = names[identity]
        suffix = f"-{self.transaction}-" + ("rollback" if names is self.old else "staged")
        target = name if active else name + suffix
        # The old pair must never be treated as a restart-loop candidate.
        unstage = self.transaction in ("h853", "h297") and names is self.new and not active

        def state():
            obj = self.inspect(identity)
            require(obj["Id"] == identity and obj["Name"] in ("/" + name, "/" + name + suffix)
                    and (obj["State"]["Status"] in ("running", "created", "exited")
                         or (unstage and obj["State"]["Status"] == "restarting"))
                    and not obj["State"].get("Paused", False), "AMBIGUOUS_CONTAINER")
            return obj

        obj = state()
        if not active and obj["State"]["Status"] in ("running", "restarting"):
            self.docker("stop", "--time", "20", identity)
            obj = state()
            require(obj["State"]["Status"] == "exited", "STOP_FAILED")
        if obj["Name"] != "/" + target:
            self.docker("rename", identity, target)
            obj = state()
        require(obj["Name"] == "/" + target, "RENAME_FAILED")
        if active and obj["State"]["Status"] != "running":
            self.docker("start", identity)
        final = state()
        expected = ("running",) if active else ("created", "exited")
        require(final["Name"] == "/" + target and final["State"]["Status"] in expected,
                "TRANSITION_FAILED")

    def park(self, identity):
        self._move(identity, self.old, False)

    def unstage(self, identity):
        self._move(identity, self.new, False)

    def activate(self, identity):
        self._move(identity, self.new, True)

    def restore(self, identity):
        self._move(identity, self.old, True)


class PairJournal:
    """One protected directory per admission, under the owner's exclusive lock.

    Bind a restart to the identical admission, including session fingerprints.
    Never persist a bearer, device identifier, or the original session list.
    """

    def __init__(self, path, approval_digest):
        import re
        require(re.fullmatch("[a-f0-9]{64}", approval_digest), "BAD_APPROVAL_DIGEST")
        self.path = Path(path)
        self.approval = approval_digest

    def _append(self, name, data):
        import os
        import stat
        fd = os.open(self.path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            info = os.fstat(fd)
            require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) == 0o700,
                    "INSECURE_JOURNAL")
            # Linux anonymous inode, linked without replacement only after fsync.
            out = os.open(".", os.O_TMPFILE | os.O_RDWR | os.O_CLOEXEC, 0o600, dir_fd=fd)
            with os.fdopen(out, "wb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
                os.link(f"/proc/self/fd/{out}", name, dst_dir_fd=fd, follow_symlinks=True)
            os.fsync(fd)
        finally:
            os.close(fd)

    def receipt(self, old, new, sessions):
        require(bool(sessions) and all(isinstance(s, str) and s for s in sessions),
                "NO_RECONNECT_BASELINE")
        return json.dumps(dict(version=1, old=old, new=new, approval=self.approval,
                               capacity=32, history=HISTORY, archive=ARCHIVE, artifacts=[digest(b) for b in artifacts()],
                               sessions=digest(json.dumps(sorted(sessions)).encode())),
                          sort_keys=True).encode()

    def checkpoint(self, old, new, sessions):
        require(not any(self.path.iterdir()), "PREVIOUS_JOURNAL")
        self._append("prepared", self.receipt(old, new, sessions))

    def finish(self, result):
        require(result in ("restored", "committed"), "UNKNOWN_OUTCOME")
        import os
        # A single durable directory entry selects the outcome. Both ID sets
        # are already in prepared. No second receipt can hide pending recovery.
        fd = os.open(self.path, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY)
        try:
            if set(os.listdir(fd)) != {"prepared"}:
                raise FileExistsError("OUTCOME_OR_DRIFT")
            os.link("prepared", result, src_dir_fd=fd, dst_dir_fd=fd, follow_symlinks=False)
            os.fsync(fd)
        finally:
            os.close(fd)

    def pending(self, old, new, sessions):
        import os
        import stat
        for path, mode in ((self.path, stat.S_IFDIR | 0o700),
                           (self.path / "prepared", stat.S_IFREG | 0o600)):
            info = path.lstat()
            require(info.st_uid == os.geteuid() and info.st_mode == mode, "UNTRUSTED_JOURNAL")
        require(set(self.path.iterdir()) == {self.path / "prepared"}
                and (self.path / "prepared").read_bytes() == self.receipt(old, new, sessions),
                "RECOVERY_NOT_ADMITTED")


def restore_locked(host, old, new, sessions):
    """Use only with freshly admitted IDs under the same exclusive host lock."""
    host.journal.pending(old, new, sessions)
    for identity in reversed(new):
        host.unstage(identity)
    for identity in old:
        host.restore(identity)
    baseline(host.live())
    require(host.verify(old, sessions, 32) is True, "RECOVERY_REQUIRED")
    host.record_rollback(old)
    host.journal.finish("restored")


def transition(host):
    """Locked owner adapter must durably record IDs and reconcile interrupted calls.

    No CLI activation. Admission includes signed OCI, fresh pins, approved window,
    staged immutable mounts, network, reserved checkpoints and owner approval.
    """
    with host.lock():
        baseline(host.live())
        history()
        verify_bundle(host.bundle)
        old, new, sessions = host.admit(artifacts())
        require(bool(sessions) and len(old) == len(new) == 2
                and len(set((*old, *new))) == 4, "INVALID_CHECKPOINT")
        current = host.live()
        baseline(current)
        require(tuple(c["Id"] for c in current) == old, "STALE_CHECKPOINT")
        host.checkpoint(old, new, sessions)
        host.journal.checkpoint(old, new, sessions)
        try:
            for identity in reversed(old):
                host.park(identity)
            for identity in new:
                host.activate(identity)
            require(host.verify(new, sessions, 32) is True, "RECONNECT_FAILED")
            host.commit(new)
        except BaseException:
            restore_locked(host, old, new, sessions)
            raise
        # A failed final fsync is ambiguous. Never reverse an accepted commit.
        host.journal.finish("committed")


if __name__ == "__main__":
    import sys
    if sys.argv[1:] == ["--plan"]:
        staged_plan()
    elif not sys.argv[1:]:
        audit()
    else:
        raise SystemExit(2)
