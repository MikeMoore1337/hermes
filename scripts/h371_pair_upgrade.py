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


def audit():
    artifacts()
    for path, expected in FILES.items():
        require(not path.is_symlink() and path.is_file()
                and digest(path.read_bytes()) == expected, "HOST_FILE_DRIFT")
    baseline(json.loads(subprocess.check_output(
        ["/usr/bin/docker", "container", "inspect", *NAMES], timeout=10)))
    # Historical records are evidence only, never production authority.
    print("BASELINE_MATCH CAPACITY=32 EXECUTE=HOLD RECONCILIATION_REQUIRED")


class PairContainers:
    """ID-bound Docker actions for a locked, admitted transaction.

    The caller owns the durable journal, approval and admission checks.
    Never resolve an operation target by mutable name or remove a container.
    """

    def __init__(self, docker, inspect, old, new):
        import re
        identities = (*old, *new)
        require(len(old) == len(new) == 2 and len(set(identities)) == 4
                and all(re.fullmatch("[0-9a-f]{64}", i) for i in identities),
                "INVALID_CONTAINER_IDS")
        self.docker, self.inspect = docker, inspect
        self.old = dict(zip(old, NAMES))
        self.new = dict(zip(new, NAMES))

    def _move(self, identity, names, active):
        name = names[identity]
        suffix = "-h371-rollback" if names is self.old else "-h371-staged"
        target = name if active else name + suffix

        def state():
            obj = self.inspect(identity)
            require(obj["Id"] == identity and obj["Name"] in ("/" + name, "/" + name + suffix)
                    and obj["State"]["Status"] in ("running", "created", "exited"),
                    "AMBIGUOUS_CONTAINER")
            return obj

        obj = state()
        if not active and obj["State"]["Status"] == "running":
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
        require(final["Name"] == "/" + target and
                (final["State"]["Status"] == "running") == active, "TRANSITION_FAILED")

    def park(self, identity):
        self._move(identity, self.old, False)

    def unstage(self, identity):
        self._move(identity, self.new, False)

    def activate(self, identity):
        self._move(identity, self.new, True)

    def restore(self, identity):
        self._move(identity, self.old, True)


def transition(host):
    """Locked owner adapter must durably record IDs and reconcile interrupted calls.

    No CLI activation. Admission includes signed OCI, fresh pins, approved window,
    staged immutable mounts, network, reserved checkpoints and owner approval.
    """
    with host.lock():
        baseline(host.live())
        old, new, sessions = host.admit(artifacts())
        require(bool(sessions) and len(old) == len(new) == 2
                and len(set((*old, *new))) == 4, "INVALID_CHECKPOINT")
        current = host.live()
        baseline(current)
        require(tuple(c["Id"] for c in current) == old, "STALE_CHECKPOINT")
        host.checkpoint(old, new, sessions)
        try:
            for identity in reversed(old):
                host.park(identity)
            for identity in new:
                host.activate(identity)
            require(host.verify(new, sessions, 32) is True, "RECONNECT_FAILED")
            host.commit(new)
        except BaseException:
            # Idempotent operations by immutable ID, including lost Docker replies.
            for identity in reversed(new):
                host.unstage(identity)
            for identity in old:
                host.restore(identity)
            baseline(host.live())
            require(host.verify(old, sessions, 32) is True, "RECOVERY_REQUIRED")
            host.record_rollback(old)
            raise


if __name__ == "__main__":
    audit()
