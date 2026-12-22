"""Linux host operations for h371_pair_upgrade.transition. No standalone activation."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import subprocess
import time

from scripts import h371_pair_upgrade as pair

IMAGE = "sha256:43a35dec914026022459c5a631fcb0206f1353bb4ca72df22652559435c7f61d"
STAGE = pair.ROOT / "h371-staged-d9b115ea"


def reserve():
    fs = os.statvfs("/var/lib/docker")
    pair.require(fs.f_bavail * fs.f_frsize >= (5 << 30) + (64 << 20), "DISK_RESERVE")


def docker(*args):
    return subprocess.check_output(
        ["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", *args],
        env={"PATH": "/usr/bin:/bin", "HOME": "/root"}, timeout=45,
        stderr=subprocess.DEVNULL)


def inspect(identity):
    obj, = json.loads(docker("container", "inspect", identity))
    return obj


def check_pair(objects, ids, candidate, status):
    relay, proxy = objects
    images = (IMAGE if candidate else pair.IMAGES[0], pair.IMAGES[1])
    for obj, identity, name, image in zip(objects, ids, pair.NAMES, images, strict=True):
        suffix = "-h371-staged" if status == "created" else ""
        pair.require(obj["Id"] == identity and obj["Image"] == image
                     and obj["Name"] == "/" + name + suffix
                     and obj["State"]["Status"] == status
                     and obj["HostConfig"]["RestartPolicy"]["Name"] == "unless-stopped",
                     "PAIR_STATE")
    pair.require(proxy["HostConfig"]["NetworkMode"] == "container:" + relay["Id"]
                 and relay["HostConfig"]["NetworkMode"] == "hermes-brc-internal",
                 "PAIR_NAMESPACE")
    if not candidate:
        pair.baseline(objects)
        return
    for name, data in zip(("proxy.mjs", "h371_scm_route.mjs"), pair.artifacts(), strict=True):
        path = STAGE / name
        mounts = [m for m in proxy["Mounts"] if m["Destination"] == "/run/h454-wss/" + name]
        pair.require(len(mounts) == 1 and mounts[0]["Type"] == "bind"
                     and mounts[0]["Source"] == str(path) and mounts[0]["RW"] is False
                     and not path.is_symlink() and path.read_bytes() == data, "PAIR_FILES")


class DockerHost:
    bundle = Path("/run/h371-oci-73612eca")

    def __init__(self, owner, journal):
        self.owner = owner
        self.journal = journal

    @contextmanager
    def lock(self):
        pair.require(os.geteuid() == 0, "OWNER_ONLY")
        with deploy_lock():
            reserve()
            pair.staged_plan()
            yield

    def live(self):
        return tuple(inspect(name) for name in pair.NAMES)

    def record_clients(self, sessions):
        raise ValueError("CONTROLLER_REQUIRED")

    def admit(self, artifacts):
        old = tuple(obj["Id"] for obj in self.live())
        sessions = tuple(sorted(self.owner.online_fingerprints()))
        pair.require(sessions and len(set(sessions)) == len(sessions), "SESSION_BASELINE")
        self.record_clients(sessions)
        new = tuple(self.owner.stage_authorized(old, IMAGE, STAGE, artifacts))
        self.actions = pair.PairContainers(docker, inspect, old, new)
        self.old, self.new = old, new
        return old, new, sessions

    def checkpoint(self, old, new, sessions):
        reserve()
        check_pair(self.live(), old, False, "running")
        check_pair(tuple(map(inspect, new)), new, True, "created")
        pair.require(tuple(sorted(self.owner.online_fingerprints())) == sessions, "CLIENT_DRIFT")
        pair.require(self.owner.validate_policy(old, new) is True, "POLICY_DRIFT")

    def verify(self, ids, sessions, capacity):
        pair.require(capacity == 32 and ids in (self.old, self.new), "UNKNOWN_PAIR")
        for _ in range(60):
            check_pair(self.live(), ids, ids == self.new, "running")
            try:
                if self.owner.healthy(ids, 32) is True:
                    current = self.owner.online_fingerprints()
                    if set(sessions) <= set(current):
                        return True
            except (ConnectionError, TimeoutError):
                # The relay can be running before the authenticated endpoint is ready.
                pass
            time.sleep(2)
        return False

    def park(self, identity):
        self.actions.park(identity)

    def activate(self, identity):
        self.actions.activate(identity)

    def unstage(self, identity):
        self.actions.unstage(identity)

    def restore(self, identity):
        self.actions.restore(identity)

    def commit(self, ids):
        reserve()
        pair.require(ids == self.new, "COMMIT_DRIFT")

    def record_rollback(self, ids):
        pair.require(ids == self.old, "RESTORE_DRIFT")

    def recover(self, old, new, sessions):
        """Resume only an uncommitted checkpoint under the original admission."""
        pair.require(os.geteuid() == 0, "OWNER_ONLY")
        with deploy_lock():
            self.journal.pending(old, new, sessions)
            actions = pair.PairContainers(docker, inspect, old, new)
            pair.require(pair.digest("".join(i + "\n" for i in old).encode()) == pair.PAIR,
                         "RECOVERY_SOURCE")
            if any(inspect(i)["Name"] == "/h371-retained-" + i for i in new):
                pair.baseline(self.live())
                self.old, self.new = old, new
                pair.require(self.verify(old, sessions, 32), "RESTORE_UNVERIFIED")
                self.record_rollback(old)
                self.journal.finish("restored")
                return
            for ids, images, suffix in (
                (old, pair.IMAGES, "-h371-rollback"),
                (new, (IMAGE, pair.IMAGES[1]), "-h371-staged"),
            ):
                for identity, name, image in zip(ids, pair.NAMES, images, strict=True):
                    obj = inspect(identity)
                    pair.require(obj["Id"] == identity and obj["Image"] == image
                                 and obj["Name"] in ("/" + name, "/" + name + suffix)
                                 and obj["State"]["Status"] in ("running", "created", "exited"),
                                 "RECOVERY_DRIFT")
            pair.require(self.owner.validate_policy(old, new) is True, "POLICY_DRIFT")
            self.old, self.new, self.actions = old, new, actions
            pair.restore_locked(self, old, new, sessions)


@contextmanager
def deploy_lock():
    """Serialize both pairing and rollback with the existing production writers."""
    from scripts import h15_brc_transactional_upgrade as relay
    from scripts import h454_stage1_pair_cutover as sidecar
    with relay.lock(), sidecar.locked_pins():
        yield
