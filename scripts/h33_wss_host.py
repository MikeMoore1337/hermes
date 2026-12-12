"""Host-side primitives for the H-33 WSS transaction.

The operator must separately verify the release and maintenance authorization.
"""
from __future__ import annotations

import hashlib
import json
import os
import socket
import fcntl
import stat
import copy
import re
import ipaddress
import time
from contextlib import contextmanager
from dataclasses import replace
from pathlib import Path

from scripts import h454_paired_rollback_gc as gc
from scripts import h01_docker_gc_safe as h01_gc
from scripts import h33_wss_files as files
from scripts import h33_wss_journal as journal
from scripts import h33_wss_release as release
from scripts import h454_stage1_pair_cutover as stage1
from scripts import h454_wss_capacity_patch as capacity
from scripts import h454_wss_native_status_sidecar_cutover as prior
from scripts import h454_wss_personal_status_patch as personal
from scripts import h454_wss_relay_reconcile as wss
from scripts.h33_wss_transaction import Baseline, Hold, Record

HOST = "vps1777112993"
RELAY = "411699d3547042498741a180692d94a95ce7695acbf0cff29636227f4db8ed0d"
SIDECAR = "6ea7541b633ecf5a58d6117367f2484bb1470e068247a813055bddb1e5fc1ec2"
RELAY_IMAGE = "sha256:ddfc58a70711d3109a63f939efff4f3d6ca0c70c855bd098a91b2125cca08082"
SIDECAR_IMAGE = "sha256:6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754"
PINS_SHA256 = "304169f8f98796e544b1ec36c0fbf5755e6ec37496c42940511b15ddc7986d0b"
PROFILE_SHA256 = "e39838ba0592f1b83038f7e2fb73a2195b011e22cd6852d89689379fe0c70805"
OLD_SOURCE_SHA256 = "8a4c70a9e29aba4262a8a9730043d40c34f040bc65edf7bbd6c2355f4c51db4b"
CURRENT_SOURCE_SHA256 = "63efe21e1f9c9877b7c86915ea59f55a6f502f3dc5c98ae4dac029410c6a64e6"
CAPACITY_MARKER = "capacity-1031-cutover.pending"
CURRENT_SOURCE = "proxy-personal-capacity-3b306dc9.mjs"
OLD_CHECKPOINT = "hermes-h454-wss-proxy-h33-original-rollback"
NEW_CHECKPOINT = "hermes-h454-wss-proxy-h33-candidate-hold"
DEPLOY_LOCK = Path("/run/lock/hermes-main-deploy.lock")
DOCKER_ROOT = Path("/var/lib/docker")
FIXED = Baseline(RELAY, SIDECAR, PINS_SHA256, PROFILE_SHA256, OLD_SOURCE_SHA256, CURRENT_SOURCE_SHA256, 0)


def fixed_baseline(value: Baseline) -> bool:
    return (isinstance(value, Baseline) and type(value.device_count) is int
            and 1 <= value.device_count <= 25 and replace(value, device_count=0) == FIXED)


def require(value: object, reason: str) -> None:
    if not value:
        raise Hold(reason)


def digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _storage_target(path: Path) -> dict:
    """Read available blocks from a verified directory without creating files."""
    for parent in (path, *path.parents):
        release._directory(parent)
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        before, named = os.fstat(fd), path.lstat()
        require(stat.S_ISDIR(before.st_mode) and before.st_uid == before.st_gid == 0
                and not before.st_mode & 0o022
                and (before.st_dev, before.st_ino) == (named.st_dev, named.st_ino),
                "STORAGE_DIRECTORY_UNSAFE")
        fs = os.fstatvfs(fd)
        require(type(fs.f_bavail) is int and type(fs.f_frsize) is int
                and fs.f_bavail >= 0 and fs.f_frsize > 0, "STORAGE_MEASUREMENT_INVALID")
        available = fs.f_bavail * fs.f_frsize
        after, named_after = os.fstat(fd), path.lstat()
        require((before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)
                == (named_after.st_dev, named_after.st_ino), "STORAGE_DIRECTORY_CHANGED")
        return {"device": before.st_dev, "inode": before.st_ino, "available_bytes": available}
    finally:
        os.close(fd)


def storage_observation(required_free_bytes: int, *, expected_devices: dict | None = None) -> dict:
    """Enforce an externally reviewed reserve; the number is not proof of adequacy."""
    require(type(required_free_bytes) is int and 0 < required_free_bytes <= 2**60,
            "STORAGE_RESERVE_REQUIRED")
    require(gc.docker("info", "--format", "{{.DockerRootDir}}") == str(DOCKER_ROOT), "DOCKER_ROOT_CHANGED")
    targets = {"pins": _storage_target(gc.PIN_ROOT), "config": _storage_target(gc.ACTIVE_POLICY.parent),
               "docker": _storage_target(DOCKER_ROOT)}
    devices = {key: {"device": value["device"], "inode": value["inode"]} for key, value in targets.items()}
    if expected_devices is not None:
        require(type(expected_devices) is dict and devices == expected_devices, "STORAGE_TOPOLOGY_CHANGED")
    require(all(value["available_bytes"] >= required_free_bytes for value in targets.values()),
            "STORAGE_RESERVE_UNAVAILABLE")
    return {"required_free_bytes": required_free_bytes, "targets": targets}


def storage_policy(observation: dict) -> dict:
    return {"required_free_bytes": observation["required_free_bytes"],
            "devices": {key: {"device": value["device"], "inode": value["inode"]}
                        for key, value in observation["targets"].items()}}


def profile_digest(sidecar: dict) -> str:
    profile = {
        "Config": sidecar["Config"],
        "HostConfig": sidecar["HostConfig"],
        "Mounts": sorted(sidecar["Mounts"], key=lambda item: item["Destination"]),
    }
    return digest(json.dumps(profile, sort_keys=True, separators=(",", ":"),
                             ensure_ascii=True).encode("ascii"))


def validate_identity(relay: dict, sidecar: dict, network: dict, pins: dict) -> None:
    """Check only explicitly enumerated current-host invariants; no writes."""
    require(relay["Id"] == RELAY and relay["Image"] == RELAY_IMAGE
            and relay["Name"] == "/" + gc.RELAY and relay["State"]["Running"] is True
            and not relay["State"]["Paused"] and not relay["State"]["Restarting"], "RELAY_DRIFT")
    require(sidecar["Id"] == SIDECAR and sidecar["Image"] == SIDECAR_IMAGE
            and sidecar["Name"] == "/" + gc.PROXY and sidecar["State"]["Running"] is True
            and not sidecar["State"]["Paused"] and not sidecar["State"]["Restarting"], "SIDECAR_DRIFT")
    require(profile_digest(sidecar) == PROFILE_SHA256, "PROFILE_DRIFT")
    require(set(relay["NetworkSettings"]["Networks"]) == {pins["network_name"]}, "RELAY_NETWORK")
    endpoint = relay["NetworkSettings"]["Networks"][pins["network_name"]]
    require(endpoint["NetworkID"] == pins["network_id"]
            and endpoint["IPAddress"] == pins["relay_ipv4"]
            and (endpoint.get("IPAMConfig") or {}).get("IPv4Address") == pins["relay_ipv4"]
            and not endpoint.get("GlobalIPv6Address"), "RELAY_NETWORK")
    config = network["IPAM"]["Config"]
    require(network["Id"] == pins["network_id"] and network["Name"] == pins["network_name"]
            and network["Driver"] == "bridge" and network["Internal"] is True
            and network["EnableIPv6"] is False and len(config) == 1
            and config[0]["Gateway"] == pins["gateway_ipv4"] and RELAY in network["Containers"]
            and ipaddress.IPv4Address(pins["relay_ipv4"]) in ipaddress.IPv4Network(config[0]["Subnet"])
            and ipaddress.IPv4Address(pins["gateway_ipv4"]) in ipaddress.IPv4Network(config[0]["Subnet"]), "NETWORK")
    host, current = sidecar["HostConfig"], sidecar["Config"]
    env = current["Env"] or []
    require(current["Hostname"] == pins["relay_id"][:12]
            and current["User"] == "65534:65534" and current["Entrypoint"] == ["node"]
            and current["Cmd"] == ["/run/h454-wss/proxy.mjs"], "SIDECAR_CONFIG")
    require([value for value in env if value.startswith("H454_SSH_SOURCE_IPV4=")]
            == ["H454_SSH_SOURCE_IPV4=" + pins["gateway_ipv4"]]
            and not any(value.startswith(("NODE_OPTIONS=", "NODE_PATH=", "NODE_EXTRA_CA_CERTS=",
                                          "NODE_TLS_REJECT_UNAUTHORIZED=", "LD_PRELOAD=", "LD_LIBRARY_PATH="))
                        for value in env), "SIDECAR_ENV")
    require(host["NetworkMode"] == "container:" + RELAY and host["ReadonlyRootfs"] is True
            and host["Privileged"] is False and "ALL" in (host.get("CapDrop") or [])
            and not host.get("CapAdd") and not host.get("Devices") and not host.get("DeviceRequests")
            and host.get("OomKillDisable") in (None, False) and host.get("PidMode") != "host"
            and host.get("IpcMode") != "host" and host.get("UsernsMode") != "host"
            and 0 < host["PidsLimit"] <= 64
            and 0 < host["Memory"] <= 268_435_456
            and set(host.get("SecurityOpt") or []) == {"no-new-privileges"}
            and host["RestartPolicy"]["Name"] == "unless-stopped" and not host["PortBindings"]
            and not host["PublishAllPorts"], "SIDECAR_RUNTIME")


def _verify_original_anchors(pins: dict) -> None:
    old_relay = wss._inspect("container", pins["relay_id"])
    old_sidecar = wss._inspect("container", pins["sidecar_id"])
    require(old_relay["Name"] == "/hermes-brc-relay-h454-win02feeb-rollback"
            and old_relay["Id"] == pins["relay_id"] and old_relay["Image"] == pins["relay_image"]
            and old_relay["State"]["Status"] == "exited" and old_relay["State"]["Running"] is False
            and old_sidecar["Name"] == "/hermes-h454-wss-proxy-h454-win02feeb-rollback"
            and old_sidecar["Id"] == pins["sidecar_id"] and old_sidecar["Image"] == pins["sidecar_image"]
            and old_sidecar["State"]["Status"] == "exited" and old_sidecar["State"]["Running"] is False
            and old_sidecar["HostConfig"]["NetworkMode"] == "container:" + pins["relay_id"],
            "PINNED_ROLLBACK_DRIFT")
    proxy_mounts = [entry for entry in old_sidecar["Mounts"]
                    if entry.get("Destination") == "/run/h454-wss/proxy.mjs"]
    require(len(proxy_mounts) == 1 and proxy_mounts[0].get("Type") == "bind"
            and proxy_mounts[0].get("RW") is False
            and proxy_mounts[0].get("Source") == str(gc.PIN_ROOT / "proxy.mjs"),
            "PINNED_ROLLBACK_MOUNT_DRIFT")


def _assert_gc_remains_closed(*, allow_active: bool = False) -> None:
    """Never allow an archive receipt to open the unpaired legacy GC path."""
    paired = gc.load_policy()
    require(paired is None or paired == gc.EXPECTED_POLICY, "GC_OPT_IN_DRIFT")
    if paired is None:
        try:
            h01_gc.ARCHIVE_RECEIPT.lstat()
        except FileNotFoundError:
            pass
        else:
            raise Hold("GC_OPT_IN_DRIFT")
    try:
        gc.ACTIVE_POLICY.lstat()
    except FileNotFoundError:
        return
    require(allow_active, "GC_OPT_IN_DRIFT")
    active = gc.private_json(gc.ACTIVE_POLICY, mode=0o600)
    require(active == gc.EXPECTED_ACTIVE_POLICY and type(active.get("schema")) is int,
            "GC_OPT_IN_DRIFT")


def read_current_baseline(*, owned_guards: bool = False, expected: Baseline | None = None) -> Baseline:
    """Inspect the exact old WSS under externally held relay and pins locks."""
    require(os.geteuid() == 0 and socket.gethostname() == HOST, "HOST")
    _assert_gc_remains_closed()
    try:
        gc.require_no_host_cutover_pending()
    except gc.Blocked as exc:
        raise Hold(str(exc)) from None
    # Fail before any mutation if either reconciler differs from the already
    # reviewed, independently pinned upstream script.
    require(stage1.source_blob(release._read(Path(wss.__file__))) == stage1.WSS_SOURCE_BLOB,
            "RECONCILER_SOURCE_DRIFT")
    stage1.load_existing_wss()
    directory = wss._directory(gc.PIN_ROOT)
    tls = None
    try:
        raw = wss._read_file(directory, "pins.json", 0o600, maximum=16384)
        require(digest(raw) == PINS_SHA256, "PINS_DRIFT")
        pins = wss._pins(raw)
        marker = wss._read_file(directory, CAPACITY_MARKER, 0o600, maximum=128)
        require(marker == b"CAPACITY_1031\n", "CAPACITY_MARKER_DRIFT")
        expected_pending = [CAPACITY_MARKER]
        if owned_guards:
            require(expected is not None and fixed_baseline(expected), "BASELINE_DRIFT")
            expected_pending += [journal.TASK_MARKER, journal.RECONCILER_MARKER]
            for name in (journal.TASK_MARKER, journal.RECONCILER_MARKER):
                require(wss._read_file(directory, name, 0o600) == journal.guard_value(expected), "FOREIGN_GUARD")
        require(sorted(path.name for path in gc.PIN_ROOT.glob("*.pending")) == sorted(expected_pending)
                and not list(gc.APPROVAL_ROOT.glob("*.pending"))
                and not (gc.STATE / "pending.json").exists()
                and not (gc.STATE / "pending.json").is_symlink(), "FOREIGN_PENDING")
        old_source = wss._read_file(directory, "proxy.mjs", 0o444)
        current_source = wss._read_file(directory, CURRENT_SOURCE, 0o444)
        require(digest(old_source) == OLD_SOURCE_SHA256 == pins["proxy_sha256"]
                and digest(current_source) == CURRENT_SOURCE_SHA256
                and capacity.patch(personal.patch(old_source)) == current_source, "SOURCE_DRIFT")
        relay = wss._inspect("container", gc.RELAY)
        sidecar = wss._inspect("container", gc.PROXY)
        network = wss._inspect("network", pins["network_id"])
        validate_identity(relay, sidecar, network, pins)
        _verify_original_anchors(pins)
        mounts = {item["Destination"]: item for item in sidecar["Mounts"]}
        tlsdir = Path(pins["tls_directory"])
        expected = {
            "/run/h454-wss/proxy.mjs": gc.PIN_ROOT / CURRENT_SOURCE,
            "/run/h454-wss/relay.crt": tlsdir / "relay.crt",
            "/run/h454-wss/relay.key": tlsdir / "relay.key",
        }
        require(len(mounts) == len(sidecar["Mounts"]) == len(expected)
                and set(mounts) == set(expected), "SIDECAR_MOUNTS")
        for destination, source in expected.items():
            item = mounts[destination]
            require(item["Type"] == "bind" and item["RW"] is False
                    and item["Source"] == str(source), "SIDECAR_MOUNTS")
            source_info = os.stat(source)
            inside = os.stat("/proc/" + str(sidecar["State"]["Pid"]) + "/root" + destination)
            require((source_info.st_dev, source_info.st_ino) == (inside.st_dev, inside.st_ino), "MOUNT_INODE")
        tls = wss._directory(tlsdir)
        for name, mode, gid, key in (("ca.crt", 0o444, 0, "ca_sha256"),
                                     ("relay.crt", 0o444, 0, "certificate_sha256"),
                                     ("relay.key", 0o440, 65534, "key_sha256")):
            data = wss._read_file(tls, name, mode, gid)
            require(digest(data) == pins[key], "TLS_FILE_DRIFT")
            if name == "ca.crt":
                ca = data
        wss._namespace(relay, sidecar)
        wss._tls(pins, ca)
        prior.private_status_denied(pins, ca)
        # Re-read named inputs under the same pins lock after all expensive I/O.
        require(wss._read_file(directory, "pins.json", 0o600, maximum=16384) == raw
                and wss._read_file(directory, CAPACITY_MARKER, 0o600, maximum=128) == marker
                and wss._read_file(directory, "proxy.mjs", 0o444) == old_source
                and wss._read_file(directory, CURRENT_SOURCE, 0o444) == current_source,
                "BASELINE_CHANGED")
        final_relay = wss._inspect("container", gc.RELAY)
        final_sidecar = wss._inspect("container", gc.PROXY)
        final_network = wss._inspect("network", pins["network_id"])
        validate_identity(final_relay, final_sidecar, final_network, pins)
        wss._namespace(final_relay, final_sidecar)
        _verify_original_anchors(pins)
        _assert_gc_remains_closed()
        device_count = stage1.legacy.devices()
        baseline = Baseline(RELAY, SIDECAR, PINS_SHA256, PROFILE_SHA256,
                            OLD_SOURCE_SHA256, CURRENT_SOURCE_SHA256, device_count)
        require(fixed_baseline(baseline), "DEVICE_COUNT_INVALID")
        return baseline
    finally:
        if tls is not None:
            os.close(tls)
        os.close(directory)


@contextmanager
def _root_directory():
    descriptor = wss._directory(gc.PIN_ROOT)
    try:
        yield descriptor
    finally:
        os.close(descriptor)


def _active_root() -> Path:
    return gc.PIN_ROOT / "h33-active"


def _find_container(name: str) -> dict | None:
    require(name in (gc.RELAY, gc.PROXY, OLD_CHECKPOINT, NEW_CHECKPOINT), "FOREIGN_CONTAINER_NAME")
    names = gc.docker("ps", "--all", "--format", "{{.Names}}").splitlines()
    require(len(names) <= 300 and len(set(names)) == len(names), "CONTAINER_INVENTORY_INVALID")
    if name not in names:
        return None
    result = wss._inspect("container", name)
    require(result.get("Name") == "/" + name, "CONTAINER_NAME_CHANGED")
    return result


def _relay_unchanged(*, allow_active: bool = False) -> None:
    _assert_gc_remains_closed(allow_active=allow_active)
    relay = _find_container(gc.RELAY)
    require(relay is not None and relay.get("Id") == RELAY and relay.get("Image") == RELAY_IMAGE
            and relay["State"]["Running"] is True and not relay["State"]["Restarting"], "RELAY_DRIFT")


def _assert_candidate_pin_evidence(root: int, active: int, locked: int, record: Record) -> None:
    """Keep the pins used for rollback identical to the locked active pins."""
    require(record.phase == "COMPLETE" and bool(record.candidate_id), "RECORD_TRANSITION_INVALID")
    before = os.fstat(locked)
    named = os.stat("pins.json", dir_fd=active, follow_symlinks=False)
    require((before.st_dev, before.st_ino) == (named.st_dev, named.st_ino), "ACTIVE_PIN_LOCK_RACE")
    evidence = journal._open_directory(root, journal.EVIDENCE)
    try:
        saved = files.read(evidence, "candidate-pins.json", mode=0o600, maximum=16384)
    finally:
        os.close(evidence)
    current = files.read(active, "pins.json", mode=0o600, maximum=16384)
    pins = wss._pins(current)
    require(saved == current and pins["relay_id"] == RELAY
            and pins["sidecar_id"] == record.candidate_id
            and pins["proxy_sha256"] == record.baseline.new_source_sha256,
            "CANDIDATE_PINS_EVIDENCE_DRIFT")
    after = os.fstat(locked)
    named_after = os.stat("pins.json", dir_fd=active, follow_symlinks=False)
    require((before.st_dev, before.st_ino) == (after.st_dev, after.st_ino)
            == (named_after.st_dev, named_after.st_ino), "ACTIVE_PIN_LOCK_RACE")


def _no_unresolved_temporary_files(root: int) -> None:
    for name in ("h33-proxy.mjs.tmp", "h33-pins.json.tmp"):
        try:
            os.stat(name, dir_fd=root, follow_symlinks=False)
        except FileNotFoundError:
            continue
        raise Hold("TEMPORARY_FILE_REVIEW_REQUIRED")


def _candidate_tls_ready(pins: dict, ca: bytes) -> None:
    """Retry only transient TCP readiness, never identity or TLS failures."""
    deadline = time.monotonic() + 12
    while True:
        try:
            wss._tls(pins, ca)
            prior.private_status_denied(pins, ca)
            return
        except (ConnectionRefusedError, ConnectionResetError, TimeoutError):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise Hold("CANDIDATE_TLS_TIMEOUT") from None
            time.sleep(min(0.5, remaining))


def _read_only_reconcile(namespace, config: str) -> str:
    """Use the pinned reconciler while refusing its stopped-sidecar start path.

    The pinned function otherwise creates its own marker and starts a stopped
    sidecar. Wrap only its snapshot check, in its private runpy namespace, to
    refuse *before* that path; all original identity/TLS checks remain active.
    """
    globals_ = namespace.reconcile.__globals__
    original = globals_["_snapshot"]

    def require_running(*args, **kwargs):
        relay, sidecar = original(*args, **kwargs)
        if sidecar["State"]["Running"] is not True:
            raise namespace.Hold("SIDECAR_NOT_RUNNING")
        return relay, sidecar

    globals_["_snapshot"] = require_running
    try:
        return namespace.reconcile(config)
    finally:
        globals_["_snapshot"] = original


def _old_container(*, allow_names: tuple[str, ...]) -> dict:
    old = wss._inspect("container", SIDECAR)
    require(old.get("Id") == SIDECAR and old.get("Image") == SIDECAR_IMAGE
            and old.get("Name") in tuple("/" + name for name in allow_names)
            and profile_digest(old) == PROFILE_SHA256, "OLD_CONTAINER_DRIFT")
    return old


def _candidate(record: Record, *, allow_names: tuple[str, ...]) -> dict:
    require(re.fullmatch(r"[a-f0-9]{64}", record.candidate_id) is not None, "CANDIDATE_ID_AMBIGUOUS")
    candidate = wss._inspect("container", record.candidate_id)
    labels = candidate.get("Config", {}).get("Labels") or {}
    require(candidate.get("Id") == record.candidate_id and candidate.get("Image") == SIDECAR_IMAGE
            and candidate.get("Name") in tuple("/" + name for name in allow_names)
            and labels.get("com.hermes.h454.role") == "wss-proxy"
            and labels.get("com.hermes.h33.recovery") == PINS_SHA256
            and candidate.get("HostConfig", {}).get("NetworkMode") == "container:" + RELAY,
            "FOREIGN_CANDIDATE")
    original = _old_container(allow_names=(gc.PROXY, OLD_CHECKPOINT))
    old_config, new_config = copy.deepcopy(original["Config"]), copy.deepcopy(candidate["Config"])
    require(new_config.get("Hostname") in (RELAY[:12], record.candidate_id[:12]), "CANDIDATE_HOSTNAME")
    old_config["Hostname"] = new_config["Hostname"] = "<validated>"
    new_labels = new_config.get("Labels") or {}
    new_labels.pop("com.hermes.h33.recovery", None)
    new_config["Labels"] = new_labels
    require(old_config == new_config, "CANDIDATE_CONFIG_DRIFT")
    old_host, new_host = copy.deepcopy(original["HostConfig"]), copy.deepcopy(candidate["HostConfig"])
    for host_config, expected_source in ((old_host, str(gc.PIN_ROOT / CURRENT_SOURCE)),
                                         (new_host, str(_active_root() / "proxy.mjs"))):
        # Match the unchanged reconciler's explicit Docker normalization:
        # both values retain the OOM killer; True and missing are refused.
        oom = host_config.get("OomKillDisable", ...)
        require(oom is None or oom is False, "CANDIDATE_OOM_POLICY_DRIFT")
        host_config["OomKillDisable"] = False
        entries = host_config.get("Mounts") or []
        matches = [item for item in entries if item.get("Target") == "/run/h454-wss/proxy.mjs"]
        require(len(matches) == 1 and matches[0].get("Source") == expected_source,
                "CANDIDATE_MOUNTS_DRIFT")
        matches[0]["Source"] = "<validated>"
    require(old_host == new_host, "CANDIDATE_HOST_CONFIG_DRIFT")
    return candidate


class HostBackend:
    """Identity-guarded host adapter for the journalled transaction."""

    def __init__(self, approved_sha: str | None = None, *, reviewed_storage: dict | None = None):
        self.approved_sha = approved_sha
        self.reviewed_storage = reviewed_storage
        self.active_fd: int | None = None

    @contextmanager
    def outer_locks(self):
        require(os.geteuid() == 0 and socket.gethostname() == HOST, "HOST")
        fd = os.open(DEPLOY_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            info = os.fstat(fd)
            named = DEPLOY_LOCK.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                    and (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino), "DEPLOY_LOCK_UNSAFE")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            release.verify(self.approved_sha)
            relay_fd = os.open(stage1.legacy.LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
            try:
                info, named = os.fstat(relay_fd), stage1.legacy.LOCK.lstat()
                require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                        and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                        and (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino), "RELAY_LOCK_UNSAFE")
                fcntl.flock(relay_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                named = stage1.legacy.LOCK.lstat()
                require((info.st_dev, info.st_ino) == (named.st_dev, named.st_ino), "RELAY_LOCK_RACE")
                yield
            finally:
                os.close(relay_fd)
            release.verify(self.approved_sha)
        finally:
            os.close(fd)

    @contextmanager
    def pins_lock(self):
        with stage1.locked_pins():
            try:
                try:
                    active_dir = wss._directory(_active_root())
                except FileNotFoundError:
                    active_dir = None
                if active_dir is not None:
                    try:
                        try:
                            os.stat("pins.json", dir_fd=active_dir, follow_symlinks=False)
                        except FileNotFoundError:
                            pass
                        else:
                            self._lock_active_pins()
                    finally:
                        os.close(active_dir)
                yield
            finally:
                if self.active_fd is not None:
                    os.close(self.active_fd)
                    self.active_fd = None

    def _lock_active_pins(self) -> None:
        require(self.active_fd is None, "ACTIVE_PIN_ALREADY_LOCKED")
        directory = wss._directory(_active_root())
        try:
            fd = os.open("pins.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
        except BaseException:
            os.close(directory)
            raise
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            info, named = os.fstat(fd), os.stat("pins.json", dir_fd=directory, follow_symlinks=False)
            require(stat.S_ISREG(info.st_mode) and info.st_uid == info.st_gid == 0
                    and info.st_nlink == 1 and stat.S_IMODE(info.st_mode) == 0o600
                    and (info.st_dev, info.st_ino) == (named.st_dev, named.st_ino), "ACTIVE_PIN_LOCK_RACE")
        except BaseException:
            os.close(fd)
            raise
        finally:
            os.close(directory)
        self.active_fd = fd

    def checked_baseline(self) -> Baseline:
        self.check_storage()
        return read_current_baseline()

    def check_storage(self) -> None:
        policy = self.reviewed_storage
        require(type(policy) is dict and set(policy) == {"required_free_bytes", "devices"},
                "STORAGE_RESERVE_REQUIRED")
        storage_observation(policy["required_free_bytes"], expected_devices=policy["devices"])

    def assert_no_transaction(self) -> None:
        _assert_gc_remains_closed()
        with _root_directory() as root:
            for name in (journal.EVIDENCE, journal.TASK_MARKER, journal.RECONCILER_MARKER, "h33-active"):
                try:
                    os.stat(name, dir_fd=root, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                raise Hold("TRANSACTION_EXISTS")
        require(_find_container(OLD_CHECKPOINT) is None and _find_container(NEW_CHECKPOINT) is None,
                "CHECKPOINT_EXISTS")

    def persist_evidence(self, baseline: Baseline) -> None:
        require(fixed_baseline(baseline), "BASELINE_DRIFT")
        with _root_directory() as root:
            old_pins = wss._read_file(root, "pins.json", 0o600, maximum=16384)
            old = wss._read_file(root, "proxy.mjs", 0o444)
            candidate = wss._read_file(root, CURRENT_SOURCE, 0o444)
            marker = wss._read_file(root, CAPACITY_MARKER, 0o600, maximum=128)
            journal.Journal(root).create_evidence(baseline, old_pins=old_pins, old_source=old,
                                                  candidate=candidate, marker=marker)

    def write_record(self, record: Record) -> None:
        require(fixed_baseline(record.baseline), "RECORD_BASELINE_DRIFT")
        with _root_directory() as root:
            journal.Journal(root).write_record(record)

    def read_record(self) -> Record:
        with _root_directory() as root:
            record = journal.Journal(root).read_record()
        require(fixed_baseline(record.baseline), "RECORD_BASELINE_DRIFT")
        return record

    def acquire_guard(self, record: Record, *, existing_ok: bool) -> None:
        require(fixed_baseline(record.baseline), "RECORD_BASELINE_DRIFT")
        with _root_directory() as root:
            journal.Journal(root).acquire_guards(record.baseline, existing_ok=existing_ok)
        try:
            _active_root().lstat()
        except FileNotFoundError:
            return
        active = wss._directory(_active_root())
        try:
            expected = journal.guard_value(record.baseline)
            current = journal._read_optional(active, journal.RECONCILER_MARKER)
            if current is None:
                files.create(active, journal.RECONCILER_MARKER, expected)
            else:
                require(existing_ok and current == expected, "FOREIGN_ACTIVE_GUARD")
        finally:
            os.close(active)

    def release_guard(self, record: Record) -> None:
        _relay_unchanged()
        if record.phase == "RELEASING_GUARD":
            self.verify_candidate_locked(record)
        elif record.phase == "RECOVERED":
            self.verify_old_baseline_locked(record)
        else:
            raise Hold("RECORD_TRANSITION_INVALID")
        try:
            _active_root().lstat()
        except FileNotFoundError:
            pass
        else:
            active = wss._directory(_active_root())
            try:
                try:
                    (_active_root() / "pins.json").lstat()
                except FileNotFoundError:
                    pass
                else:
                    require(self.active_fd is not None, "ACTIVE_PIN_LOCK_MISSING")
                journal.Journal(active).remove_guard(record.baseline, journal.RECONCILER_MARKER)
            finally:
                os.close(active)
        with _root_directory() as root:
            journal.Journal(root).remove_guard(record.baseline, journal.RECONCILER_MARKER)

    def stop_old(self, record: Record) -> None:
        require(read_current_baseline(owned_guards=True, expected=record.baseline) == record.baseline, "BASELINE_DRIFT")
        self.check_storage()
        stage1.docker("stop", "--time", "12", SIDECAR)
        old = _old_container(allow_names=(gc.PROXY,))
        require(old["State"]["Running"] is False and old["State"]["Status"] == "exited", "OLD_STOP_UNVERIFIED")
        _relay_unchanged()

    def checkpoint_old(self, record: Record) -> None:
        _relay_unchanged()
        old = _old_container(allow_names=(gc.PROXY,))
        require(old["State"]["Running"] is False and _find_container(OLD_CHECKPOINT) is None,
                "CHECKPOINT_CHANGED")
        stage1.docker("rename", SIDECAR, OLD_CHECKPOINT)
        require(_old_container(allow_names=(OLD_CHECKPOINT,))["State"]["Running"] is False,
                "CHECKPOINT_UNVERIFIED")

    def install_source(self, record: Record) -> None:
        _relay_unchanged()
        _old_container(allow_names=(OLD_CHECKPOINT,))
        with _root_directory() as root:
            saved = journal.Journal(root).read_evidence(record.baseline)
            require(wss._read_file(root, "proxy.mjs", 0o444) == saved["old-proxy.mjs"]
                    and wss._read_file(root, "pins.json", 0o600) == saved["old-pins.json"], "ANCHOR_DRIFT")
            os.mkdir("h33-active", 0o700, dir_fd=root)
            os.fsync(root)
        active = wss._directory(_active_root())
        try:
            files.create(active, journal.RECONCILER_MARKER, journal.guard_value(record.baseline))
            files.create(active, "proxy.mjs", saved["candidate-proxy.mjs"], mode=0o444)
        finally:
            os.close(active)

    def create_candidate(self, record: Record) -> str:
        _relay_unchanged()
        old = _old_container(allow_names=(OLD_CHECKPOINT,))
        require(old["State"]["Running"] is False and _find_container(gc.PROXY) is None
                and _find_container(NEW_CHECKPOINT) is None, "CANDIDATE_NAME_COLLISION")
        with _root_directory() as root:
            saved = journal.Journal(root).read_evidence(record.baseline)
            require(wss._read_file(root, "proxy.mjs", 0o444) == saved["old-proxy.mjs"], "ANCHOR_DRIFT")
            pins = wss._pins(saved["old-pins.json"])
        active = wss._directory(_active_root())
        try:
            require(wss._read_file(active, "proxy.mjs", 0o444) == saved["candidate-proxy.mjs"]
                    and wss._read_file(active, journal.RECONCILER_MARKER, 0o600)
                        == journal.guard_value(record.baseline), "SOURCE_DRIFT")
        finally:
            os.close(active)
        labels = old["Config"].get("Labels") or {}
        request = labels.get("com.hermes.h454.request")
        require(labels.get("com.hermes.h454.role") == "wss-proxy"
                and isinstance(request, str) and re.fullmatch(r"[a-f0-9]{64}", request), "OLD_LABEL_DRIFT")
        args = ["create", "--pull=never", "--name", gc.PROXY,
                "--label", "com.hermes.h454.role=wss-proxy",
                "--label", "com.hermes.h454.request=" + request,
                "--label", "com.hermes.h33.recovery=" + PINS_SHA256,
                "--network", "container:" + RELAY,
                "--restart", "unless-stopped", "--read-only", "--user", "65534:65534",
                "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
                "--pids-limit", "32", "--memory", "128m",
                "-e", "H454_SSH_SOURCE_IPV4=" + pins["gateway_ipv4"]]
        for source, destination in ((_active_root() / "proxy.mjs", "/run/h454-wss/proxy.mjs"),
                                    (Path(pins["tls_directory"]) / "relay.key", "/run/h454-wss/relay.key"),
                                    (Path(pins["tls_directory"]) / "relay.crt", "/run/h454-wss/relay.crt")):
            args.extend(("--mount", "type=bind,src=" + str(source) + ",dst=" + destination + ",readonly"))
        args.extend(("--entrypoint", "node", SIDECAR_IMAGE, "/run/h454-wss/proxy.mjs"))
        result = stage1.docker(*args)
        require(re.fullmatch(r"[a-f0-9]{64}", result) is not None, "CANDIDATE_ID_AMBIGUOUS")
        return result

    def install_candidate_pins(self, record: Record) -> None:
        _relay_unchanged()
        candidate = _candidate(record, allow_names=(gc.PROXY,))
        require(candidate["State"]["Status"] == "created" and candidate["State"]["Running"] is False,
                "CANDIDATE_STATE_DRIFT")
        with _root_directory() as root:
            saved = journal.Journal(root).read_evidence(record.baseline)
            old = wss._pins(saved["old-pins.json"])
            pins = dict(old, relay_id=RELAY, relay_image=RELAY_IMAGE, sidecar_id=record.candidate_id,
                        sidecar_image=SIDECAR_IMAGE, proxy_sha256=CURRENT_SOURCE_SHA256,
                        profile_sha256=wss.profile_sha256(candidate))
            raw = (json.dumps(pins, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
            wss._pins(raw)
            wss._snapshot(pins, _active_root(), Path(pins["tls_directory"]))
            evidence = journal._open_directory(root, journal.EVIDENCE)
            try:
                files.create(evidence, "candidate-pins.json", raw)
            finally:
                os.close(evidence)
            require(wss._read_file(root, "pins.json", 0o600) == saved["old-pins.json"], "ANCHOR_DRIFT")
        active = wss._directory(_active_root())
        try:
            files.create(active, "pins.json", raw)
        finally:
            os.close(active)
        self._lock_active_pins()

    def start_candidate(self, record: Record) -> None:
        _relay_unchanged()
        candidate = _candidate(record, allow_names=(gc.PROXY,))
        require(candidate["State"]["Status"] == "created" and candidate["State"]["Running"] is False,
                "CANDIDATE_STATE_DRIFT")
        require(stage1.docker("start", record.candidate_id) == record.candidate_id, "CANDIDATE_START_UNVERIFIED")

    def verify_candidate_locked(self, record: Record) -> None:
        _relay_unchanged()
        candidate = _candidate(record, allow_names=(gc.PROXY,))
        require(candidate["State"]["Running"] is True and not candidate["State"]["Restarting"],
                "CANDIDATE_NOT_RUNNING")
        with _root_directory() as root:
            _no_unresolved_temporary_files(root)
            saved = journal.Journal(root).read_evidence(record.baseline)
            require(wss._read_file(root, "pins.json", 0o600) == saved["old-pins.json"]
                    and wss._read_file(root, "proxy.mjs", 0o444) == saved["old-proxy.mjs"], "ANCHOR_DRIFT")
            active = wss._directory(_active_root())
            try:
                pins = wss._pins(wss._read_file(active, "pins.json", 0o600, maximum=16384))
            finally:
                os.close(active)
            require(pins["relay_id"] == RELAY and pins["relay_image"] == RELAY_IMAGE
                    and pins["sidecar_id"] == record.candidate_id and pins["sidecar_image"] == SIDECAR_IMAGE
                    and pins["proxy_sha256"] == CURRENT_SOURCE_SHA256, "CANDIDATE_PINS_DRIFT")
            relay, sidecar = wss._snapshot(pins, _active_root(), Path(pins["tls_directory"]))
            wss._namespace(relay, sidecar)
            tls = wss._directory(Path(pins["tls_directory"]))
            try:
                ca = wss._read_file(tls, "ca.crt", 0o444)
                require(digest(ca) == pins["ca_sha256"], "CA_DRIFT")
                _candidate_tls_ready(pins, ca)
            finally:
                os.close(tls)
            for mount in sidecar["Mounts"]:
                expected = os.stat(mount["Source"])
                inside = os.stat("/proc/" + str(sidecar["State"]["Pid"]) + "/root" + mount["Destination"])
                require((expected.st_dev, expected.st_ino) == (inside.st_dev, inside.st_ino), "MOUNT_INODE")
        require(_old_container(allow_names=(OLD_CHECKPOINT,))["State"]["Running"] is False,
                "CHECKPOINT_CHANGED")
        require(stage1.legacy.healthy(record.baseline.device_count, tries=30), "DEVICE_RECONNECT_UNVERIFIED")

    def verify_reconciler(self, record: Record) -> None:
        _relay_unchanged()
        require(_read_only_reconcile(stage1.load_existing_wss(), str(_active_root() / "pins.json")) == "READY",
                "RECONCILER_NOT_READY")
        require(_candidate(record, allow_names=(gc.PROXY,))["State"]["Running"] is True,
                "CANDIDATE_NOT_RUNNING")
        _relay_unchanged()
        require(stage1.legacy.healthy(record.baseline.device_count, tries=5), "DEVICE_RECONNECT_UNVERIFIED")

    def complete(self, record: Record) -> None:
        require(record.phase == "COMPLETE", "RECORD_TRANSITION_INVALID")
        _relay_unchanged()
        require(_candidate(record, allow_names=(gc.PROXY,))["State"]["Running"] is True
                and stage1.legacy.healthy(record.baseline.device_count, tries=5), "COMPLETION_DRIFT")
        self._lock_active_pins()
        try:
            with _root_directory() as root:
                store = journal.Journal(root)
                saved = store.read_evidence(record.baseline)
                require(store.read_record() == record
                        and wss._read_file(root, CAPACITY_MARKER, 0o600) == journal.CAPACITY
                        and wss._read_file(root, "pins.json", 0o600) == saved["old-pins.json"]
                        and wss._read_file(root, "proxy.mjs", 0o444) == saved["old-proxy.mjs"],
                        "COMPLETION_DRIFT")
                gc.validate_active_pins(_active_root() / "pins.json")
                active_directory = wss._directory(_active_root())
                try:
                    _assert_candidate_pin_evidence(root, active_directory, self.active_fd, record)
                finally:
                    os.close(active_directory)
                config = wss._directory(gc.ACTIVE_POLICY.parent)
                try:
                    active = (json.dumps(gc.EXPECTED_ACTIVE_POLICY, sort_keys=True,
                                         separators=(",", ":")) + "\n").encode("ascii")
                    files.create(config, gc.ACTIVE_POLICY.name, active)
                finally:
                    os.close(config)
                _assert_gc_remains_closed(allow_active=True)
                require(gc.active_pins_path() == _active_root() / "pins.json", "ACTIVE_POLICY_INVALID")
                active_directory = wss._directory(_active_root())
                try:
                    _assert_candidate_pin_evidence(root, active_directory, self.active_fd, record)
                finally:
                    os.close(active_directory)
                require(store.read_record() == record, "COMPLETION_DRIFT")
                store.remove_guard(record.baseline, journal.TASK_MARKER)
        finally:
            if self.active_fd is not None:
                os.close(self.active_fd)
                self.active_fd = None

    def verify_recovery_admission(self, record: Record) -> None:
        require(fixed_baseline(record.baseline) and record.phase != "RECOVERED", "RECOVERY_RECORD_INVALID")
        _assert_gc_remains_closed(allow_active=True)
        _relay_unchanged(allow_active=True)
        _old_container(allow_names=(gc.PROXY, OLD_CHECKPOINT))
        with _root_directory() as root:
            store = journal.Journal(root)
            require(store.read_record() == record
                    and wss._read_file(root, CAPACITY_MARKER, 0o600) == journal.CAPACITY,
                    "RECOVERY_EVIDENCE_DRIFT")
            task = journal._read_optional(root, journal.TASK_MARKER)
            require(task == journal.guard_value(record.baseline)
                    or task is None and record.phase in ("PREPARED", "COMPLETE"), "TASK_GUARD_DRIFT")

    def quarantine_candidate(self, record: Record) -> None:
        _relay_unchanged(allow_active=True)
        candidate = _candidate(record, allow_names=(gc.PROXY, NEW_CHECKPOINT))
        if candidate["Name"] == "/" + NEW_CHECKPOINT:
            require(candidate["State"]["Running"] is False, "QUARANTINED_CANDIDATE_RUNNING")
            return
        require(_find_container(NEW_CHECKPOINT) is None, "FOREIGN_ROLLBACK_SLOT")
        if candidate["State"]["Running"] is True:
            stage1.docker("stop", "--time", "12", record.candidate_id)
            candidate = _candidate(record, allow_names=(gc.PROXY,))
            require(candidate["State"]["Running"] is False, "CANDIDATE_STOP_UNVERIFIED")
        require(candidate["State"]["Status"] in ("created", "exited"), "CANDIDATE_STATE_DRIFT")
        stage1.docker("rename", record.candidate_id, NEW_CHECKPOINT)
        require(_candidate(record, allow_names=(NEW_CHECKPOINT,))["State"]["Running"] is False,
                "CANDIDATE_QUARANTINE_UNVERIFIED")

    def restore_source_and_pins(self, record: Record) -> None:
        _relay_unchanged(allow_active=True)
        with _root_directory() as root:
            saved = journal.Journal(root).read_evidence(record.baseline)
            active_source = wss._read_file(root, "proxy.mjs", 0o444)
            active_pins = wss._read_file(root, "pins.json", 0o600, maximum=16384)
            require(active_source == saved["old-proxy.mjs"] and active_pins == saved["old-pins.json"],
                    "ANCHOR_DRIFT")
            try:
                active_dir = wss._directory(_active_root())
            except FileNotFoundError:
                active_dir = None
            candidate_pins = None
            if active_dir is not None:
                try:
                    candidate_pins = journal._read_optional(active_dir, "pins.json")
                finally:
                    os.close(active_dir)
            if candidate_pins is not None:
                evidence = journal._open_directory(root, journal.EVIDENCE)
                try:
                    stored_pins = files.read(evidence, "candidate-pins.json", mode=0o600, maximum=16384)
                finally:
                    os.close(evidence)
                require(candidate_pins == stored_pins, "FOREIGN_PINS")
                candidate = _candidate(record, allow_names=(gc.PROXY, NEW_CHECKPOINT))
                original = wss._pins(saved["old-pins.json"])
                expected_pins = dict(original, relay_id=RELAY, relay_image=RELAY_IMAGE,
                                     sidecar_id=record.candidate_id, sidecar_image=SIDECAR_IMAGE,
                                     proxy_sha256=CURRENT_SOURCE_SHA256,
                                     profile_sha256=wss.profile_sha256(candidate))
                require(wss._pins(candidate_pins) == expected_pins, "FOREIGN_PINS")
            try:
                gc.ACTIVE_POLICY.lstat()
            except FileNotFoundError:
                return
            require(candidate_pins is not None, "ACTIVE_POLICY_WITHOUT_PINS")
            config = wss._directory(gc.ACTIVE_POLICY.parent)
            try:
                expected = (json.dumps(gc.EXPECTED_ACTIVE_POLICY, sort_keys=True,
                                       separators=(",", ":")) + "\n").encode("ascii")
                require(files.read(config, gc.ACTIVE_POLICY.name, mode=0o600) == expected, "FOREIGN_ACTIVE_POLICY")
                os.unlink(gc.ACTIVE_POLICY.name, dir_fd=config)
                os.fsync(config)
            finally:
                os.close(config)

    def restore_old_sidecar(self, record: Record) -> None:
        _relay_unchanged(allow_active=True)
        old = _old_container(allow_names=(gc.PROXY, OLD_CHECKPOINT))
        if old["Name"] == "/" + OLD_CHECKPOINT:
            require(old["State"]["Running"] is False and _find_container(gc.PROXY) is None,
                    "FOREIGN_ACTIVE_PROXY")
            stage1.docker("rename", SIDECAR, gc.PROXY)
            old = _old_container(allow_names=(gc.PROXY,))
        if old["State"]["Running"] is False:
            require(old["State"]["Status"] in ("created", "exited"), "OLD_STATE_DRIFT")
            require(stage1.docker("start", SIDECAR) == SIDECAR, "OLD_START_UNVERIFIED")

    def verify_old_baseline_locked(self, record: Record) -> None:
        with _root_directory() as root:
            _no_unresolved_temporary_files(root)
        require(stage1.legacy.healthy(record.baseline.device_count, tries=30), "DEVICE_RECONNECT_UNVERIFIED")
        observed = read_current_baseline(owned_guards=True, expected=record.baseline)
        require(replace(observed, device_count=record.baseline.device_count) == record.baseline
                and observed.device_count >= record.baseline.device_count, "OLD_BASELINE_UNVERIFIED")

    def finish_recovery(self, record: Record) -> None:
        require(record.phase == "RECOVERED", "RECORD_TRANSITION_INVALID")
        _relay_unchanged()
        require(_old_container(allow_names=(gc.PROXY,))["State"]["Running"] is True
                and stage1.legacy.healthy(record.baseline.device_count, tries=5), "RECOVERY_EVIDENCE_DRIFT")
        with _root_directory() as root:
            store = journal.Journal(root)
            saved = store.read_evidence(record.baseline)
            require(store.read_record() == record and wss._read_file(root, CAPACITY_MARKER, 0o600) == journal.CAPACITY
                    and wss._read_file(root, "pins.json", 0o600, maximum=16384) == saved["old-pins.json"]
                    and wss._read_file(root, "proxy.mjs", 0o444) == saved["old-proxy.mjs"],
                    "RECOVERY_EVIDENCE_DRIFT")
            store.remove_guard(record.baseline, journal.TASK_MARKER)
