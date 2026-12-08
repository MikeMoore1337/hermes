"""Opt-in retention for stopped Hermes H454 relay/WSS pairs on the fixed-capacity VPS.

Never delete live containers, volumes, bind-mounted data, named recovery anchors,
unmatched candidates or unreferenced images outside the retired pair's identity.
Default CLI is a read-only plan. Existing docker-gc.timer owns scheduling.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import sys

from scripts import h454_wss_relay_reconcile as wss

HOST = "vps1777112993"
POLICY = Path("/etc/hermes-agent/h454-rollback-gc.json")
ACTIVE_POLICY = Path("/etc/hermes-agent/h33-wss-active.json")
PIN_ROOT = Path("/var/lib/hermes-h454-wss-sidecar")
APPROVAL_ROOT = Path("/etc/hermes-brc-relay")
LOCK = Path("/run/lock/hermes-brc-relay-upgrade.lock")
STATE = Path("/var/lib/hermes-rollback-gc")
HOST_STATE_ROOT = Path("/var/lib")
RELAY = "hermes-brc-relay"
PROXY = "hermes-h454-wss-proxy"
KEEP = 3
MIN_AGE = timedelta(hours=72)
MAX_BATCH = 12
HEX = re.compile(r"[a-f0-9]{64}\Z")
IMAGE = re.compile(r"sha256:[a-f0-9]{64}\Z")
PERSONAL = re.compile(r"personal-[a-z0-9][a-z0-9-]{0,80}-rollback\Z")
LEGACY = frozenset(stem + "-rollback" for stem in (
    "root-1021", "import-1019", "projects-1016", "vps-d180648a",
    "resolver-cdbe232f", "catalog-9d282618", "catalog-b3668fbf",
    "projects-379de1d9", "reconnect-9083f221", "search-ecc24acc",
    "list-7351", "nested-b8d3", "pages-370b", "yfcrelease-3aba05",
    "yfcwait-7c3660", "win02feeb",
))
# The 1035 pair retains the sidecar produced by capacity #1031. Its absence
# from older pins snapshots must never make that recovery chain disposable.
# Names and exact IDs protect it even if one of them changes independently.
CAPACITY_RECOVERY_ANCHORS = frozenset({
    "20fcf6c6ef731007f4cfc0a6c0f347a577f24e3ee5c33a024aa750a635c5f643",
    "3e02498f680c1fc0bcbd67d09f3bbfcc00c1d98e63d473762bf280e4f902074a",
    "9cea654a31b0f545e834d2e953c368f05bd11f9676c1a49e7b1f9696fe3f6086",
    "132261b83e1ac8bf22cbd6540213684ec00d5ad4500b7e2cc473f1eb2e99bef9",
    "6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754",
    "hermes-brc-relay-h454-personal-1035-rollback",
    "hermes-h454-wss-proxy-h454-personal-1035-rollback",
    "hermes-h454-wss-proxy-capacity-1031-rollback",
})
CAPACITY_RECOVERY_SUFFIXES = frozenset({"personal-1035-rollback", "capacity-1031-rollback"})
# The most recent stage-2B marker names the currently active pair. Preserve
# its immediate rollback pair even if later history pushes it outside KEEP.
CURRENT_CUTOVER_ANCHORS = frozenset({
    "e00187077a642a7cfd82e9ed38c731870a8cce936014dc074c4616e3188d8fcf",
    "858ce8dd12ae723919ab9a4668e2b037f512a1f7da25ebdabd4ec4d3dea92687",
    "6daf5e6acb6c68d42f5fe59362ae6d6efe95a70a616778e605cf5267258ff024",
    "6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754",
    "hermes-brc-relay-h454-personal-stage2b-859657c0-rollback",
    "hermes-h454-wss-proxy-h454-personal-stage2b-859657c0-rollback",
})
CURRENT_CUTOVER_SUFFIXES = frozenset({"personal-stage2b-859657c0-rollback"})
REQUIRED_RECOVERY_CONTAINERS = {
    "hermes-brc-relay-h454-personal-stage2b-859657c0-rollback": (
        "e00187077a642a7cfd82e9ed38c731870a8cce936014dc074c4616e3188d8fcf",
        "sha256:6daf5e6acb6c68d42f5fe59362ae6d6efe95a70a616778e605cf5267258ff024", "hermes-brc-internal"),
    "hermes-h454-wss-proxy-h454-personal-stage2b-859657c0-rollback": (
        "858ce8dd12ae723919ab9a4668e2b037f512a1f7da25ebdabd4ec4d3dea92687",
        "sha256:6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754",
        "container:e00187077a642a7cfd82e9ed38c731870a8cce936014dc074c4616e3188d8fcf"),
    "hermes-brc-relay-h454-personal-1035-rollback": (
        "20fcf6c6ef731007f4cfc0a6c0f347a577f24e3ee5c33a024aa750a635c5f643",
        "sha256:132261b83e1ac8bf22cbd6540213684ec00d5ad4500b7e2cc473f1eb2e99bef9", "hermes-brc-internal"),
    "hermes-h454-wss-proxy-h454-personal-1035-rollback": (
        "3e02498f680c1fc0bcbd67d09f3bbfcc00c1d98e63d473762bf280e4f902074a",
        "sha256:6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754",
        "container:20fcf6c6ef731007f4cfc0a6c0f347a577f24e3ee5c33a024aa750a635c5f643"),
    "hermes-h454-wss-proxy-capacity-1031-rollback": (
        "9cea654a31b0f545e834d2e953c368f05bd11f9676c1a49e7b1f9696fe3f6086",
        "sha256:6694f806d9b47d88ef8e8e7ea9baf5bb743b7bcf9a4e365d6bd47aa90ad70754",
        "container:20fcf6c6ef731007f4cfc0a6c0f347a577f24e3ee5c33a024aa750a635c5f643"),
}
# Exact one-time owner opt-in: the historic personal-family checkpoints become
# rotating history; stage1/native3/native-status and other names are excluded.
EXPECTED_POLICY = {"schema": 1, "scope": "h454-paired-history-v1",
                   "keep_latest_pairs": KEEP, "minimum_age_hours": 72}
EXPECTED_ACTIVE_POLICY = {"schema": 1, "scope": "h33-wss-active-v1"}
TAG = re.compile(r"(?:hermes-brc-relay-eval:[a-f0-9]{12}|"
                 r"hermes-brc-relay:h454-[a-z0-9-]+|"
                 r"hermes-h454-wss-proxy:[a-z0-9-]+)\Z")
# Inspect only the operational fields; never read or emit container Env.
# Docker CLI uses missingkey=error for inspect templates. Containers without
# a HEALTHCHECK omit State.Health entirely; index returns nil for that key.
CONTAINER_FORMAT = ('[{{json .Id}},{{json .Name}},{{json .Image}},'
                    '{{json .State.Status}},{{json .State.Running}},'
                    '{{json .State.Restarting}},{{json .State.FinishedAt}},'
                    '{{json .HostConfig.RestartPolicy.Name}},'
                    '{{json .HostConfig.NetworkMode}},{{json .HostConfig.PidMode}},'
                    '{{json .HostConfig.IpcMode}},{{json .HostConfig.VolumesFrom}},'
                    '{{json .HostConfig.Links}},{{json .Mounts}},'
                    '{{json .Config.Labels}},{{json .HostConfig.ReadonlyRootfs}},'
                    '{{with index .State "Health"}}{{json .Status}}{{else}}null{{end}}]')
IMAGE_FORMAT = '[{{json .Id}},{{json .RepoTags}},{{json .Config.Labels}}]'


class Blocked(ValueError):
    """Fixed-code refusal; no private paths, env, or Docker stderr in output."""


def require(condition, reason):
    if not condition:
        raise Blocked(reason)


def private_dir(path, *, mode=None):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == 0 and not info.st_mode & 0o022
            and (mode is None or stat.S_IMODE(info.st_mode) == mode), "UNSAFE_DIRECTORY")


def require_no_host_cutover_pending():
    """Do not retire pairs while any H-454 host cutover remains unresolved."""
    try:
        private_dir(HOST_STATE_ROOT)
        fd = os.open(HOST_STATE_ROOT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            opened, named = os.fstat(fd), HOST_STATE_ROOT.lstat()
            def identity(info):
                return (info.st_dev, info.st_ino, info.st_uid, info.st_gid, info.st_mode,
                        info.st_mtime_ns, info.st_ctime_ns)
            require(stat.S_ISDIR(opened.st_mode) and opened.st_uid == opened.st_gid == 0
                    and not opened.st_mode & 0o022
                    and identity(opened) == identity(named),
                    "HOST_PENDING_ROOT_UNSAFE")
            names = os.listdir(fd)
            repeated = os.listdir(fd)
            after, named_after = os.fstat(fd), HOST_STATE_ROOT.lstat()
            require(len(names) <= 10000 and sorted(names) == sorted(repeated)
                    and identity(opened) == identity(after) == identity(named_after),
                    "HOST_PENDING_ROOT_CHANGED")
        finally:
            os.close(fd)
    except OSError:
        raise Blocked("HOST_PENDING_UNREADABLE") from None
    require(not any(name.startswith("hermes-h454-") and name.endswith("-cutover.pending")
                    for name in names), "HOST_CUTOVER_PENDING")


def private_json(path, *, mode=None):
    private_dir(path.parent)
    require(path.resolve(strict=True) == path, "UNSAFE_JSON_PATH")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        require(stat.S_ISREG(info.st_mode) and info.st_uid == 0 and info.st_nlink == 1
                and not info.st_mode & 0o022 and 0 < info.st_size <= 262144
                and (mode is None or stat.S_IMODE(info.st_mode) == mode), "UNSAFE_JSON_FILE")
        raw = stream.read(262145)
        after = os.fstat(stream.fileno())
        named = path.lstat()
        require(len(raw) <= 262144 and
                (info.st_ino, info.st_dev, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                == (after.st_ino, after.st_dev, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                == (named.st_ino, named.st_dev, named.st_size, named.st_mtime_ns, named.st_ctime_ns),
                "JSON_CHANGED")
    def unique(pairs):
        out = {}
        for key, value in pairs:
            require(key not in out, "DUPLICATE_JSON_KEY")
            out[key] = value
        return out
    return json.loads(raw, object_pairs_hook=unique)


def load_policy():
    # Only a genuinely absent policy selects the legacy GC mode. Python
    # versions may suppress permission errors in Path.exists()/is_symlink().
    # An unreadable policy must never silently enable broader legacy cleanup.
    try:
        POLICY.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise Blocked("POLICY_UNREADABLE") from None
    data = private_json(POLICY, mode=0o600)
    require(data == EXPECTED_POLICY and type(data.get("schema")) is int
            and type(data.get("keep_latest_pairs")) is int
            and type(data.get("minimum_age_hours")) is int, "POLICY_INVALID")
    return data


def docker(*args, timeout=20):
    env = {key: value for key, value in os.environ.items() if not key.startswith("DOCKER_")}
    p = subprocess.run(["/usr/bin/docker", "--host", "unix:///var/run/docker.sock", *args],
                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, timeout=timeout, check=False, env=env)
    require(p.returncode == 0 and len(p.stdout) <= 8 * 1024**2, "DOCKER_COMMAND_FAILED")
    return p.stdout.decode("utf-8").strip()


def inventory():
    ids = docker("ps", "-aq", "--no-trunc").splitlines()
    require(0 < len(ids) <= 300 and len(set(ids)) == len(ids)
            and all(HEX.fullmatch(cid) for cid in ids), "CONTAINER_INVENTORY_INVALID")
    rows = docker("container", "inspect", "--format", CONTAINER_FORMAT, *ids).splitlines()
    items = {}
    for line in rows:
        values = json.loads(line)
        require(isinstance(values, list) and len(values) == 17, "INSPECT_SHAPE_INVALID")
        (cid, name, image, status, running, restarting, finished, restart,
         network, pid, ipc, volumes, links, mounts, labels, readonly, health) = values
        require(isinstance(cid, str) and HEX.fullmatch(cid) and cid in ids
                and isinstance(name, str) and name.startswith("/") and name[1:] not in items
                and isinstance(image, str) and IMAGE.fullmatch(image)
                and (mounts is None or isinstance(mounts, list) and all(isinstance(m, dict) for m in mounts))
                and (labels is None or isinstance(labels, dict))
                and type(readonly) is bool
                and (volumes is None or isinstance(volumes, list))
                and (links is None or isinstance(links, list)), "INSPECT_IDENTITY_INVALID")
        items[name[1:]] = dict(id=cid, name=name[1:], image=image, status=status,
                               running=running, restarting=restarting, finished=finished,
                               restart=restart, network=network, pid=pid, ipc=ipc,
                               volumes=volumes or [], links=links or [],
                               mounts=[m.get("Type") for m in mounts or []],
                               mount_targets=[m.get("Destination") for m in mounts or []],
                               labels=labels or {}, readonly=readonly, health=health)
    require({c["id"] for c in items.values()} == set(ids), "CONTAINER_INVENTORY_CHANGED")
    return items


def strings(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)
    elif isinstance(value, str):
        yield value


def active_pins_path():
    """Opt in to one fixed alternate pin root; never silently fall back."""
    try:
        ACTIVE_POLICY.lstat()
    except FileNotFoundError:
        return None
    except OSError:
        raise Blocked("ACTIVE_POLICY_UNREADABLE") from None
    policy = private_json(ACTIVE_POLICY, mode=0o600)
    require(policy == EXPECTED_ACTIVE_POLICY and type(policy.get("schema")) is int,
            "ACTIVE_POLICY_INVALID")
    directory = PIN_ROOT / "h33-active"
    private_dir(directory, mode=0o700)
    require(not any(directory.glob("*.pending")), "ACTIVE_ROLLOUT_PENDING")
    return directory / "pins.json"


def validate_active_pins(path):
    """Apply the unchanged running WSS checks without invoking its start path."""
    directory = wss._directory(path.parent)
    tls = None
    try:
        raw = wss._read_file(directory, "pins.json", 0o600, maximum=16384)
        pins = wss._pins(raw)
        tlsdir = Path(pins["tls_directory"])
        tls = wss._directory(tlsdir)
        for name, descriptor, mode, gid, key in (
            ("proxy.mjs", directory, 0o444, 0, "proxy_sha256"),
            ("ca.crt", tls, 0o444, 0, "ca_sha256"),
            ("relay.crt", tls, 0o444, 0, "certificate_sha256"),
            ("relay.key", tls, 0o440, 65534, "key_sha256"),
        ):
            data = wss._read_file(descriptor, name, mode, gid)
            require(hashlib.sha256(data).hexdigest() == pins[key], "ACTIVE_FILE_DRIFT")
            if name == "ca.crt":
                ca = data
        relay, sidecar = wss._snapshot(pins, path.parent, tlsdir)
        require(sidecar["State"]["Running"] is True and not sidecar["State"]["Restarting"],
                "ACTIVE_WSS_NOT_RUNNING")
        for mount in sidecar["Mounts"]:
            source = os.stat(mount["Source"])
            inside = os.stat("/proc/" + str(sidecar["State"]["Pid"]) + "/root" + mount["Destination"])
            require((source.st_dev, source.st_ino) == (inside.st_dev, inside.st_ino), "ACTIVE_MOUNT_DRIFT")
        wss._namespace(relay, sidecar)
        wss._tls(pins, ca)
        require(not any(path.parent.glob("*.pending"))
                and wss._read_file(directory, "pins.json", 0o600, maximum=16384) == raw
                and hashlib.sha256(wss._read_file(directory, "proxy.mjs", 0o444)).hexdigest()
                    == pins["proxy_sha256"],
                "ACTIVE_PINS_CHANGED")
        return pins
    finally:
        if tls is not None:
            os.close(tls)
        os.close(directory)


def protected_refs():
    require_no_host_cutover_pending()
    private_dir(PIN_ROOT)
    private_dir(APPROVAL_ROOT)
    require(not any(PIN_ROOT.glob("*.pending")) and not any(APPROVAL_ROOT.glob("*.pending")),
            "ROLLOUT_PENDING")
    # Canonical current pins, retained original-pin snapshots and top-level
    # owner approvals. Historical evidence directories are not modified.
    active = active_pins_path()
    paths = sorted(set(PIN_ROOT.glob("*.json")) | set(APPROVAL_ROOT.glob("*.json")) |
                   set(PIN_ROOT.glob("*/old-pins.json")) | set(PIN_ROOT.glob("*/*-pins.json")) |
                   ({active} if active is not None else set()))
    require(PIN_ROOT / "pins.json" in paths and len(paths) <= 80, "PIN_INVENTORY_INVALID")
    documents = {p: private_json(p) for p in paths}
    current = documents[PIN_ROOT / "pins.json"] if active is None else validate_active_pins(active)
    require(isinstance(current, dict), "LIVE_PINS_INVALID")
    if active is not None:
        require(documents[active] == current, "ACTIVE_PINS_CHANGED")
    refs = set(CAPACITY_RECOVERY_ANCHORS | CURRENT_CUTOVER_ANCHORS)
    for doc in documents.values():
        for value in strings(doc):
            refs.update(re.findall(r"(?<![a-f0-9])([a-f0-9]{64})(?![a-f0-9])", value))
            if value.lstrip("/").startswith((RELAY, PROXY)):
                refs.add(value.lstrip("/"))
    return current, refs


def points_to(value, target, *, id_only=False):
    if not isinstance(value, str):
        return False
    value = value.removeprefix("container:").split(":", 1)[0].lstrip("/")
    if not id_only and value == target["name"]:
        return True
    return 12 <= len(value) <= 64 and bool(re.fullmatch(r"[a-f0-9]+", value)) and target["id"].startswith(value)


def attached(other, target):
    return any(points_to(value, target) for value in (
        other["network"], other["pid"], other["ipc"], *other["volumes"], *other["links"]))


def live_pair(items, pins):
    for name, prefix in ((RELAY, "relay"), (PROXY, "sidecar")):
        c = items.get(name, {})
        require(pins.get(prefix + "_name") == name
                and HEX.fullmatch(str(pins.get(prefix + "_id", "")))
                and IMAGE.fullmatch(str(pins.get(prefix + "_image", "")))
                and c.get("id") == pins[prefix + "_id"]
                and c.get("image") == pins[prefix + "_image"]
                and c.get("status") == "running" and c.get("running") is True
                and c.get("restarting") is False and c.get("health") in (None, "healthy"),
                "LIVE_PAIR_NOT_VERIFIED")
    require(str(items[PROXY]["network"]).startswith("container:")
            and points_to(items[PROXY]["network"], items[RELAY]), "LIVE_PAIR_NETWORK_INVALID")
    return (items[RELAY]["id"], items[PROXY]["id"])


def require_recovery_anchors(items, refs):
    """Never clean while a pinned current/capacity rollback anchor has drifted."""
    for name, (cid, image, network) in REQUIRED_RECOVERY_CONTAINERS.items():
        item = items.get(name, {})
        require(item.get("name") == name and item.get("id") == cid and item.get("image") == image
                and item.get("status") == "exited" and item.get("running") is False
                and item.get("restarting") is False and item.get("readonly") is True
                and item.get("network") == network, "RECOVERY_ANCHOR_DRIFT")
        require({name, cid, image.removeprefix("sha256:")} <= refs, "RECOVERY_ANCHOR_UNPROTECTED")


def in_scope(suffix):
    return suffix not in (CAPACITY_RECOVERY_SUFFIXES | CURRENT_CUTOVER_SUFFIXES) and (
        suffix in LEGACY or PERSONAL.fullmatch(suffix) is not None)


def retired(c, refs):
    return (c["status"] == "exited" and c["running"] is False and c["restarting"] is False
            and c["restart"] in ("no", "unless-stopped")
            and c["id"] not in refs and c["name"] not in refs
            and c["labels"].get("hermes.storage.preserve") != "true"
            and c["readonly"] is True
            and bool(c["mounts"]) and all(kind == "bind" for kind in c["mounts"]))


def stopped_at(c):
    try:
        value = datetime.fromisoformat(c["finished"].replace("Z", "+00:00"))
        return value if value.tzinfo else None
    except (AttributeError, ValueError):
        return None


def plan(items, pins, refs, now):
    live_pair(items, pins)
    pairs = []
    for name, relay in items.items():
        prefix = RELAY + "-h454-"
        if not name.startswith(prefix):
            continue
        suffix = name[len(prefix):]
        if not in_scope(suffix):
            continue
        proxy = items.get(PROXY + "-h454-" + suffix)
        if proxy is None or not all(retired(c, set()) for c in (relay, proxy)):
            continue
        if set(relay["mount_targets"]) != {"/state", "/run/h454/workspace-registry.json"}:
            continue
        if not str(proxy["network"]).startswith("container:") or not points_to(proxy["network"], relay, id_only=True):
            continue
        dates = [stopped_at(c) for c in (relay, proxy)]
        if any(d is None or d > now for d in dates):
            continue
        pair = {"suffix": suffix, "relay": relay, "proxy": proxy, "finished": max(dates)}
        pairs.append(pair)
    # Retain the newest three structurally complete stopped pairs, plus all
    # explicitly pinned/preserved/dependent pairs and all pairs younger than 72h.
    pairs.sort(key=lambda p: (p["finished"], p["suffix"]), reverse=True)
    selected = []
    for p in pairs[KEEP:]:
        relay, proxy = p["relay"], p["proxy"]
        if now - p["finished"] < MIN_AGE or not all(retired(c, refs) for c in (relay, proxy)):
            continue
        if any(attached(other, target) for other in items.values()
               if other["id"] not in (relay["id"], proxy["id"]) for target in (relay, proxy)):
            continue
        selected.append(p)
    # Oldest first. Keep each run bounded.
    return list(reversed(selected))[:MAX_BATCH], len(pairs)


def pair_identity(pair):
    return (pair["suffix"], pair["relay"]["id"], pair["proxy"]["id"],
            pair["relay"]["image"], pair["proxy"]["image"])


def approval_identities(approved_pairs):
    """Validate the bounded shape of the owner-reviewed scope."""
    require(type(approved_pairs) in (list, tuple) and 1 <= len(approved_pairs) <= MAX_BATCH,
            "APPROVAL_SCOPE_INVALID")
    requested = []
    for pair in approved_pairs:
        require(type(pair) in (list, tuple) and len(pair) == 5, "APPROVAL_SCOPE_INVALID")
        suffix, relay_id, proxy_id, relay_image, proxy_image = pair
        require(isinstance(suffix, str) and in_scope(suffix)
                and isinstance(relay_id, str) and HEX.fullmatch(relay_id)
                and isinstance(proxy_id, str) and HEX.fullmatch(proxy_id)
                and isinstance(relay_image, str) and IMAGE.fullmatch(relay_image)
                and isinstance(proxy_image, str) and IMAGE.fullmatch(proxy_image),
                "APPROVAL_SCOPE_INVALID")
        requested.append(tuple(pair))
    require(len(set(requested)) == len(requested), "APPROVAL_SCOPE_INVALID")
    return requested


def select_approved(candidates, approved_pairs):
    """Select only exact reviewed pairs from the current protected plan."""
    requested = approval_identities(approved_pairs)
    available = {pair_identity(pair): pair for pair in candidates}
    require(len(available) == len(candidates) and all(pair in available for pair in requested),
            "APPROVAL_SCOPE_DRIFT")
    wanted = set(requested)
    return [pair for pair in candidates if pair_identity(pair) in wanted]


@contextmanager
def locked(*, apply):
    if apply:
        fd = os.open(LOCK, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    else:
        # A dry-run never creates a lock or state file.
        fd = os.open(LOCK, os.O_RDONLY | os.O_NOFOLLOW) if LOCK.exists() else None
    pinfd = None
    activefd = None
    try:
        if fd is not None:
            st = os.fstat(fd)
            require(stat.S_ISREG(st.st_mode) and st.st_uid == 0 and st.st_nlink == 1
                    and stat.S_IMODE(st.st_mode) == 0o600, "UPGRADE_LOCK_UNSAFE")
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        pinfd = os.open(PIN_ROOT / "pins.json", os.O_RDONLY | os.O_NOFOLLOW)
        fcntl.flock(pinfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        st, named = os.fstat(pinfd), (PIN_ROOT / "pins.json").lstat()
        require((st.st_ino, st.st_dev) == (named.st_ino, named.st_dev), "PIN_LOCK_RACE")
        active = active_pins_path()
        if active is not None:
            activefd = os.open(active, os.O_RDONLY | os.O_NOFOLLOW)
            fcntl.flock(activefd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            st, named = os.fstat(activefd), active.lstat()
            require((st.st_ino, st.st_dev) == (named.st_ino, named.st_dev), "ACTIVE_PIN_LOCK_RACE")
        yield
    finally:
        if activefd is not None:
            os.close(activefd)
        if pinfd is not None:
            os.close(pinfd)
        if fd is not None:
            os.close(fd)


def sync_dir(path):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def pending(pair):
    STATE.mkdir(mode=0o700, exist_ok=True)
    private_dir(STATE, mode=0o700)
    path = STATE / "pending.json"
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as stream:
        json.dump({"schema": 1, "identity": pair_identity(pair)}, stream)
        stream.flush()
        os.fsync(stream.fileno())
    sync_dir(STATE)
    return path


def require_no_interrupted_run():
    try:
        (STATE / "pending.json").lstat()
    except FileNotFoundError:
        return
    except OSError:
        raise Blocked("GC_JOURNAL_UNREADABLE") from None
    raise Blocked("PREVIOUS_GC_INTERRUPTED")


def maybe_remove_image(image, items, refs, *, before_delete=None):
    if image.removeprefix("sha256:") in refs or any(c["image"] == image for c in items.values()):
        return False
    # Only the exact image of a just-retired pair, with a single known Hermes
    # tag (or dangling), never a blanket image/volume/system prune.
    current, tags, labels = json.loads(docker("image", "inspect", "--format", IMAGE_FORMAT, image))
    require(current == image and isinstance(tags or [], list)
            and isinstance(labels or {}, dict), "IMAGE_INSPECT_INVALID")
    labels = labels or {}
    if labels.get("hermes.storage.preserve") == "true" or labels.get("hermes.native.tool.policy") is not None:
        return False
    if len(tags or []) > 1 or any(not isinstance(tag, str) or not TAG.fullmatch(tag) or tag in refs
                                  for tag in tags or []):
        return False
    if before_delete is not None:
        before_delete()
    # Docker itself refuses deletion if a new container reference appears.
    docker("image", "rm", "--no-prune", image, timeout=40)
    return True


def run(*, apply=False, approved_pairs=None, before_delete=None):
    require(os.geteuid() == 0 and socket.gethostname() == HOST, "HOST_OR_PRIVILEGE")
    require(not apply or approved_pairs is not None, "EXACT_APPROVAL_REQUIRED")
    require(load_policy() == EXPECTED_POLICY, "OWNER_POLICY_REQUIRED")
    require_no_interrupted_run()
    with locked(apply=apply):
        require_no_interrupted_run()
        pins, refs = protected_refs()
        items = inventory()
        require_recovery_anchors(items, refs)
        live = live_pair(items, pins)
        now = datetime.now(timezone.utc)
        candidates, complete = plan(items, pins, refs, now)
        if approved_pairs is not None:
            candidates = select_approved(candidates, approved_pairs)
        result = {"complete_pairs": complete, "keep_latest": KEEP, "min_age_hours": 72,
                  "candidates": [p["suffix"] for p in candidates],
                  "candidate_identities": [pair_identity(p) for p in candidates],
                  "removed_pairs": 0, "removed_images": 0, "mode": "APPLY" if apply else "DRY_RUN"}
        if not apply:
            return result
        for candidate in candidates:
            pins_now, refs_now = protected_refs()
            items = inventory()
            require_recovery_anchors(items, refs_now)
            require(live_pair(items, pins_now) == live and pins_now == pins
                    and refs_now == refs and load_policy() == EXPECTED_POLICY, "GUARDS_CHANGED")
            fresh, _ = plan(items, pins_now, refs_now, now)
            match = next((p for p in fresh if pair_identity(p) == pair_identity(candidate)), None)
            require(match is not None, "PAIR_NO_LONGER_ELIGIBLE")
            if before_delete is not None:
                before_delete()
            marker = pending(match)
            # Never change restart policies. Docker rm without -f refuses a
            # running container. Proxy first because it uses the relay namespace.
            if before_delete is not None:
                before_delete()
            docker("container", "rm", match["proxy"]["id"])
            current, current_refs = protected_refs()
            items = inventory()
            require_recovery_anchors(items, current_refs)
            relay = items.get(match["relay"]["name"])
            require(current == pins and current_refs == refs and live_pair(items, current) == live
                    and relay == match["relay"] and retired(relay, refs)
                    and all(not attached(other, relay) for other in items.values() if other["id"] != relay["id"]),
                    "PAIR_PARTIALLY_RETIRED_REVIEW_REQUIRED")
            if before_delete is not None:
                before_delete()
            docker("container", "rm", relay["id"])
            items = inventory()
            require_recovery_anchors(items, current_refs)
            require(live_pair(items, current) == live
                    and all(c["id"] not in (relay["id"], match["proxy"]["id"]) for c in items.values()),
                    "POST_REMOVE_IDENTITY_FAILED")
            for image in sorted({relay["image"], match["proxy"]["image"]}):
                current, current_refs = protected_refs()
                items = inventory()
                require_recovery_anchors(items, current_refs)
                require(current == pins and current_refs == refs and live_pair(items, current) == live,
                        "GUARDS_CHANGED_AFTER_PAIR")
                if maybe_remove_image(image, items, refs, before_delete=before_delete):
                    result["removed_images"] += 1
            marker.unlink()
            sync_dir(STATE)
            result["removed_pairs"] += 1
        return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--approved-pair", action="append", nargs=5,
                        metavar=("SUFFIX", "RELAY_ID", "PROXY_ID", "RELAY_IMAGE", "PROXY_IMAGE"),
                        help="exact owner-approved pair identity; repeat for each pair")
    args = parser.parse_args()
    try:
        # Mutating entry goes through the H-01 wrapper, which validates the
        # exact active/archived image before and after the paired operation.
        require(not args.apply, "H01_WRAPPER_REQUIRED")
        print(json.dumps(run(apply=args.apply, approved_pairs=args.approved_pair), sort_keys=True))
        return 0
    except (Blocked, OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as exc:
        reason = str(exc) if isinstance(exc, Blocked) else "PAIR_GC_EXECUTION_FAILED"
        print(json.dumps({"status": "BLOCKED", "reason": reason}, sort_keys=True))
        return 2


if __name__ == "__main__":
    sys.exit(main())
