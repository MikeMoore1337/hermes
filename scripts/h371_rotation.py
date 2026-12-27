"""One-shot H371 v2 rotation. Separate from unattended GC. Default is read-only."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import socket
import time

from scripts import h371_inventory_v2 as v2, h371_pair_upgrade as history
from scripts import h454_paired_rollback_gc as gc
from scripts.h01_docker_gc_safe import ARCHIVE_RECEIPT, protected_identity

ROOT = gc.PIN_ROOT
STATE = gc.STATE / "h371-v2"
OWNER = Path("/etc/hermes-agent/h371-v2-review.json")
REVIEW = "5b5da5996bbc76706da7730e13afb7a596e7f733c2631d69a06b283019f5bc22"
RUNTIME = "ea2663863e346af20777c714f1c7c55a0049a79a7f577f6baf2122737ebedec6"
MARKER = "capacity-1031-cutover.pending"
PIN = "sha256:6fb8d76d003f92ce07fa3a614f7c6f4afbf8beb6ae034738de9fbf10382434be"
ARCHIVE = "0f25b6ca6b777826936452af67a3825993b0adf9da899ef840ecba5a464bcd1e"
require = gc.require


def collect():
    """Keep the original pending and pins byte-for-byte, including their protections."""
    gc.private_dir(ROOT, mode=0o700)
    gc.private_dir(gc.APPROVAL_ROOT)
    path = ROOT / ("h371-reconciled-" + history.HISTORY + ".json")
    raw = history.private_record(path)
    require(history.digest(raw) == history.HISTORY, "HISTORY_DIGEST")
    record = json.loads(raw)
    require(record["markers"][MARKER]["classification"] == "retained_proxy", "1031_UNRESOLVED")
    pending = {p for folder in (ROOT, gc.APPROVAL_ROOT) for p in folder.iterdir()
               if p.name.endswith(".pending")}
    require(pending == {ROOT / MARKER}, "ROLLOUT_DRIFT")
    markers = {p.name: history.digest(history.private_record(p))
               for p in [*ROOT.parent.glob("hermes-h454-*-cutover.pending"), ROOT / MARKER]}
    legacy = {p.name: history.digest(history.private_record(p)) for p in ROOT.glob("*pins.json")}
    anchors = {}
    for folder, name in (("live-5f2af110", "relay"), ("live-5f2af110", "proxy"),
                         ("rearm-ff726178", "prepared"), ("rearm-ff726178", "committed")):
        directory = ROOT / ("h371-" + folder)
        gc.private_dir(directory)
        anchors[name] = re.findall("[0-9a-f]{64}", history.private_record(directory / name).decode())
    docs = (set(ROOT.glob("*.json")) | set(gc.APPROVAL_ROOT.glob("*.json")) |
            set(ROOT.glob("*/old-pins.json")) | set(ROOT.glob("*/*-pins.json"))) - {path}
    refs = set()
    for doc in docs:
        for value in gc.strings(gc.private_json(doc)):
            refs.update(re.findall(r"(?<![a-f0-9])([a-f0-9]{64})(?![a-f0-9])", value))
            if value.lstrip("/").startswith(history.NAMES):
                refs.add(value.lstrip("/"))
    items = gc.inventory()
    observed = v2.project(raw, items, anchors, refs, markers=markers, legacy=legacy)
    return observed, items, refs


def runtime_pin():
    # Bind the reviewed mount sources, namespace, network endpoints and limits
    # without reading env, credentials or mounted files.
    fields = ("Id", "Image", "State.Paused", "State.Running", "Mounts",
              "NetworkSettings.Networks", "HostConfig.NetworkMode", "HostConfig.ReadonlyRootfs",
              "HostConfig.Memory", "HostConfig.NanoCpus", "HostConfig.PidsLimit", "Config.User")
    fmt = "[" + ",".join("{{json ." + field + "}}" for field in fields) + "]"
    rows = [json.loads(line) for line in gc.docker(
        "container", "inspect", "--format", fmt, *history.NAMES).splitlines()]
    require(len(rows) == 2 and all(r[2] is False and r[3] is True for r in rows), "LIVE_STATE")
    for row in rows:
        row[4].sort(key=lambda m: m["Destination"])
    return v2.fingerprint(rows)


def probe():
    observed, items, _ = collect()
    issues = []
    for name, check in (
        ("LEGACY_PINS", lambda: gc.live_pair(items, gc.private_json(ROOT / "pins.json"))),
        ("H01", protected_identity),
        ("POLICY", lambda: require(gc.load_policy() == gc.EXPECTED_POLICY, "POLICY")),
        ("OWNER", lambda: gc.private_json(OWNER, mode=0o600)),
    ):
        try:
            check()
        except (ValueError, OSError):
            issues.append(name)
    return dict(snapshot=v2.fingerprint(observed), runtime=runtime_pin(),
                legacy_pending=True, checks_failed=issues)


def resources(*, initial=False):
    disk = os.statvfs("/")
    mem = {l.split(":")[0]: int(l.split()[1]) for l in Path("/proc/meminfo").read_text().splitlines()}
    free = disk.f_bavail * disk.f_frsize
    require(os.getloadavg()[0] <= 1.30 and mem["MemAvailable"] >= 1664 * 1024
            and mem["SwapTotal"] - mem["SwapFree"] <= 1024 * 1024, "RESOURCE_LIMIT")
    require(free >= 5120 * 1048576 and (not initial or free < 11046 * 1048576), "DISK_OUTSIDE_WINDOW")


def present(path):
    try:
        path.lstat()
        return True
    except FileNotFoundError:
        return False


def installed_release(release, directory):
    return bool(re.fullmatch("[0-9a-f]{40}", release) and
                directory == Path("/opt/hermes-agent-owner/releases/main-" + release))


def check_window(start):
    require(type(start) is int and start <= time.time() < start + 3600, "WINDOW_CLOSED")


SECOND_OWNER = OWNER.with_name("h371-v2-second-window.json")
FIRST_COMMIT = "49b4100af4ced4d3b5495e6b0c344497833445308d15e78b06143fb7f15cbb68"
SECOND_HEAD = "9ed286c6c878fab3263b64eec24b9c3fb50a16fcd7cf4fb7847a1049bccc0152"


def second_window(owner, index, group):
    if "separate_window" not in owner:
        return False
    require(index == 1 and owner["separate_window"] is True
            and owner.get("previous_commit") == FIRST_COMMIT
            and group["head"] == SECOND_HEAD and len(group["entries"]) == 7,
            "SECOND_WINDOW_SCOPE")
    return True


def authorize(owner, snapshot, group, index):
    start = owner["start"]
    check_window(start)
    release = Path("/var/lib/hermes-main-deploy/last-success.sha").read_text().strip()
    require(installed_release(release, Path(__file__).resolve().parents[1]), "WRONG_RELEASE")
    live = {prefix + "_" + field: (name if field == "name" else snapshot["items"][name][field])
            for prefix, name in zip(("relay", "sidecar"), history.NAMES)
            for field in ("name", "id", "image")}
    require(runtime_pin() == RUNTIME, "RUNTIME_DRIFT")
    expected = dict(scope="h371-v2-one-group", release=release, start=start,
                    generation=index + 1, review=REVIEW, parent=group["parent"], head=group["head"],
                    retained_proxy=history.FILES[ROOT / MARKER],
                    legacy_pins=history.FILES[ROOT / "pins.json"], live=live,
                    runtime=RUNTIME, network_tls_profile_verified=True, backup_reverified=True,
                    independent_review=True, authorize_retirement=True)
    if second_window(owner, index, group):
        expected["separate_window"] = True
    if index == 1:
        prior = owner.get("previous_commit")
        require(isinstance(prior, str) and gc.HEX.fullmatch(prior), "PREVIOUS_COMMIT_REQUIRED")
        expected["previous_commit"] = prior
    require(v2.encode(owner) == v2.encode(expected), "OWNER_SCOPE")
    return live


def commitment(owner, successor):
    return v2.encode(dict(prepared_sha256=v2.fingerprint(owner), successor=json.loads(successor)))


def verify_previous(owner, first_group, successor):
    # The second approval must independently pin the first commit. Rebuild the
    # entire first approval from the validated second one, including start.
    expected = dict(owner, generation=1, parent=first_group["parent"], head=first_group["head"])
    pin = expected.pop("previous_commit")
    prepared = history.private_record(STATE / ("resumed-1" if present(STATE / "resumed-1") else "prepared-1"))
    if expected.pop("separate_window", False):
        # The prior committed digest authenticates both original values.
        prior = json.loads(prepared)
        require(pin == FIRST_COMMIT and owner["start"] >= prior["start"] + 3600
                and history.private_record(OWNER) == prepared
                and history.digest(history.private_record(STATE / "prepared-1")) == PREPARED_SHA,
                "FIRST_WINDOW_DRIFT")
        expected.update(start=prior["start"], release=prior["release"])
    require(prepared == v2.encode(expected), "PREPARATION_DRIFT")
    committed = history.private_record(STATE / "committed-1")
    require(history.digest(committed) == pin and committed == commitment(expected, successor),
            "CHAIN_DRIFT")


def proposal(snapshot, report, index):
    chain = (v2.prepare(snapshot),)
    hashes = set()
    observed = snapshot
    for group in report["groups"][:index + 1]:
        proofs = {key: entry["proof"] for key, entry in group["entries"].items()}
        hashes.update(v2.fingerprint(p) for p in proofs.values())
        successor = v2.rotate(snapshot, chain, observed, proofs, reviewed=frozenset(hashes),
                              head=group["parent"])
        chain += (successor,)
        observed = dict(snapshot, items=json.loads(successor)["inventory"])
        v2.verify(snapshot, chain, observed, reviewed=frozenset(hashes), head=group["head"])
    return chain


def same_container(current, planned):
    # Docker can permute Mounts. Only normalize complete bind-only rows.
    if current == planned:
        return True
    for row in (current, planned):
        targets = row.get("mount_targets")
        if (not isinstance(targets, list) or not targets
                or not all(isinstance(t, str) and t.startswith("/") for t in targets)
                or len(set(targets)) != len(targets)
                or row.get("mounts") != ["bind"] * len(targets)):
            return False
    return (dict(current, mount_targets=sorted(current["mount_targets"]))
            == dict(planned, mount_targets=sorted(planned["mount_targets"])))


FENCE_SHA = "ec00e8d55e72ea9d5b20bf8cbc459be0e9d0dabfed26fe1dbff927bf37783643"

PREPARED_SHA = "1dd5d86248930ff9af1783ad551c6ebe94623f41be7f878a5351b6fd9672c108"

def checkpoint(rows, entries, marker, original):
    """Only the independently observed complete first pair is recoverable."""
    require(history.digest(marker) == FENCE_SHA
            and history.digest(original) == PREPARED_SHA,
            "CHECKPOINT_DRIFT")
    suffix, relay, proxy, image, _ = json.loads(marker)["identity"]
    entry = entries[suffix]
    removed = entry["containers"]
    require(len(entries) == 9 and len(removed) == 2 and set(removed.values()) == {relay, proxy}
            and image == "sha256:" + entry["relay_image"]
            and all(rows[n]["id"] == cid for n, cid in removed.items()), "CHECKPOINT_PAIR")
    images = gc.docker("image", "ls", "--all", "--quiet", "--no-trunc").splitlines()
    require(images and all(gc.IMAGE.fullmatch(i) for i in images) and image not in images,
            "CHECKPOINT_IMAGE")
    return {n: row for n, row in rows.items() if n not in removed}, suffix


def execute(index, *, apply=False, resume=False):
    require(index in (0, 1), "GROUP")
    require(present(gc.STATE) and present(STATE), "V2_STATE_REQUIRED")
    gc.private_dir(gc.STATE, mode=0o700)
    gc.private_dir(STATE, mode=0o700)
    separate = index == 1 and present(SECOND_OWNER)
    approval = SECOND_OWNER if separate else OWNER
    require(present(approval), "OWNER_REVIEW_REQUIRED")
    require(present(STATE / "snapshot.json") and present(STATE / "review.json"), "INPUT_REQUIRED")
    snapshot = gc.private_json(STATE / "snapshot.json", mode=0o600, expected_sha256=v2.SNAPSHOT)
    report = gc.private_json(STATE / "review.json", mode=0o600, expected_sha256=REVIEW)
    chain = proposal(snapshot, report, index)
    group = report["groups"][index]
    owner = gc.private_json(approval, mode=0o600)
    require(second_window(owner, index, group) == separate, "WINDOW_SOURCE")
    live = authorize(owner, snapshot, group, index)
    rows = json.loads(chain[-2])["inventory"]
    journal = history.PairJournal(STATE, REVIEW)
    marker = gc.STATE / "pending.json"
    preparation = "prepared-" + str(index + 1)
    completed = None
    if resume:
        require(index == 0 and not present(STATE / "resumed-1")
                and not present(STATE / "prepared-2"), "INVALID_RESUME")
        original = history.private_record(STATE / "prepared-1")
        prior = history.private_record(marker)
        rows, completed = checkpoint(rows, group["entries"], prior, original)
        preparation = "resumed-1"
    else:
        require(not present(marker) and not present(STATE / preparation), "INTERRUPTED")
    def journal_guard():
        require(present(STATE / "committed-1") == (index == 1)
                and not present(STATE / "committed-2"), "GENERATION_DRIFT")
        if index == 1:
            verify_previous(owner, report["groups"][0], chain[1])
        if resume:
            require(history.private_record(marker) == prior and
                    history.private_record(STATE / "prepared-1") == original, "CHECKPOINT_DRIFT")
        if fence is not None:
            require(history.private_record(STATE / preparation) == v2.encode(owner),
                    "PREPARATION_DRIFT")
        check_window(owner["start"])

    fence = None
    journal_guard()

    def guard():
        require(gc.private_json(ARCHIVE_RECEIPT, mode=0o600).get("sha256") == ARCHIVE,
                "H01_ARCHIVE_DRIFT")
        if fence is not None:
            require(history.private_record(marker) == fence, "FENCE_DRIFT")
        elif not resume:
            require(not present(marker), "INTERRUPTED")
        resources()
        require(gc.load_policy() == gc.EXPECTED_POLICY and
                v2.encode(gc.private_json(approval, mode=0o600)) == v2.encode(owner), "POLICY_DRIFT")
        authorize(owner, snapshot, group, index)
        actual, items, refs = collect()
        require(v2.encode(actual) == v2.encode(dict(snapshot, items=rows)), "HOST_DRIFT")
        gc.live_pair(items, live)
        journal_guard()
        return items, refs

    resources(initial=True)
    require(gc.private_json(ARCHIVE_RECEIPT, mode=0o600).get("sha256") == ARCHIVE,
            "H01_ARCHIVE_DRIFT")
    require(protected_identity() == ("ARCHIVED_VERIFIED", PIN), "H01_NOT_ARCHIVED")
    items, refs = guard()
    candidates, _ = gc.plan(items, live, refs, datetime.now(timezone.utc))
    selected = [p for p in candidates if p["suffix"] in group["entries"] and p["suffix"] != completed]
    require(len(selected) + int(resume) == len(group["entries"]), "INELIGIBLE")
    for pair in selected:
        entry = group["entries"][pair["suffix"]]
        require(entry["containers"] == {pair[k]["name"]: pair[k]["id"] for k in ("relay", "proxy")}
                and pair["relay"]["image"] == "sha256:" + entry["relay_image"]
                and entry["relay_image"] not in refs, "IDENTITY_DRIFT")
        others = {n: c for n, c in items.items() if n != pair["relay"]["name"]}
        require(gc.removable_image(pair["relay"]["image"], others, refs), "IMAGE_PROTECTED")
    if apply:
        # Keep the shared GC interruption fence until the entire generation is durable.
        guard()
        if not resume:
            require(gc.pending(selected[0]) == marker, "JOURNAL_PATH")
        fence = history.private_record(marker)
        journal._append(preparation, v2.encode(owner))
        for pair in selected:
            for role in ("proxy", "relay"):
                items, refs = guard()
                c = pair[role]
                require(same_container(items[c["name"]], c) and gc.retired(c, refs)
                        and not any(gc.attached(other, c) for other in items.values()
                                    if other["id"] != c["id"]), "DEPENDENCY_DRIFT")
                check_window(owner["start"])
                gc.docker("container", "rm", c["id"])
                del rows[c["name"]]
            items, refs = guard()
            image = pair["relay"]["image"]
            require(gc.removable_image(image, items, refs), "IMAGE_RETAINED")
            journal_guard()
            gc.docker("image", "rm", "--no-prune", image, timeout=40)
        guard()
        require(rows == json.loads(chain[-1])["inventory"], "POSTCONDITION")
        receipt = commitment(owner, chain[-1])
        journal_guard()
        journal._append("committed-" + str(index + 1), receipt)
        require(history.private_record(STATE / ("committed-" + str(index + 1))) == receipt,
                "COMMIT_READBACK")
        require(history.private_record(marker) == fence, "FENCE_DRIFT")
        marker.unlink()
        gc.sync_dir(gc.STATE)
    return dict(applied=apply, count=len(selected), head=group["head"],
                commit_sha256=history.digest(commitment(owner, chain[-1])))


def run(index=0, *, apply=False, resume=False):
    require(os.geteuid() == 0 and socket.gethostname() == gc.HOST, "HOST_OR_PRIVILEGE")
    with gc.locked(apply=apply):
        if resume:
            return execute(index, apply=apply, resume=True)
        return execute(index, apply=apply)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--group", type=int, choices=(1, 2), required=True)
    parser.add_argument("--apply", action="store_true")
    parser.add_argument("--resume", action="store_true")
    args = parser.parse_args()
    try:
        print(json.dumps(run(args.group - 1, apply=args.apply, resume=args.resume)))
    except (ValueError, KeyError, TypeError, OSError) as exc:
        print(json.dumps(dict(blocked=str(exc) if isinstance(exc, gc.Blocked) else "PRECHECK_FAILED")))
        raise SystemExit(2)
