"""Passive release, Commander and disk projections. No switch, rollback or probe."""
from datetime import timedelta
import hashlib
import json
import os
from pathlib import Path
import re

from control_center.brc_snapshot import SnapshotRejected
from control_center.brc_source_check import CONFIRMED_PLAN, source_check
from control_center.diagnostic_data import EVIDENCE, INVALID, iso, read_fixed, source, timestamp, unique
from control_center.diagnostic_handoff import MAX_AGE, Marker
from control_center.infrastructure import hosts, STALE_AFTER

RELEASES = Path("/opt/hermes-agent-owner/releases")
UI = Path("/opt/hermes-control-center/releases")
PAIR = Path("/var/lib/hermes-h454-wss-sidecar")
AUDIT = Path("/var/lib/hermes-main-deploy/h297-audit.json")
RESTORE_AUDIT = EVIDENCE.with_name("restore-audit.json")
PAIR_TTL = 180
RESTORE_TTL = 24 * 60 * 60
RESERVE = 5 * 1024**3


def commander(path, now, revision=CONFIRMED_PLAN):
    try:
        report = source_check(path, now=now, include_presence=True, revision=revision)
        p = report["presence"]
        observed = now - timedelta(seconds=report["snapshot_age_seconds"])
        ttl = report["snapshot_age_seconds"] + p["valid_for_ms"] / 1000
        result = source(now, iso(observed), ttl, status=p["state"], plan=p["plan"],
                        origin=report["source"])
        if result["freshness"] == "fresh" and p["plan"]:
            result.update(required=p["required"], required_online=p["required_online"],
                          planned=p["planned"], online=p["online"], total=p["total"],
                          lost=[row["name"] for row in p["lost"]],
                          missing=p["missing"], unexpected=p["unexpected"])
        return result
    except SnapshotRejected as exc:
        result = source(now)
        if str(exc) == "snapshot_stale_or_future":
            result["freshness"] = "stale"
        return result
    except INVALID:
        return source(now)


def disk(directory, now):
    try:
        info = next(item for item in hosts(directory, now)["hosts"] if item["host"] == "hermes")
        metrics = info["metrics"]
        total = metrics["disk_total_bytes"]
        free = total - metrics["disk_used_bytes"]
        result = source(now, info["observed_at"], STALE_AFTER.total_seconds(),
                        status="low" if free < RESERVE else "ok", reserve_bytes=RESERVE)
        result["free_bytes"] = free if result["freshness"] == "fresh" else None
        result["total_bytes"] = total if result["freshness"] == "fresh" else None
        return result
    except INVALID + (StopIteration,):
        return source(now, free_bytes=None, total_bytes=None, reserve_bytes=RESERVE)


def _sha(value, length=40):
    if type(value) is not str or not re.fullmatch("[a-f0-9]{%d}" % length, value):
        raise ValueError("revision")
    return value


def _receipt(releases, sha):
    # Match the strict size bound in h297_staged_window.
    raw = read_fixed(releases / ("main-" + sha) / ".deployment-receipt.txt", 4096 - 1,
                     private=False, immutable=True)
    fields = unique([line.split("=", 1) for line in raw.decode().splitlines()])
    if (fields["SHA"] != sha or fields["RESIDENT_ACTIVATED"] != "no"
            or fields["GC_MODE"] not in ("source", "owner_disabled_pinned")):
        raise ValueError("receipt")
    _sha(fields["ARCHIVE_SHA256"], 64)
    return fields


def _previous(fields, releases, ui):
    # Never follow a path supplied by a receipt. Reconstruct only fixed names.
    prior = Path(fields["PREVIOUS_UI"])
    backup = Path(fields["BACKUP"])
    old_sha = _sha(prior.name.removeprefix("main-"))
    prefix = r"\.backup-" + fields["SHA"][:12] + r"-\d{8}T\d{6}Z"
    if (old_sha == fields["SHA"] or prior != ui / ("main-" + old_sha)
            or backup.parent != releases or not re.fullmatch(prefix, backup.name)):
        return False
    for part in (prior, releases / prior.name, backup, backup / "scripts"):
        if part.is_symlink() or not part.is_dir() or part.resolve() != part:
            return False
    return _receipt(releases, old_sha)["GC_MODE"] == fields["GC_MODE"]


def _phase(root):
    # #297 status is evidence of progress only. A committed journal is not a
    # fresh observation of either running image or a recovery exercise.
    current, first = root / "h297-staged-window", root / "h297-observer"
    for folder in (root, current, first):
        if folder.is_symlink():
            raise ValueError("indirect journal")
    expected = {}
    if current.exists():
        folder = current
        decision = json.loads(read_fixed(folder / "decision", 8192), object_pairs_hook=unique)
        if decision["scope"] != "h297-created-pair-only":
            raise ValueError("decision")
        expected = dict(expected_brc=_sha(decision["source"]), expected_wss=_sha(decision["wss"], 64))
        runtime = decision["runtime"]
    elif first.exists():
        folder = first
        intent = json.loads(read_fixed(folder / "intent", 16384), object_pairs_hook=unique)
        runtime = intent["image"]
    else:
        return dict(phase="source_only" if root.is_dir() else "unknown")
    if not re.fullmatch("sha256:[0-9a-f]{64}", runtime):
        raise ValueError("image")
    terminals = [key for key in ("committed", "restored") if (folder / key).exists()]
    if not (folder / "prepared").exists():
        if terminals:
            raise ValueError("terminal without preparation")
        return dict(phase="staged", **expected)
    prepared = read_fixed(folder / "prepared", 16384)
    record = json.loads(prepared, object_pairs_hook=unique)
    if (record["image"] != runtime or not all(type(record[k]) is list and len(record[k]) == 2
                                              for k in ("old", "new"))):
        raise ValueError("checkpoint")
    if folder == current:
        bound = json.dumps(decision, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        if record["window"] != hashlib.sha256(bound).hexdigest():
            raise ValueError("decision drift")
    elif record != dict(intent, new=record["new"]):
        raise ValueError("intent drift")
    if not terminals:
        return dict(phase="prepared", **expected)
    if len(terminals) != 1 or read_fixed(folder / terminals[0], 16384) != prepared:
        raise ValueError("journal drift")
    return dict(phase=terminals[0], **expected)


def _version(value, size):
    return None if value is None else _sha(value, size)


def _versions(raw):
    return dict(brc=_version(raw.get("brc"), 40), wss=_version(raw.get("wss"), 64),
                expected_brc=_version(raw.get("expected_brc"), 40),
                expected_wss=_version(raw.get("expected_wss"), 64))


def _current(ui, sha):
    # A previous Ops Watch observation must never survive a UI switch.
    link = ui.parent / "current"
    target = ui / ("main-" + sha)
    before = link.lstat()
    if (not link.is_symlink() or link.readlink() != target or not target.is_dir()
            or target.resolve() != target or not os.path.samestat(before, link.lstat())
            or (os.name == "posix" and before.st_uid != os.geteuid())):
        raise ValueError("unconfirmed release")
    return before


def _read_pair(progress, audit, sha):
    proof = json.loads(read_fixed(audit, 4096), object_pairs_hook=unique)
    if (proof["schema"] != "h297-runtime-v1" or proof["phase"] != progress["phase"]
            or proof["source_sha"] != sha):
        raise ValueError("pair binding")
    versions = _versions(proof)
    if progress["phase"] == "committed" and any(
            progress[k] != versions[k] for k in ("expected_brc", "expected_wss") if k in progress):
        raise ValueError("pair plan")
    # A legacy restore_verified in a runtime observation never attests a restore.
    return dict(versions, source_sha=sha, observed_at=iso(timestamp(proof["observed_at"])))


def _read_restore(path, sha, previous_sha):
    proof = json.loads(read_fixed(path, 4096), object_pairs_hook=unique)
    if (proof["schema"] != "hermes-release-restore-v1" or proof["source_sha"] != sha
            or proof["previous_sha"] != previous_sha or type(proof["restore_verified"]) is not bool):
        raise ValueError("restore binding")
    return dict(source_sha=sha, previous_sha=previous_sha, observed_at=iso(timestamp(proof["observed_at"])),
                restore_verified=proof["restore_verified"])


def collect_release(now, *, marker: Marker | None, releases=RELEASES, ui=UI, root=PAIR, audit=AUDIT,
                    restore_audit=RESTORE_AUDIT):
    """Revalidate the immutable release and rollback on each panel snapshot."""
    result = dict(observed_at=iso(now), source_sha=None, previous_available=None)
    try:
        result["pair"] = dict(progress_at=iso(now), **_phase(root))
    except INVALID:
        pass
    try:
        if type(marker) is not Marker or not now - MAX_AGE < marker.observed <= now:
            raise ValueError("missing marker")
        sha = _sha(marker.sha)
        fields = _receipt(releases, sha)
        panel_sha = _sha(fields.get("UI_SHA", sha))
        current = _current(ui, panel_sha)
        try:
            previous = _previous(fields, releases, ui)
        except INVALID:
            previous = None
        bound = dict(source_sha=sha, previous_available=previous, marker_observed_at=iso(marker.observed))
        if previous:
            bound["previous_sha"] = Path(fields["PREVIOUS_UI"]).name.removeprefix("main-")
            try:
                bound["restore"] = _read_restore(restore_audit, sha, bound["previous_sha"])
            except INVALID:
                pass
        try:
            progress = result["pair"]
            bound["pair"] = dict(progress, **_read_pair(progress, audit, sha))
        except INVALID:
            pass
        # A switch during either read invalidates both proofs, not journal progress.
        if os.path.samestat(current, _current(ui, panel_sha)) and fields == _receipt(releases, sha):
            result.update(bound)
    except INVALID:
        pass
    return result


def _observation(raw, proof, sha, now, ttl):
    if not sha or proof["source_sha"] != sha:
        raise ValueError("release binding")
    check = source(now, proof["observed_at"], ttl)
    if timestamp(proof["observed_at"]) > timestamp(raw["observed_at"]):
        # Never let a future proof become valid as an old snapshot ages.
        check.update(freshness="future", expires_at=None)
    return check


def release(raw, now):
    empty = dict(source_sha=None, previous_available=None, phase="unknown",
                 restore_verified=None, restore_freshness="missing", restore_observed_at=None, restore_expires_at=None,
                 pair_freshness="missing", pair_observed_at=None, pair_expires_at=None, **_versions({}))
    try:
        result = source(now, raw["observed_at"], **empty)
        if raw.get("source_sha") is not None:
            seen = timestamp(raw["marker_observed_at"])
            if seen > timestamp(raw["observed_at"]):
                raise ValueError("marker after receipt")
            until = min(timestamp(result["expires_at"]), seen + MAX_AGE)
            result["expires_at"] = iso(until)
            if now >= until:
                result["freshness"] = "stale"
        if result["freshness"] == "fresh":
            sha = _sha(raw["source_sha"])
            previous = raw.get("previous_available")
            result.update(source_sha=sha, previous_available=previous if type(previous) is bool else None,
                          status="partial")
    except INVALID:
        result = source(now, **empty)
    try:
        if result["previous_available"] is True:
            proof = raw["restore"]
            previous = _sha(raw["previous_sha"])
            if (previous != result["source_sha"] and proof["previous_sha"] == previous
                    and type(proof["restore_verified"]) is bool):
                check = _observation(raw, proof, result["source_sha"], now, RESTORE_TTL)
                result.update(restore_freshness=check["freshness"], restore_observed_at=check["observed_at"],
                              restore_expires_at=check["expires_at"])
                if check["freshness"] == "fresh":
                    result["restore_verified"] = proof["restore_verified"]
    except INVALID:
        pass
    try:
        pair = raw["pair"]
        progress = source(now, pair.get("progress_at", pair.get("observed_at")))
        phase = pair["phase"]
        if phase not in ("source_only", "staged", "prepared", "committed", "restored"):
            return result
        if progress["freshness"] != "fresh":
            return result
        result["phase"] = phase
        result["progress_at"] = progress["observed_at"]
        result["progress_expires_at"] = progress["expires_at"]
        if phase in ("staged", "prepared"):
            result["status"] = "incomplete"
        check = _observation(raw, pair, result["source_sha"], now, PAIR_TTL)
        versions = _versions(pair)
        result.update(pair_freshness=check["freshness"], pair_observed_at=check["observed_at"],
                      pair_expires_at=check["expires_at"])
        if check["freshness"] != "fresh":
            return result
        result.update(versions)
        if phase in ("staged", "prepared"):
            return result
        if any(versions[key] and versions["expected_" + key]
               and versions[key] != versions["expected_" + key] for key in ("brc", "wss")):
            result["status"] = "mismatch"
        elif not all(versions.values()) or result["restore_verified"] is not True:
            result["status"] = "partial"
        else:
            result["status"] = "ok"
    except INVALID:
        pass
    return result
