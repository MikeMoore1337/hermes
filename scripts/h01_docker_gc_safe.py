"""H-01 #33: preserve the exact bounded agent image during Docker garbage collection.

Replacement for the existing VPS docker-gc job. The default is read-only.
Scheduled apply uses a single-use approval for a specific batch and window.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import stat
import subprocess
import time

from scripts.h01_ops_agent_service import CONFIG, H01Denied, IMAGE_PATTERN, safe_image
from scripts import h33_wss_release as release
from scripts.h33_wss_transaction import Hold
from scripts import h454_paired_rollback_gc as paired

TARGET_HOST = "vps1777112993"
ARCHIVE_RECEIPT = Path("/etc/hermes-agent/h01-gc-archive.json")
ARCHIVE_ROOT = Path("/root")
DEPLOY_LOCK = Path("/run/lock/hermes-main-deploy.lock")
SCHEDULED_APPROVAL = Path("/etc/hermes-agent/h454-rollback-gc-batch.json")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
IMAGE_ID = re.compile(r"sha256:[a-f0-9]{64}\Z")
RELEASE_SHA = re.compile(r"[a-f0-9]{40}\Z")


class GCBlocked(ValueError):
    """Sanitized, non-secret operational refusal."""


def private_parent(path: Path, uid: int, *, archive: bool = False) -> None:
    parent = path.parent
    info = parent.lstat()
    mode = stat.S_IMODE(info.st_mode)
    if (parent.resolve(strict=True) != parent or not stat.S_ISDIR(info.st_mode)
            or info.st_uid != uid or mode & 0o022 or (archive and mode != 0o700)):
        raise GCBlocked("h01_archive_private_directory_required")


def read_private(path: Path, uid: int, limit: int, *, digest: bool = False):
    private_parent(path, uid, archive=digest)
    if path.resolve(strict=True) != path:
        raise GCBlocked("h01_archive_symlink_refused")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        modes = (0o400, 0o600) if digest else (0o600,)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != uid
                or stat.S_IMODE(before.st_mode) not in modes or before.st_nlink != 1
                or not 0 < before.st_size <= limit):
            raise GCBlocked("h01_archive_private_file_required")
        if digest:
            sha = hashlib.sha256()
            deadline = time.monotonic() + 60
            while chunk := stream.read(1024 * 1024):
                if time.monotonic() > deadline:
                    raise GCBlocked("h01_archive_hash_timeout")
                sha.update(chunk)
            value = sha.hexdigest()
        else:
            value = stream.read(limit + 1)
            if len(value) > limit:
                raise GCBlocked("h01_archive_receipt_too_large")
        def fingerprint(info):
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                    info.st_ctime_ns, info.st_nlink)
        if (fingerprint(before) != fingerprint(os.fstat(stream.fileno()))
                or fingerprint(before) != fingerprint(path.lstat())):
            raise GCBlocked("h01_archive_changed_during_verification")
        return value


def checked_output(args: list[str]) -> str:
    result = subprocess.run(args, capture_output=True, timeout=8, check=False, text=True)
    if result.returncode:
        raise GCBlocked("h01_archive_runtime_inventory_failed")
    return result.stdout.strip()


def verify_archived_pin(*, receipt: Path = ARCHIVE_RECEIPT, pin: Path = CONFIG,
                        root: Path = ARCHIVE_ROOT, uid: int = 0) -> str:
    """Explicit local archive opt-in; hash must match the owner's verified restore receipt.

    This cannot admit or start H-01. It only permits the existing GC policy
    when the exact pinned image is absent, its private archive is intact,
    and the H-01 service is not executing.
    """
    if not receipt.exists() and not receipt.is_symlink():
        raise GCBlocked("h01_image_pin_not_verified")
    try:
        match = IMAGE_PATTERN.fullmatch(read_private(pin, uid, 4096).decode("ascii").strip())
        record = json.loads(read_private(receipt, uid, 4096))
        if (match is None or not isinstance(record, dict)
                or set(record) != {"schema", "image_id", "archive_path", "sha256"}
                or type(record["schema"]) is not int or record["schema"] != 1
                or record["image_id"] != match[1]
                or not isinstance(record["archive_path"], str)
                or not isinstance(record["sha256"], str)
                or not DIGEST.fullmatch(record["sha256"])):
            raise GCBlocked("h01_archive_receipt_invalid")
        image = match[1]
        archive = Path(record["archive_path"])
        if (not archive.is_absolute() or not archive.is_relative_to(root)
                or archive.suffixes[-2:] != [".tar", ".zst"]
                or archive.resolve(strict=True) != archive):
            raise GCBlocked("h01_archive_path_refused")
        images = checked_output(["docker", "image", "ls", "--all", "--no-trunc", "--quiet"]).splitlines()
        if any(not IMAGE_ID.fullmatch(item) for item in images):
            raise GCBlocked("h01_archive_runtime_inventory_invalid")
        if image in images:
            # An installed image with wrong provenance is not an archived image.
            raise GCBlocked("h01_archive_image_still_present")
        if checked_output(["systemctl", "show", "hermes-h01-ops-agent.service",
                           "-p", "ActiveState", "--value"]) not in ("inactive", "failed"):
            raise GCBlocked("h01_archive_service_not_idle")
        if read_private(archive, uid, 8 * 1024**3, digest=True) != record["sha256"]:
            raise GCBlocked("h01_archive_hash_mismatch")
        # A restore or repin during hashing must not be mistaken for an archive.
        if (read_private(pin, uid, 4096).decode("ascii").strip() != match[0]
                or json.loads(read_private(receipt, uid, 4096)) != record):
            raise GCBlocked("h01_archive_receipt_changed")
        images_after = checked_output(["docker", "image", "ls", "--all", "--no-trunc", "--quiet"]).splitlines()
        if image in images_after or any(not IMAGE_ID.fullmatch(item) for item in images_after):
            raise GCBlocked("h01_archive_runtime_inventory_changed")
        return image
    except (OSError, UnicodeError, ValueError, subprocess.SubprocessError) as exc:
        if isinstance(exc, GCBlocked):
            raise
        raise GCBlocked("h01_archive_verification_failed") from None


def protected_identity() -> tuple[str, str]:
    try:
        return "VERIFIED", safe_image()
    except H01Denied as exc:
        if str(exc) != "patched_image_not_verified":
            raise GCBlocked("h01_image_pin_not_verified") from None
        return "ARCHIVED_VERIFIED", verify_archived_pin()
    except (OSError, ValueError):
        raise GCBlocked("h01_image_pin_not_verified") from None


def require_target_host() -> None:
    if os.geteuid() != 0 or socket.gethostname() != TARGET_HOST:
        raise GCBlocked("wrong_host_or_privilege")


def run_gc(*, apply: bool = False, approved_pairs=None, before_delete=None) -> dict[str, object]:
    require_target_host()
    try:
        # This must precede both legacy and paired GC, even when the pinned
        # H-01 image has subsequently been restored.
        paired.require_no_host_cutover_pending()
    except paired.Blocked as exc:
        raise GCBlocked("paired_gc_" + str(exc).lower()) from None
    before = protected_identity()
    try:
        policy = paired.load_policy()
        if policy is not None:
            options = {}
            if approved_pairs is not None:
                options["approved_pairs"] = approved_pairs
            if before_delete is not None:
                options["before_delete"] = before_delete
            report = paired.run(apply=apply, **options)
            if not apply:
                return {"status": "DRY_RUN", "pin": before[0], "mutated": False,
                        "paired_gc": report}
        else:
            if approved_pairs is not None:
                raise GCBlocked("paired_policy_required_for_approval")
            # An active alternate WSS pin root must never fall back to the
            # legacy broad GC path if the paired retention policy is absent.
            if paired.active_pins_path() is not None:
                raise GCBlocked("paired_policy_required_for_active_pins")
            report = None
            if not apply:
                return {"status": "DRY_RUN", "pin": before[0], "mutated": False}
            # The legacy jobs include broad pruning and cannot honor the
            # owner's exact per-pair deletion approval.
            raise GCBlocked("paired_policy_required_for_apply")
    except GCBlocked:
        raise
    except paired.Blocked as exc:
        raise GCBlocked("paired_gc_" + str(exc).lower()) from None
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError):
        raise GCBlocked("paired_gc_failed") from None

    try:
        after = protected_identity()
    except (H01Denied, OSError, ValueError):
        raise GCBlocked("h01_image_missing_after_gc") from None
    if after != before:
        raise GCBlocked("h01_image_changed_after_gc")
    result = {"status": "GC_PASS", "pin": before[0], "mutated": True}
    if report is not None:
        result["paired_gc"] = report
    return result


@contextmanager
def locked_deploy_for_schedule():
    fd = os.open(DEPLOY_LOCK, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        def verify_lock():
            info, named = os.fstat(fd), DEPLOY_LOCK.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600
                    or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
                raise GCBlocked("scheduled_deploy_lock_changed")
        verify_lock()
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        verify_lock()
        yield verify_lock
    finally:
        os.close(fd)


def read_scheduled_approval():
    try:
        SCHEDULED_APPROVAL.lstat()
    except FileNotFoundError:
        return None
    approval = paired.private_json(SCHEDULED_APPROVAL, mode=0o600)
    if (type(approval) is not dict
            or set(approval) != {"schema", "release_sha", "not_before", "expires", "approved_pairs"}
            or type(approval["schema"]) is not int or approval["schema"] != 1
            or not isinstance(approval["release_sha"], str)
            or RELEASE_SHA.fullmatch(approval["release_sha"]) is None
            or type(approval["not_before"]) is not int or type(approval["expires"]) is not int
            or not 0 < approval["not_before"] < approval["expires"]):
        raise GCBlocked("scheduled_approval_invalid")
    approval["approved_pairs"] = sorted(paired.approval_identities(approval["approved_pairs"]))
    return approval


def scheduled_claim(approval):
    encoded = json.dumps(approval, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return paired.STATE / ("scheduled-" + hashlib.sha256(encoded.encode("ascii")).hexdigest() + ".attempted")


def claim_schedule(path):
    path.parent.mkdir(mode=0o700, exist_ok=True)
    paired.private_dir(path.parent, mode=0o700)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(b"attempted\n")
        stream.flush()
        os.fsync(stream.fileno())
    paired.sync_dir(path.parent)


def run_scheduled_gc() -> dict[str, object]:
    require_target_host()
    try:
        # Established order: main deploy lock, then the paired GC upgrade/pins locks.
        with locked_deploy_for_schedule() as verify_lock:
            approval = read_scheduled_approval()
            reason = "absent"
            if approval is not None:
                claim = scheduled_claim(approval)
                try:
                    claim.lstat()
                except FileNotFoundError:
                    now = time.time()
                    reason = ("not_yet_valid" if now < approval["not_before"] else
                              "expired" if now >= approval["expires"] else None)
                else:
                    reason = "already_attempted"
            if reason is not None:
                preview = run_gc()
                if "paired_gc" not in preview:
                    raise GCBlocked("scheduled_paired_policy_required")
                return {**preview, "schedule_approval": reason}

            release.verify(approval["release_sha"])
            claimed = False

            def authorize_delete():
                nonlocal claimed
                verify_lock()
                if read_scheduled_approval() != approval:
                    raise GCBlocked("scheduled_approval_changed")
                if not approval["not_before"] <= time.time() < approval["expires"]:
                    raise GCBlocked("scheduled_approval_outside_window")
                if not claimed:
                    claim_schedule(claim)
                    claimed = True

            result = run_gc(apply=True, approved_pairs=approval["approved_pairs"],
                            before_delete=authorize_delete)
            release.verify(approval["release_sha"])
            return {**result, "schedule_approval": "attempted"}
    except GCBlocked:
        raise
    except (paired.Blocked, Hold, OSError, TypeError, ValueError, subprocess.SubprocessError):
        raise GCBlocked("scheduled_approval_or_lock_unavailable") from None


def main() -> int:
    parser = argparse.ArgumentParser(description="Owner-gated H-01-safe Docker GC")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--dry-run", action="store_true")
    group.add_argument("--apply", action="store_true")
    group.add_argument("--scheduled", action="store_true")
    parser.add_argument("--approved-pair", action="append", nargs=5,
                        metavar=("SUFFIX", "RELAY_ID", "PROXY_ID", "RELAY_IMAGE", "PROXY_IMAGE"),
                        help="exact owner-approved pair identity; repeat for each pair")
    args = parser.parse_args()
    try:
        if args.scheduled and args.approved_pair is not None:
            raise GCBlocked("scheduled_cli_approval_refused")
        result = run_scheduled_gc() if args.scheduled else run_gc(apply=args.apply, approved_pairs=args.approved_pair)
    except GCBlocked as exc:
        print(json.dumps({"status": "BLOCKED", "reason": str(exc)}, sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
