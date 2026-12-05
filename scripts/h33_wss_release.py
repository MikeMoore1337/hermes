"""Validate the approved installed release before H-33 operator actions."""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import re
import stat
import sys

from scripts.h33_wss_transaction import Hold

ROOT = Path("/opt/hermes-agent-owner")
STATE = Path("/var/lib/hermes-main-deploy/last-success.sha")
REQUIRED = (
    "scripts/h33_wss_operator.py", "scripts/h33_wss_host.py", "scripts/h33_wss_transaction.py",
    "scripts/h33_wss_files.py", "scripts/h33_wss_journal.py", "scripts/h33_wss_release.py",
    "scripts/h454_wss_relay_reconcile.py", "scripts/h454_paired_rollback_gc.py",
    "scripts/h454_wss_personal_status_patch.py", "scripts/h454_wss_capacity_patch.py",
    "scripts/h454_stage1_pair_cutover.py", "scripts/h454_wss_native_status_sidecar_cutover.py",
    "scripts/h15_brc_transactional_upgrade.py", "scripts/h01_docker_gc_safe.py",
)


def _read(path: Path, *, maximum: int = 2_000_000) -> bytes:
    if not path.is_absolute() or os.path.realpath(path) != str(path):
        raise Hold("RELEASE_PATH_UNSAFE")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                or before.st_nlink != 1 or before.st_mode & 0o022 or not 0 < before.st_size <= maximum):
            raise Hold("RELEASE_FILE_UNSAFE")
        blocks = bytearray()
        while len(blocks) <= maximum:
            block = os.read(fd, min(65536, maximum + 1 - len(blocks)))
            if not block:
                break
            blocks.extend(block)
        after = os.fstat(fd)
        named = path.lstat()
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                    info.st_ctime_ns, info.st_uid, info.st_gid, info.st_nlink, info.st_mode)
        if len(blocks) != before.st_size or identity(before) != identity(after) or identity(after) != identity(named):
            raise Hold("RELEASE_FILE_DRIFT")
        return bytes(blocks)
    finally:
        os.close(fd)


def _directory(path: Path) -> None:
    if not path.is_absolute() or os.path.realpath(path) != str(path):
        raise Hold("RELEASE_PATH_UNSAFE")
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or info.st_mode & 0o022):
        raise Hold("RELEASE_DIRECTORY_UNSAFE")


def verify(approved_sha: str, *, root: Path = ROOT, state: Path = STATE,
           include_loaded: bool = True) -> None:
    """Check receipt and exact current/snapshot source bytes under deploy lock.

    This verifies installed files; it cannot establish that the operator was
    granted approval or that GitHub CI passed. Those remain external gates.
    """
    if not isinstance(approved_sha, str) or re.fullmatch(r"[a-f0-9]{40}", approved_sha) is None:
        raise Hold("RELEASE_SHA_INVALID")
    _directory(root)
    snapshot = root / "releases" / ("main-" + approved_sha)
    _directory(root / "releases")
    _directory(snapshot)
    before = _read(state, maximum=128)
    if before != (approved_sha + "\n").encode("ascii"):
        raise Hold("INSTALLED_RELEASE_CHANGED")
    receipt = _read(snapshot / ".deployment-receipt.txt", maximum=8192)
    fields = [line for line in receipt.splitlines() if line.startswith(b"SHA=")]
    if fields != [("SHA=" + approved_sha).encode("ascii")]:
        raise Hold("DEPLOYMENT_RECEIPT_INVALID")
    paths = set(REQUIRED)
    if include_loaded:
        for module in list(sys.modules.values()):
            name = getattr(module, "__file__", None)
            if not isinstance(name, str):
                continue
            path = Path(name)
            if path.is_absolute() and path.is_relative_to(root):
                relative = path.relative_to(root)
                if relative.suffix != ".py":
                    raise Hold("RELEASE_MODULE_UNSAFE")
                paths.add(relative.as_posix())
    for relative in sorted(paths):
        current, archived = root / relative, snapshot / relative
        if hashlib.sha256(_read(current)).digest() != hashlib.sha256(_read(archived)).digest():
            raise Hold("RELEASE_SOURCE_DRIFT")
    if _read(state, maximum=128) != before:
        raise Hold("INSTALLED_RELEASE_CHANGED")
