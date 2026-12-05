"""Guarded marker file primitives; this module has no CLI or host admission.

The caller must establish exclusive maintenance, validate all host/container
identities, install both guards, and verify independent backups. These helpers
alone do not authorize a production marker change or release either guard.
"""
from __future__ import annotations

import hashlib
import os
import re
import stat

from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold

HOST_GUARD = "hermes-h454-h33-resolution-cutover.pending"
PIN_GUARD = "prepare.pending"
_NAME = re.compile(r"hermes-h454-[a-z0-9][a-z0-9-]{0,90}-cutover\.pending\Z")


def _directory(fd: int, *, private: bool) -> os.stat_result:
    info = os.fstat(fd)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or info.st_mode & 0o022 or (private and stat.S_IMODE(info.st_mode) != 0o700)):
        raise Hold("MARKER_DIRECTORY_UNSAFE")
    return info


def _guards(host: int, pins: int, value: bytes) -> None:
    if type(value) is not bytes or not value:
        raise Hold("MARKER_GUARD_INVALID")
    if (files.read(host, HOST_GUARD, mode=0o600) != value
            or files.read(pins, PIN_GUARD, mode=0o600) != value):
        raise Hold("MARKER_GUARD_DRIFT")


def _read(directory: int, name: str, expected_digest: str, expected: tuple[int, int, int, int]) -> os.stat_result | None:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK,
                     dir_fd=directory)
    except FileNotFoundError:
        return None
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink not in (1, 2)
                or not 0 < before.st_size <= 4096):
            raise Hold("MARKER_FILE_UNSAFE")
        data = bytearray()
        while len(data) <= 4096:
            block = os.read(fd, 4097 - len(data))
            if not block:
                break
            data.extend(block)
        after = os.fstat(fd)
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                    info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)
        if (len(data) != before.st_size or identity(before) != identity(after)
                or identity(after) != identity(named)
                or hashlib.sha256(data).hexdigest() != expected_digest
                or (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns) != expected):
            raise Hold("MARKER_FILE_DRIFT")
        return before
    finally:
        os.close(fd)


def move_marker(host: int, archive: int, pins: int, name: str, digest: str,
                guard: bytes, expected: tuple[int, int, int, int], *, to_archive: bool) -> None:
    """Move one exact marker using a resumable hard-link/unlink pair.

    Both guards must remain present, and callers must hold all established locks
    and independently exclude non-cooperating operators. A caller must explicitly
    inspect an interrupted operation before invoking this function again.
    """
    if (not isinstance(name, str) or not _NAME.fullmatch(name) or name == HOST_GUARD
            or not isinstance(digest, str) or re.fullmatch(r"[a-f0-9]{64}", digest) is None
            or type(to_archive) is not bool or type(expected) is not tuple or len(expected) != 4
            or any(type(v) is not int or v < 0 for v in expected)):
        raise Hold("MARKER_ARGUMENT_INVALID")
    h = _directory(host, private=False)
    a = _directory(archive, private=True)
    p = _directory(pins, private=True)
    if (h.st_dev != a.st_dev or len({(h.st_dev, h.st_ino), (a.st_dev, a.st_ino),
                                     (p.st_dev, p.st_ino)}) != 3):
        raise Hold("MARKER_FILESYSTEM_INVALID")
    _guards(host, pins, guard)
    origin, target = (host, archive) if to_archive else (archive, host)
    before = _read(origin, name, digest, expected)
    existing = _read(target, name, digest, expected)
    if before is None and existing is None:
        raise Hold("MARKER_MISSING")
    if before is None:
        if existing.st_nlink != 1:
            raise Hold("MARKER_LINK_UNSAFE")
        return
    if existing is None:
        if before.st_nlink != 1:
            raise Hold("MARKER_LINK_UNSAFE")
        _guards(host, pins, guard)
        os.link(name, name, src_dir_fd=origin, dst_dir_fd=target, follow_symlinks=False)
        os.fsync(target)
        before = _read(origin, name, digest, expected)
        existing = _read(target, name, digest, expected)
    if (before is None or existing is None or before.st_nlink != 2 or existing.st_nlink != 2
            or (before.st_dev, before.st_ino) != (existing.st_dev, existing.st_ino)):
        raise Hold("MARKER_COLLISION")
    _guards(host, pins, guard)
    current = _read(origin, name, digest, expected)
    saved = _read(target, name, digest, expected)
    if (current is None or saved is None or (current.st_dev, current.st_ino) !=
            (saved.st_dev, saved.st_ino) or current.st_nlink != 2 or saved.st_nlink != 2):
        raise Hold("MARKER_FILE_DRIFT")
    os.unlink(name, dir_fd=origin)
    os.fsync(origin)
    final = _read(target, name, digest, expected)
    if final is None or final.st_nlink != 1 or (final.st_dev, final.st_ino) != (saved.st_dev, saved.st_ino):
        raise Hold("MARKER_FINAL_DRIFT")
