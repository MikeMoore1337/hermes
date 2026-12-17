"""Narrow durable file primitives for the H-33 recovery evidence directory."""
from __future__ import annotations

import os
import re
import stat
import json
from dataclasses import asdict

from scripts.h33_wss_transaction import Baseline, Hold, Record

_NAME = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}\Z")


def _name(value: str) -> None:
    if not isinstance(value, str) or not _NAME.fullmatch(value) or value in (".", ".."):
        raise Hold("UNSAFE_FILE_NAME")


def listdir(directory: int) -> list[str]:
    """List through a fresh file description, even after the caller forks."""
    before = os.fstat(directory)
    if not stat.S_ISDIR(before.st_mode):
        raise Hold("DIRECTORY_UNSAFE")
    fd = os.open(".", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=directory)
    try:
        opened = os.fstat(fd)
        identity = lambda info: (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)
        if identity(opened) != identity(before):
            raise Hold("DIRECTORY_CHANGED")
        names = os.listdir(fd)
        if identity(os.fstat(fd)) != identity(before) or identity(os.fstat(directory)) != identity(before):
            raise Hold("DIRECTORY_CHANGED")
        return names
    finally:
        os.close(fd)


def read(directory: int, name: str, *, mode: int, maximum: int = 262144) -> bytes:
    """Read one root-owned, singly linked regular file with drift checks."""
    _name(name)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=directory)
    try:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                or before.st_nlink != 1 or stat.S_IMODE(before.st_mode) != mode
                or not 0 < before.st_size <= maximum):
            raise Hold("UNSAFE_FILE")
        chunks = bytearray()
        while len(chunks) <= maximum:
            block = os.read(fd, min(65536, maximum + 1 - len(chunks)))
            if not block:
                break
            chunks.extend(block)
        after = os.fstat(fd)
        named = os.stat(name, dir_fd=directory, follow_symlinks=False)
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                    info.st_ctime_ns, info.st_uid, info.st_gid, info.st_nlink, info.st_mode)
        if len(chunks) != before.st_size or identity(before) != identity(after) or identity(after) != identity(named):
            raise Hold("FILE_CHANGED")
        return bytes(chunks)
    finally:
        os.close(fd)


def create(directory: int, name: str, value: bytes, *, mode: int = 0o600) -> None:
    """Create exactly one new file, persist bytes and its parent directory."""
    _name(name)
    if type(value) is not bytes or not value or mode not in (0o600, 0o444):
        raise Hold("INVALID_FILE_CONTENT")
    fd = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                 0o600, dir_fd=directory)
    try:
        written = 0
        while written < len(value):
            count = os.write(fd, value[written:])
            if count <= 0:
                raise Hold("FILE_WRITE_FAILED")
            written += count
        os.fchmod(fd, mode)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.fsync(directory)
    if read(directory, name, mode=mode, maximum=max(len(value), 1)) != value:
        raise Hold("FILE_READBACK_FAILED")


def replace(directory: int, name: str, value: bytes, *, previous: bytes, mode: int) -> None:
    """Replace only exact expected bytes; preserve a colliding temp file on HOLD.

    Callers must hold the cooperative parent locks and a separate reconciler
    admission guard, since replacement changes the inode used by the pin lock.
    """
    _name(name)
    if (type(previous) is not bytes or not previous or len(previous) > 262144
            or type(value) is not bytes or not value or len(value) > 262144):
        raise Hold("INVALID_FILE_CONTENT")
    temporary = "h33-" + name + ".tmp"
    _name(temporary)
    if read(directory, name, mode=mode) != previous:
        raise Hold("FILE_PRECONDITION_CHANGED")
    create(directory, temporary, value, mode=mode)
    # Recheck after the temporary file is durable, before the atomic rename.
    if read(directory, name, mode=mode) != previous:
        raise Hold("FILE_PRECONDITION_CHANGED")
    os.replace(temporary, name, src_dir_fd=directory, dst_dir_fd=directory)
    os.fsync(directory)
    if read(directory, name, mode=mode, maximum=max(len(value), 1)) != value:
        raise Hold("FILE_REPLACE_READBACK_FAILED")


def encode_record(record: Record) -> bytes:
    if not isinstance(record, Record) or not isinstance(record.baseline, Baseline):
        raise Hold("RECORD_INVALID")
    return (json.dumps(asdict(record), sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def parse_record(raw: bytes) -> Record:
    """Reject unknown fields and malformed identities before any recovery."""
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Hold("RECORD_DUPLICATE_KEY")
            result[key] = value
        return result
    try:
        doc = json.loads(raw, object_pairs_hook=unique)
        if (type(doc) is not dict or set(doc) != {"baseline", "phase", "candidate_id"}
                or type(doc["baseline"]) is not dict
                or set(doc["baseline"]) != set(Baseline.__dataclass_fields__)):
            raise Hold("RECORD_INVALID")
        baseline = Baseline(**doc["baseline"])
        fields = asdict(baseline)
        devices = fields.pop("device_count")
        if (type(devices) is not int or not 0 <= devices <= 25
                or any(not isinstance(value, str) or re.fullmatch(r"[a-f0-9]{64}", value) is None
                       for value in fields.values())):
            raise Hold("RECORD_INVALID")
        allowed = {"PREPARED", "STOPPING_OLD", "CHECKPOINTING_OLD", "INSTALLING_SOURCE",
                   "CREATING_CANDIDATE", "CANDIDATE_CREATED", "INSTALLING_PINS",
                   "STARTING_CANDIDATE", "VERIFYING_CANDIDATE", "RELEASING_GUARD",
                   "COMPLETE", "RECOVERY_BEGIN", "QUARANTINING_CANDIDATE",
                   "RESTORING_FILES", "RESTORING_OLD", "VERIFYING_OLD", "RECOVERED"}
        if (doc["phase"] not in allowed or not isinstance(doc["candidate_id"], str)
                or (doc["candidate_id"] and re.fullmatch(r"[a-f0-9]{64}", doc["candidate_id"]) is None)):
            raise Hold("RECORD_INVALID")
        needs_id = {"CANDIDATE_CREATED", "INSTALLING_PINS", "STARTING_CANDIDATE",
                    "VERIFYING_CANDIDATE", "RELEASING_GUARD", "COMPLETE"}
        before_id = {"PREPARED", "STOPPING_OLD", "CHECKPOINTING_OLD", "INSTALLING_SOURCE", "CREATING_CANDIDATE"}
        if (doc["phase"] in needs_id and not doc["candidate_id"]
                or doc["phase"] in before_id and doc["candidate_id"]):
            raise Hold("RECORD_INVALID")
        return Record(baseline, doc["phase"], doc["candidate_id"])
    except (ValueError, TypeError, UnicodeError) as exc:
        if isinstance(exc, Hold):
            raise
        raise Hold("RECORD_INVALID") from None


def write_record(directory: int, record: Record, *, previous: bytes | None) -> bytes:
    """Create or replace the precise previously-read journal record."""
    value = encode_record(record)
    parse_record(value)
    if previous is None:
        create(directory, "journal.json", value)
    else:
        parse_record(previous)
        replace(directory, "journal.json", value, previous=previous, mode=0o600)
    return value
