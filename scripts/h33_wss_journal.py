"""Durable, owner-only evidence and admission guards for H-33 WSS recovery."""
from __future__ import annotations

import hashlib
import json
import os
import stat
from dataclasses import asdict

from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Baseline, Hold, Record

EVIDENCE = "h33-wss-recovery-evidence"
TASK_MARKER = "h33-wss-recovery.pending"
RECONCILER_MARKER = "prepare.pending"
CAPACITY = b"CAPACITY_1031\n"
CAPACITY_MARKER = "capacity-1031-cutover.pending"
_NEXT = {
    "PREPARED": "STOPPING_OLD", "STOPPING_OLD": "CHECKPOINTING_OLD",
    "CHECKPOINTING_OLD": "INSTALLING_SOURCE", "INSTALLING_SOURCE": "CREATING_CANDIDATE",
    "CREATING_CANDIDATE": "CANDIDATE_CREATED", "CANDIDATE_CREATED": "INSTALLING_PINS",
    "INSTALLING_PINS": "STARTING_CANDIDATE", "STARTING_CANDIDATE": "VERIFYING_CANDIDATE",
    "VERIFYING_CANDIDATE": "RELEASING_GUARD", "RELEASING_GUARD": "COMPLETE",
    "QUARANTINING_CANDIDATE": "RESTORING_FILES", "RESTORING_FILES": "RESTORING_OLD",
    "RESTORING_OLD": "VERIFYING_OLD", "VERIFYING_OLD": "RECOVERED",
}


def sha256(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def capacity_identity(directory: int) -> bytes:
    """Bind evidence to the exact marker, not merely its reusable contents.

    The caller must hold the established locks and exclude non-cooperating
    writers. This identity is not proof of historical transaction completion.
    """
    def fields(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    before = os.stat(CAPACITY_MARKER, dir_fd=directory, follow_symlinks=False)
    value = files.read(directory, CAPACITY_MARKER, mode=0o600, maximum=128)
    after = os.stat(CAPACITY_MARKER, dir_fd=directory, follow_symlinks=False)
    if value != CAPACITY or fields(before) != fields(after):
        raise Hold("CAPACITY_IDENTITY_DRIFT")
    return (json.dumps({"schema": 1, "identity": fields(after), "sha256": sha256(value)},
                       sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _read_optional(directory: int, name: str) -> bytes | None:
    try:
        return files.read(directory, name, mode=0o600)
    except FileNotFoundError:
        return None


def _open_directory(parent: int, name: str) -> int:
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
    info = os.fstat(fd)
    named = os.stat(name, dir_fd=parent, follow_symlinks=False)
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o700
            or (info.st_dev, info.st_ino) != (named.st_dev, named.st_ino)):
        os.close(fd)
        raise Hold("EVIDENCE_DIRECTORY_UNSAFE")
    return fd


def guard_value(baseline: Baseline) -> bytes:
    return (json.dumps({"scope": "H33_WSS_RECOVERY", "schema": 1,
                        "baseline": asdict(baseline)},
                       sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


class Journal:
    """A single non-reusable transaction rooted in an already checked dirfd.

    The caller must hold deployment, relay-upgrade and pins locks where
    applicable. A partially created evidence directory is a HOLD; this module
    never automatically deletes an interrupted transaction's files.
    """

    def __init__(self, parent: int):
        self.parent = parent

    def create_evidence(self, baseline: Baseline, *, old_pins: bytes,
                        old_source: bytes, candidate: bytes, marker: bytes) -> None:
        if (sha256(old_pins) != baseline.pins_sha256 or sha256(old_source) != baseline.old_source_sha256
                or sha256(candidate) != baseline.new_source_sha256 or marker != CAPACITY):
            raise Hold("EVIDENCE_IDENTITY_DRIFT")
        capacity = capacity_identity(self.parent)
        os.mkdir(EVIDENCE, 0o700, dir_fd=self.parent)
        os.fsync(self.parent)
        fd = _open_directory(self.parent, EVIDENCE)
        try:
            for name, value in (("old-pins.json", old_pins), ("old-proxy.mjs", old_source),
                                ("candidate-proxy.mjs", candidate), ("capacity-marker.txt", marker),
                                ("capacity-identity.json", capacity)):
                files.create(fd, name, value)
            files.create(fd, "baseline.json", guard_value(baseline))
        finally:
            os.close(fd)
        self.read_evidence(baseline)

    def read_evidence(self, baseline: Baseline) -> dict[str, bytes]:
        fd = _open_directory(self.parent, EVIDENCE)
        try:
            values = {name: files.read(fd, name, mode=0o600) for name in (
                "old-pins.json", "old-proxy.mjs", "candidate-proxy.mjs", "capacity-marker.txt",
                "capacity-identity.json", "baseline.json")}
        finally:
            os.close(fd)
        if (sha256(values["old-pins.json"]) != baseline.pins_sha256
                or sha256(values["old-proxy.mjs"]) != baseline.old_source_sha256
                or sha256(values["candidate-proxy.mjs"]) != baseline.new_source_sha256
                or values["capacity-marker.txt"] != CAPACITY
                or values["capacity-identity.json"] != capacity_identity(self.parent)
                or values["baseline.json"] != guard_value(baseline)):
            raise Hold("EVIDENCE_IDENTITY_DRIFT")
        return values

    def write_record(self, record: Record) -> None:
        self.read_evidence(record.baseline)
        fd = _open_directory(self.parent, EVIDENCE)
        try:
            previous = _read_optional(fd, "journal.json")
            if previous is None:
                if record.phase != "PREPARED" or record.candidate_id:
                    raise Hold("RECORD_TRANSITION_INVALID")
            else:
                old = files.parse_record(previous)
                if old.baseline != record.baseline:
                    raise Hold("RECORD_BASELINE_DRIFT")
                recovering = record.phase == "RECOVERY_BEGIN" and old.phase != "RECOVERED"
                if recovering and old.phase == "CREATING_CANDIDATE" and not old.candidate_id:
                    raise Hold("CANDIDATE_ID_AMBIGUOUS")
                if recovering and old.phase in {"STOPPING_OLD", "CHECKPOINTING_OLD", "STARTING_CANDIDATE",
                                                "QUARANTINING_CANDIDATE", "RESTORING_OLD"}:
                    raise Hold("DOCKER_OUTCOME_AMBIGUOUS")
                after_begin = old.phase == "RECOVERY_BEGIN" and record.phase in (
                    "QUARANTINING_CANDIDATE", "RESTORING_FILES")
                if not recovering and not after_begin and _NEXT.get(old.phase) != record.phase:
                    raise Hold("RECORD_TRANSITION_INVALID")
                if (old.candidate_id and record.candidate_id != old.candidate_id
                        or not old.candidate_id and record.candidate_id
                        and not (old.phase == "CREATING_CANDIDATE" and record.phase == "CANDIDATE_CREATED")):
                    raise Hold("RECORD_CANDIDATE_DRIFT")
                if record.phase == "CANDIDATE_CREATED" and not record.candidate_id:
                    raise Hold("RECORD_CANDIDATE_DRIFT")
            files.write_record(fd, record, previous=previous)
        finally:
            os.close(fd)

    def read_record(self) -> Record:
        fd = _open_directory(self.parent, EVIDENCE)
        try:
            record = files.parse_record(files.read(fd, "journal.json", mode=0o600))
        finally:
            os.close(fd)
        self.read_evidence(record.baseline)
        return record

    def acquire_guards(self, baseline: Baseline, *, existing_ok: bool) -> None:
        self.read_evidence(baseline)
        expected = guard_value(baseline)
        # The task marker makes paired GC refuse before touching Docker. The
        # reconciler marker protects the new pins inode during replacement.
        for name in (TASK_MARKER, RECONCILER_MARKER):
            old = _read_optional(self.parent, name)
            if old is not None:
                if not existing_ok or old != expected:
                    raise Hold("FOREIGN_GUARD")
            else:
                files.create(self.parent, name, expected)

    def remove_guard(self, baseline: Baseline, name: str) -> None:
        if name not in (TASK_MARKER, RECONCILER_MARKER):
            raise Hold("FOREIGN_GUARD")
        expected = guard_value(baseline)
        if files.read(self.parent, name, mode=0o600) != expected:
            raise Hold("FOREIGN_GUARD")
        os.unlink(name, dir_fd=self.parent)
        os.fsync(self.parent)
