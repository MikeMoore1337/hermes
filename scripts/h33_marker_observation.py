"""Read-only intact-marker comparison, not admission or evidence of completion.

This has no CLI and is not connected to GC or WSS. Matching a historical
snapshot does not exclude active operators or establish a safe rollback.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass

from scripts import h33_marker_files as marker
from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold

CAPACITY = "capacity-1031-cutover.pending"
CAPACITY_DIGEST = hashlib.sha256(b"CAPACITY_1031\n").hexdigest()
MATCHED = "MATCHED_NOT_ADMITTED"


@dataclass(frozen=True)
class Fingerprints:
    markers_sha256: str
    capacity_identity_sha256: str


def _directory_identity(fd: int, *, private: bool) -> tuple:
    info = marker._directory(fd, private=private)
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_mtime_ns, info.st_ctime_ns)


def _item(value: object) -> tuple[str, tuple[int, ...]]:
    if (type(value) is not tuple or len(value) != 2 or type(value[0]) is not str
            or re.fullmatch(r"[a-f0-9]{64}", value[0]) is None
            or type(value[1]) is not tuple or len(value[1]) != 5
            or any(type(number) is not int or number < 0 for number in value[1])):
        raise Hold("OBSERVATION_PLAN_INVALID")
    return value


def _inspect(fd: int, name: str, item: tuple) -> tuple:
    digest, expected = _item(item)
    try:
        info = marker._read(fd, name, digest, expected[:4])
    except OSError:
        raise Hold("OBSERVATION_UNREADABLE") from None
    if info is None or info.st_nlink != 1 or info.st_ctime_ns != expected[4]:
        raise Hold("OBSERVATION_IDENTITY_DRIFT")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
            info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def compare_intact(host: int, pins: int, plan: dict, capacity: tuple) -> str:
    """Compare 29 original marker paths and capacity, without granting access.

    Caller must independently open and bind the correct directories and obtain
    trusted snapshot evidence. This function cannot prove operator exclusion,
    operation completion, root security, rollback, or future stability. A
    mutation within the same filesystem timestamp tick may also be invisible.
    """
    if type(plan) is not dict or len(plan) != 29:
        raise Hold("OBSERVATION_PLAN_INVALID")
    for name, item in plan.items():
        if (type(name) is not str or not marker._NAME.fullmatch(name)
                or name == marker.HOST_GUARD):
            raise Hold("OBSERVATION_PLAN_INVALID")
        _item(item)
    if _item(capacity)[0] != CAPACITY_DIGEST:
        raise Hold("CAPACITY_EVIDENCE_INVALID")
    directories = (_directory_identity(host, private=False),
                   _directory_identity(pins, private=True))
    if directories[0][:2] == directories[1][:2]:
        raise Hold("OBSERVATION_DIRECTORY_ALIAS")

    def scan() -> tuple:
        try:
            names = marker._marker_names(host, skip_guard=False)
            pin_names = files.listdir(pins)
            if len(pin_names) > 10000:
                raise Hold("OBSERVATION_DIRECTORY_LIMIT")
            pending = sorted(name for name in pin_names if name.endswith(".pending"))
        except OSError:
            raise Hold("OBSERVATION_UNREADABLE") from None
        if names != set(plan) or pending != [CAPACITY]:
            raise Hold("OBSERVATION_PENDING_DRIFT")
        records = tuple((name, _inspect(host, name, plan[name])) for name in sorted(plan))
        return records, _inspect(pins, CAPACITY, capacity)

    first = scan()
    second = scan()
    if (first != second or directories != (_directory_identity(host, private=False),
                                          _directory_identity(pins, private=True))):
        raise Hold("OBSERVATION_CHANGED")
    return MATCHED


def fingerprint_intact(host: int, pins: int, plan: dict, capacity: tuple) -> Fingerprints:
    """Bind a future staging journal to an intact snapshot, without admitting GC.

    The supplied plan still needs independent provenance and operator exclusion;
    a digest of a matching observation is not a completion or maintenance proof.
    The caller must recheck the returned fingerprints before each host operation.
    """
    if type(plan) is not dict:
        raise Hold("OBSERVATION_PLAN_INVALID")
    snapshot = dict(plan)
    result = compare_intact(host, pins, snapshot, capacity)
    if result != MATCHED:
        raise Hold("OBSERVATION_CHANGED")
    marker_data = {"schema": 1, "markers": [[name, digest, list(identity)]
                   for name, (digest, identity) in sorted(snapshot.items())]}
    capacity_data = {"schema": 1, "name": CAPACITY, "sha256": capacity[0],
                     "identity": list(capacity[1])}
    def digest(value):
        raw = (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")
        return hashlib.sha256(raw).hexdigest()
    return Fingerprints(digest(marker_data), digest(capacity_data))
