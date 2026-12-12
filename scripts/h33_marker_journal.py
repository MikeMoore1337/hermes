"""Durable plan and guard primitives for H-33 marker resolution.

No CLI or production host admission is provided. Callers must verify the exact
host and full container state, independent backups, established locks and
exclusive maintenance against non-cooperating operators before using this code.
Guard release is separately checked; this module never enables cleanup.
"""
from __future__ import annotations

import hashlib
import json
import os
import re

from scripts import h33_marker_files as marker
from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold

PLAN = "marker-plan.json"


def _encode(plan: dict) -> bytes:
    if type(plan) is not dict or not 1 <= len(plan) <= 64:
        raise Hold("MARKER_PLAN_INVALID")
    items = {}
    for name, item in plan.items():
        if (not isinstance(name, str) or not marker._NAME.fullmatch(name) or name == marker.HOST_GUARD
                or type(item) is not tuple or len(item) != 2
                or not isinstance(item[0], str) or re.fullmatch(r"[a-f0-9]{64}", item[0]) is None
                or type(item[1]) is not tuple or len(item[1]) != 4
                or any(type(v) is not int or v < 0 for v in item[1])):
            raise Hold("MARKER_PLAN_INVALID")
        items[name] = {"sha256": item[0], "identity": list(item[1])}
    return (json.dumps({"schema": 1, "scope": "H33_MARKER_FILES", "items": items},
                       sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _decode(raw: bytes) -> dict:
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Hold("MARKER_PLAN_DUPLICATE")
            result[key] = value
        return result
    try:
        doc = json.loads(raw, object_pairs_hook=unique)
        if (type(doc) is not dict or set(doc) != {"schema", "scope", "items"}
                or type(doc["schema"]) is not int or doc["schema"] != 1
                or doc["scope"] != "H33_MARKER_FILES" or type(doc["items"]) is not dict):
            raise Hold("MARKER_PLAN_INVALID")
        plan = {}
        for name, item in doc["items"].items():
            if (type(item) is not dict or set(item) != {"sha256", "identity"}
                    or type(item["identity"]) is not list):
                raise Hold("MARKER_PLAN_INVALID")
            plan[name] = (item["sha256"], tuple(item["identity"]))
        if _encode(plan) != raw:
            raise Hold("MARKER_PLAN_INVALID")
        return plan
    except (ValueError, TypeError, UnicodeError) as exc:
        if isinstance(exc, Hold):
            raise
        raise Hold("MARKER_PLAN_INVALID") from None


def guard_value(plan: dict) -> bytes:
    return ("H33_MARKER_FILES_V1 " + hashlib.sha256(_encode(plan)).hexdigest() + "\n").encode("ascii")


def seal_plan(archive: int, plan: dict) -> None:
    """Exclusively persist a canonical plan before installing either guard."""
    marker._directory(archive, private=True)
    if files.listdir(archive):
        raise Hold("MARKER_ARCHIVE_NOT_EMPTY")
    files.create(archive, PLAN, _encode(plan))


def read_plan(archive: int) -> dict:
    marker._directory(archive, private=True)
    return _decode(files.read(archive, PLAN, mode=0o600, maximum=262144))


def _optional(directory: int, name: str) -> bytes | None:
    try:
        return files.read(directory, name, mode=0o600)
    except FileNotFoundError:
        return None


def _directories(host: int, archive: int, pins: int) -> None:
    h = marker._directory(host, private=False)
    a = marker._directory(archive, private=True)
    p = marker._directory(pins, private=True)
    if (h.st_dev != a.st_dev or len({(h.st_dev, h.st_ino), (a.st_dev, a.st_ino),
                                     (p.st_dev, p.st_ino)}) != 3):
        raise Hold("MARKER_FILESYSTEM_INVALID")


def acquire_guards(host: int, archive: int, pins: int, expected: dict, *, resume: bool) -> bytes:
    """Persist pin guard then host guard; a partial acquisition stays blocked."""
    _directories(host, archive, pins)
    if type(resume) is not bool:
        raise Hold("MARKER_ARGUMENT_INVALID")
    if read_plan(archive) != expected:
        raise Hold("MARKER_PLAN_DRIFT")
    value = guard_value(expected)
    if files.read(pins, "capacity-1031-cutover.pending", mode=0o600, maximum=128) != b"CAPACITY_1031\n":
        raise Hold("CAPACITY_GUARD_DRIFT")
    for fd, name in ((pins, marker.PIN_GUARD), (host, marker.HOST_GUARD)):
        existing = _optional(fd, name)
        if existing is not None and (not resume or existing != value):
            raise Hold("FOREIGN_GUARD")
    for fd, name in ((pins, marker.PIN_GUARD), (host, marker.HOST_GUARD)):
        existing = _optional(fd, name)
        if existing is None:
            files.create(fd, name, value)
        elif not resume or existing != value:
            raise Hold("FOREIGN_GUARD")
    marker._guards(host, pins, value)
    return value


def transfer(host: int, archive: int, pins: int, expected: dict, *, to_archive: bool) -> None:
    """Perform only an explicitly requested transfer under the sealed plan.

    This is not a host operator: there is no backup check, exclusive-maintenance
    verification or guard release. Errors leave the sealed plan and guards.
    """
    _directories(host, archive, pins)
    if read_plan(archive) != expected:
        raise Hold("MARKER_PLAN_DRIFT")
    marker.move_marker_set(host, archive, pins, expected, guard_value(expected), to_archive=to_archive)


RELEASE_INTENT = "marker-release-intent"


def _intent(plan: dict, to_archive: bool) -> bytes:
    if type(to_archive) is not bool:
        raise Hold("MARKER_ARGUMENT_INVALID")
    return (b"archived " if to_archive else b"restored ") + guard_value(plan)


def _assert_finished(host: int, archive: int, plan: dict, *, to_archive: bool) -> None:
    desired, other = (archive, host) if to_archive else (host, archive)
    if (marker._marker_names(desired, skip_guard=desired == host) != set(plan)
            or marker._marker_names(other, skip_guard=other == host)):
        raise Hold("MARKER_SET_INCOMPLETE")
    for name, (digest, expected) in plan.items():
        info = marker._read(desired, name, digest, expected)
        if info is None or info.st_nlink != 1:
            raise Hold("MARKER_SET_INCOMPLETE")


def rearm_host_guard(host: int, archive: int, pins: int, expected: dict, *, to_archive: bool) -> None:
    """Explicitly rearm after inspecting an interrupted release.

    This is permitted only while the pin guard remains present. Host admission,
    exclusive maintenance and existing locks remain the caller's responsibility.
    """
    _directories(host, archive, pins)
    if read_plan(archive) != expected or files.read(archive, RELEASE_INTENT, mode=0o600) != _intent(expected, to_archive):
        raise Hold("MARKER_RELEASE_INTENT_DRIFT")
    value = guard_value(expected)
    if (files.read(pins, marker.PIN_GUARD, mode=0o600) != value
            or files.read(pins, "capacity-1031-cutover.pending", mode=0o600, maximum=128) != b"CAPACITY_1031\n"):
        raise Hold("MARKER_GUARD_DRIFT")
    existing = _optional(host, marker.HOST_GUARD)
    if existing is None:
        files.create(host, marker.HOST_GUARD, value)
    elif existing != value:
        raise Hold("FOREIGN_GUARD")
    marker._validate_set(host, archive, pins, expected, value)
    _assert_finished(host, archive, expected, to_archive=to_archive)


def release_guards(host: int, archive: int, pins: int, expected: dict,
                   *, to_archive: bool, resume: bool) -> None:
    """Release guards only after recording intent and rechecking the full set.

    A failure keeps any not-yet-released guard. An interrupted release may be
    explicitly rearmed only while the pin guard still exists. No backup check,
    exclusive-maintenance proof, host operator or automatic retry is provided.
    """
    _directories(host, archive, pins)
    if type(resume) is not bool or read_plan(archive) != expected:
        raise Hold("MARKER_PLAN_DRIFT")
    value = guard_value(expected)
    marker._validate_set(host, archive, pins, expected, value)
    _assert_finished(host, archive, expected, to_archive=to_archive)
    # Historical cutover executables use each original marker pathname as
    # their replay guard; they do not recognize our aggregate task guards.
    # Never leave the archived set unguarded. An owner-approved, verified
    # recognition mechanism is required before GC can accept these markers.
    if to_archive:
        raise Hold("LEGACY_REPLAY_GUARD_REQUIRED")
    intent = _intent(expected, to_archive)
    old = _optional(archive, RELEASE_INTENT)
    if old is None:
        files.create(archive, RELEASE_INTENT, intent)
    elif not resume:
        raise Hold("MARKER_RELEASE_INTENT_DRIFT")
    elif old != intent:
        if old != _intent(expected, not to_archive):
            raise Hold("MARKER_RELEASE_INTENT_DRIFT")
        files.replace(archive, RELEASE_INTENT, intent, previous=old, mode=0o600)
    marker._validate_set(host, archive, pins, expected, value)
    _assert_finished(host, archive, expected, to_archive=to_archive)
    os.unlink(marker.HOST_GUARD, dir_fd=host)
    os.fsync(host)
    if (_optional(host, marker.HOST_GUARD) is not None
            or files.read(pins, marker.PIN_GUARD, mode=0o600) != value
            or files.read(pins, "capacity-1031-cutover.pending", mode=0o600, maximum=128) != b"CAPACITY_1031\n"):
        raise Hold("MARKER_GUARD_DRIFT")
    _assert_finished(host, archive, expected, to_archive=to_archive)
    if read_plan(archive) != expected or files.read(archive, RELEASE_INTENT, mode=0o600) != intent:
        raise Hold("MARKER_RELEASE_INTENT_DRIFT")
    os.unlink(marker.PIN_GUARD, dir_fd=pins)
    os.fsync(pins)
    if _optional(pins, marker.PIN_GUARD) is not None:
        raise Hold("MARKER_GUARD_DRIFT")
