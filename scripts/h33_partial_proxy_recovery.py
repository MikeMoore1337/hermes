"""Journal staging of a proxy after GC removed it but kept its old relay.

No CLI or production admission is provided.  This does not start containers,
clear the GC pending file, change legacy references, or claim a full rollback.
The caller must independently verify backups, host exclusion, a settled Docker
create and the owner-approved maintenance scope before using this primitive.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
import re
import stat
from typing import ContextManager, Protocol

from scripts import h33_cold_replay_transaction as cold
from scripts import h33_wss_files as files
from scripts import h454_paired_rollback_gc as gc
from scripts.h33_wss_transaction import Hold


@dataclass(frozen=True)
class PartialScope:
    base: cold.Scope
    suffix: str
    gc_pending_sha256: str
    gc_state_device: int
    gc_state_inode: int
    gc_parent_device: int
    gc_parent_inode: int


def _scope(value: PartialScope) -> None:
    if not isinstance(value, PartialScope):
        raise Hold("PARTIAL_SCOPE_INVALID")
    cold._scope(value.base)
    if (type(value.suffix) is not str or not gc.in_scope(value.suffix)
            or type(value.gc_pending_sha256) is not str
            or re.fullmatch(r"[a-f0-9]{64}", value.gc_pending_sha256) is None
            or type(value.gc_state_device) is not int or value.gc_state_device < 0
            or type(value.gc_state_inode) is not int or value.gc_state_inode <= 0
            or type(value.gc_parent_device) is not int or value.gc_parent_device < 0
            or type(value.gc_parent_inode) is not int or value.gc_parent_inode <= 0):
        raise Hold("PARTIAL_SCOPE_INVALID")


def expected_names(value: PartialScope) -> tuple[str, str]:
    _scope(value)
    return (gc.RELAY + "-h454-" + value.suffix, gc.PROXY + "-h454-" + value.suffix)


def verify_pending(directory: int, parent: int, value: PartialScope) -> None:
    """Re-read the exact retained GC intent; never remove or replace it."""
    _scope(value)
    try:
        before, parent_before = os.fstat(directory), os.fstat(parent)
        named = os.stat(gc.STATE.name, dir_fd=parent, follow_symlinks=False)
        if (not stat.S_ISDIR(before.st_mode) or before.st_uid != 0 or before.st_gid != 0
                or stat.S_IMODE(before.st_mode) != 0o700
                or not stat.S_ISDIR(parent_before.st_mode) or parent_before.st_uid != 0
                or parent_before.st_gid != 0 or parent_before.st_mode & 0o022
                or (parent_before.st_dev, parent_before.st_ino) != (value.gc_parent_device, value.gc_parent_inode)
                or (before.st_dev, before.st_ino) != (value.gc_state_device, value.gc_state_inode)
                or (named.st_dev, named.st_ino, named.st_mode, named.st_uid, named.st_gid)
                != (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid)):
            raise Hold("PARTIAL_GC_DIRECTORY_DRIFT")
        raw = files.read(directory, "pending.json", mode=0o600, maximum=4096)
        doc = json.loads(raw, object_pairs_hook=cold._unique)
        expected = [value.suffix, value.base.old_relay_id, value.base.old_proxy_id,
                    value.base.relay_image, value.base.proxy_image]
        after, parent_after = os.fstat(directory), os.fstat(parent)
        named_after = os.stat(gc.STATE.name, dir_fd=parent, follow_symlinks=False)
        if (hashlib.sha256(raw).hexdigest() != value.gc_pending_sha256
                or type(doc) is not dict or set(doc) != {"schema", "identity"}
                or type(doc["schema"]) is not int or doc["schema"] != 1 or doc["identity"] != expected
                or (before.st_dev, before.st_ino, before.st_mode, before.st_uid, before.st_gid)
                != (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid)
                or (after.st_dev, after.st_ino, after.st_mode, after.st_uid, after.st_gid)
                != (named_after.st_dev, named_after.st_ino, named_after.st_mode, named_after.st_uid, named_after.st_gid)
                or (parent_before.st_dev, parent_before.st_ino, parent_before.st_mode,
                    parent_before.st_uid, parent_before.st_gid)
                != (parent_after.st_dev, parent_after.st_ino, parent_after.st_mode,
                    parent_after.st_uid, parent_after.st_gid)):
            raise Hold("PARTIAL_GC_INTENT_DRIFT")
    except Hold:
        raise
    except (OSError, ValueError, TypeError, UnicodeError):
        raise Hold("PARTIAL_GC_INTENT_UNREADABLE") from None


class Journal(cold.Journal):
    """Separate root-only, hash-chained journal, bound to the GC intent."""

    phases = ("PREPARED", "PROXY_CREATING", "PROXY_CREATED", "STAGED")

    def __init__(self, directory: int, gc_directory: int, gc_parent: int, scope: PartialScope):
        _scope(scope)
        self.partial_scope, self.gc_directory, self.gc_parent = scope, gc_directory, gc_parent
        super().__init__(directory, scope.base)
        here, there = os.fstat(directory), os.fstat(gc_directory)
        if (here.st_dev, here.st_ino) == (there.st_dev, there.st_ino):
            raise Hold("PARTIAL_JOURNAL_ALIAS")
        verify_pending(gc_directory, gc_parent, scope)

    def _encode(self, record: cold.Record, previous: str) -> bytes:
        return (json.dumps({"schema": 1, "kind": "PARTIAL_PROXY", "scope": asdict(self.partial_scope),
                            "record": asdict(record), "previous_sha256": previous},
                           sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")

    def _decode(self, raw: bytes, previous: str) -> cold.Record:
        doc = json.loads(raw, object_pairs_hook=cold._unique)
        if (type(doc) is not dict or set(doc) != {"schema", "kind", "scope", "record", "previous_sha256"}
                or type(doc["schema"]) is not int or doc["schema"] != 1 or doc["kind"] != "PARTIAL_PROXY"
                or doc["scope"] != asdict(self.partial_scope) or doc["previous_sha256"] != previous
                or type(doc["record"]) is not dict or set(doc["record"]) != {"phase", "relay_id", "proxy_id"}):
            raise Hold("PARTIAL_JOURNAL_DRIFT")
        return cold.Record(**doc["record"])

    def _validate_record(self, record: cold.Record, index: int) -> None:
        if (not isinstance(record, cold.Record) or record.phase != self.phases[index]
                or type(record.relay_id) is not str or type(record.proxy_id) is not str):
            raise Hold("PARTIAL_JOURNAL_INVALID")
        base = self.scope
        if ((index == 0 and (record.relay_id or record.proxy_id))
                or (index == 1 and (record.relay_id != base.old_relay_id or record.proxy_id))
                or (index >= 2 and (record.relay_id != base.old_relay_id
                    or re.fullmatch(r"[a-f0-9]{64}", record.proxy_id) is None
                    or any(record.proxy_id[:12] == old[:12] for old in (base.old_relay_id, base.old_proxy_id))))):
            raise Hold("PARTIAL_JOURNAL_ID_INVALID")


class Backend(Protocol):
    """Same host admission contract as cold.Backend, plus these operations."""

    def verify_partial_scope(self, scope: PartialScope) -> None: ...
    def maintenance(self, scope: cold.Scope) -> ContextManager[None]: ...
    def assert_admission(self, scope: cold.Scope) -> None: ...
    def marker_fingerprints(self, scope: cold.Scope) -> tuple[str, str]: ...
    def storage_observation(self, scope: cold.Scope) -> tuple[str, tuple[int, int, int]]: ...
    def verify_saved(self, scope: cold.Scope) -> None: ...
    def verify_existing_relay(self, scope: cold.Scope) -> None: ...
    def create_partial_proxy(self, scope: cold.Scope) -> str: ...
    def verify_partial_proxy(self, scope: cold.Scope, proxy_id: str) -> None: ...
    def confirm_create_settled(self, scope: cold.Scope, kind: str, relay_id: str, candidate_id: str) -> None: ...


def _checks(backend: Backend, journal: Journal) -> None:
    backend.verify_partial_scope(journal.partial_scope)
    cold._checks(backend, journal.scope)
    verify_pending(journal.gc_directory, journal.gc_parent, journal.partial_scope)


def stage(backend: Backend, journal: Journal) -> cold.Record:
    """Stage one inert replacement proxy; never repeat an uncertain create."""
    base = journal.scope
    with backend.maintenance(base):
        _checks(backend, journal)
        current = journal.read()
        if current is None:
            current = cold.Record("PREPARED")
            journal.append(None, current)
        if current.phase == "PROXY_CREATING":
            raise Hold("PARTIAL_CREATE_OUTCOME_AMBIGUOUS")
        if current.phase == "PREPARED":
            _checks(backend, journal)
            backend.verify_existing_relay(base)
            intent = cold.Record("PROXY_CREATING", base.old_relay_id)
            journal.append(current, intent)
            try:
                _checks(backend, journal)
                proxy_id = backend.create_partial_proxy(base)
                created = cold.Record("PROXY_CREATED", base.old_relay_id, proxy_id)
                journal._validate_record(created, 2)
                backend.verify_partial_proxy(base, proxy_id)
                _checks(backend, journal)
                journal.append(intent, created)
            except Exception as exc:
                raise Hold("PARTIAL_CREATE_OUTCOME_AMBIGUOUS") from exc
            current = created
        if current.phase == "PROXY_CREATED":
            _checks(backend, journal)
            backend.verify_partial_proxy(base, current.proxy_id)
            staged = cold.Record("STAGED", base.old_relay_id, current.proxy_id)
            journal.append(current, staged)
            current = staged
        if current.phase == "STAGED":
            _checks(backend, journal)
            backend.verify_partial_proxy(base, current.proxy_id)
        return current


def reconcile_created(backend: Backend, journal: Journal, *, candidate_id: str) -> cold.Record:
    """Adopt a separately proven, settled create; absence never triggers retry."""
    base = journal.scope
    with backend.maintenance(base):
        _checks(backend, journal)
        current = journal.read()
        if current != cold.Record("PROXY_CREATING", base.old_relay_id):
            raise Hold("PARTIAL_RECONCILIATION_NOT_REQUIRED")
        created = cold.Record("PROXY_CREATED", base.old_relay_id, candidate_id)
        journal._validate_record(created, 2)
        backend.confirm_create_settled(base, "proxy", base.old_relay_id, candidate_id)
        backend.verify_partial_proxy(base, candidate_id)
        _checks(backend, journal)
        journal.append(current, created)
        return created
