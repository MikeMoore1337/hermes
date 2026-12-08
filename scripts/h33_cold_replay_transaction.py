"""Append-only cold pair staging with explicit reconciliation after uncertain creates.

This module never starts or removes containers and has no production adapter or
CLI. The caller must implement the admission and evidence checks described by
Backend; a matching journal is not itself proof of exclusivity or rollback.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json
import os
import re
import stat
from typing import ContextManager, Protocol

from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold


_HEX = re.compile(r"[a-f0-9]{64}\Z")
_SHA = re.compile(r"[a-f0-9]{40}\Z")
_IMAGE = re.compile(r"sha256:[a-f0-9]{64}\Z")
_PHASES = ("PREPARED", "RELAY_CREATING", "RELAY_CREATED", "PROXY_CREATING", "PAIR_CREATED", "STAGED")
_SCHEMA = 2


@dataclass(frozen=True)
class Scope:
    transaction_id: str
    release_sha: str
    old_relay_id: str
    old_proxy_id: str
    relay_image: str
    proxy_image: str
    escrow_sha256: str
    bind_manifest_sha256: str
    inventory_sha256: str
    markers_sha256: str
    capacity_identity_sha256: str
    pins_sha256: str
    storage_topology_sha256: str
    minimum_free_bytes: int


@dataclass(frozen=True)
class Record:
    phase: str
    relay_id: str = ""
    proxy_id: str = ""


class Backend(Protocol):
    """Host adapter contract; each check fails closed and raises on uncertainty.

    maintenance() must hold all established locks and exclude non-cooperating
    Docker/pins/marker writers throughout the context. assert_admission()
    must revalidate that exclusion, exact release, marker/capacity identity,
    pins, inventory, free-space and independent backup/restore evidence. It
    must recompute the marker and capacity fingerprints from the live intact
    snapshot, compare them to Scope and keep the original paths in place.
    storage_observation() must freshly authenticate the pins, config and Docker
    directories and filesystems in that order, then return their topology hash
    and available bytes. The separately approved minimum must include image
    import, rollback and operating headroom; this module cannot prove adequacy.
    verify_saved() must authenticate the saved configuration, staged bind
    files and immutable images. The create and verify methods must use the
    exact reviewed plan, unique transaction-owned names and labels, restart
    policy ``no``, the original mount permissions and the new relay ID.
    They must never start, remove or overwrite another object. verify_* must
    check full IDs, all pre-existing IDs, image and runtime configuration.
    confirm_create_settled() must independently rule out in-flight requests and
    find exactly the claimed create, not merely infer it from client failure.
    """

    def maintenance(self, scope: Scope) -> ContextManager[None]: ...
    def assert_admission(self, scope: Scope) -> None: ...
    def marker_fingerprints(self, scope: Scope) -> tuple[str, str]: ...
    def storage_observation(self, scope: Scope) -> tuple[str, tuple[int, int, int]]: ...
    def verify_saved(self, scope: Scope) -> None: ...
    def create_relay(self, scope: Scope) -> str: ...
    def verify_relay(self, scope: Scope, relay_id: str) -> None: ...
    def create_proxy(self, scope: Scope, relay_id: str) -> str: ...
    def verify_pair(self, scope: Scope, relay_id: str, proxy_id: str) -> None: ...
    def confirm_create_settled(self, scope: Scope, kind: str, relay_id: str, candidate_id: str) -> None: ...


def _scope(scope: Scope) -> None:
    if not isinstance(scope, Scope):
        raise Hold("COLD_SCOPE_INVALID")
    values = asdict(scope)
    release = values.pop("release_sha")
    minimum = values.pop("minimum_free_bytes")
    images = (values.pop("relay_image"), values.pop("proxy_image"))
    if (type(release) is not str or _SHA.fullmatch(release) is None
            or type(minimum) is not int or not 0 < minimum <= 2**60
            or any(type(v) is not str or _IMAGE.fullmatch(v) is None for v in images)
            or any(type(v) is not str or _HEX.fullmatch(v) is None for v in values.values())
            or scope.old_relay_id[:12] == scope.old_proxy_id[:12]):
        raise Hold("COLD_SCOPE_INVALID")


def _record(scope: Scope, record: Record, index: int) -> None:
    if not isinstance(record, Record) or record.phase != _PHASES[index]:
        raise Hold("COLD_JOURNAL_TRANSITION_INVALID")
    relay, proxy = record.relay_id, record.proxy_id
    if type(relay) is not str or type(proxy) is not str:
        raise Hold("COLD_JOURNAL_ID_INVALID")
    if ((index < 2 and (relay or proxy)) or (2 <= index < 4 and (not relay or proxy))
            or (index >= 4 and (not relay or not proxy))):
        raise Hold("COLD_JOURNAL_ID_INVALID")
    old = (scope.old_relay_id, scope.old_proxy_id)
    if any(_HEX.fullmatch(value) is None or any(value[:12] == prior[:12] for prior in old)
           for value in (relay, proxy) if value):
        raise Hold("COLD_JOURNAL_ID_INVALID")
    if relay and proxy and relay[:12] == proxy[:12]:
        raise Hold("COLD_JOURNAL_ID_INVALID")


def _encoded(scope: Scope, record: Record, previous: str) -> bytes:
    return (json.dumps({"schema": _SCHEMA, "scope": asdict(scope), "record": asdict(record),
                        "previous_sha256": previous}, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def _unique(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Hold("COLD_JOURNAL_DUPLICATE_KEY")
        result[key] = value
    return result


class Journal:
    """A root-only directory containing immutable, hash-chained phase files.

    The caller must open and authenticate the directory under maintenance locks.
    Partial files, unexpected files or changed scope cause HOLD; nothing is
    removed or overwritten. A failed create may require manual investigation.
    """

    phases = _PHASES

    def __init__(self, directory: int, scope: Scope):
        _scope(scope)
        self.directory, self.scope = directory, scope
        self._directory()

    def _directory(self) -> tuple[int, ...]:
        info = os.fstat(self.directory)
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or stat.S_IMODE(info.st_mode) != 0o700):
            raise Hold("COLD_JOURNAL_DIRECTORY_UNSAFE")
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid)

    def _names(self) -> list[str]:
        # A descriptor inherited across fork shares its directory offset.
        # Open a fresh file description so concurrent listdir calls cannot
        # consume each other's entries or mistake a populated journal for empty.
        expected = self._directory()
        names = sorted(files.listdir(self.directory))
        if self._directory() != expected:
            raise Hold("COLD_JOURNAL_CHANGED")
        return names

    def _encode(self, record: Record, previous: str) -> bytes:
        return _encoded(self.scope, record, previous)

    def _decode(self, raw: bytes, previous: str) -> Record:
        doc = json.loads(raw, object_pairs_hook=_unique)
        if (type(doc) is not dict or set(doc) != {"schema", "scope", "record", "previous_sha256"}
                or type(doc["schema"]) is not int or doc["schema"] != _SCHEMA
                or doc["scope"] != asdict(self.scope) or doc["previous_sha256"] != previous
                or type(doc["record"]) is not dict
                or set(doc["record"]) != {"phase", "relay_id", "proxy_id"}):
            raise Hold("COLD_JOURNAL_DRIFT")
        return Record(**doc["record"])

    def _validate_record(self, record: Record, index: int) -> None:
        _record(self.scope, record, index)

    def read(self) -> Record | None:
        before = self._directory()
        try:
            names = self._names()
            if names != [f"{index:02}.json" for index in range(len(names))] or len(names) > len(self.phases):
                raise Hold("COLD_JOURNAL_FILES_INVALID")
            previous, old, current, head = "", None, None, None
            for index, name in enumerate(names):
                raw = files.read(self.directory, name, mode=0o600, maximum=16384)
                current = self._decode(raw, previous)
                self._validate_record(current, index)
                if old and ((old.relay_id and old.relay_id != current.relay_id)
                            or (old.proxy_id and old.proxy_id != current.proxy_id)):
                    raise Hold("COLD_JOURNAL_ID_CHANGED")
                if raw != self._encode(current, previous):
                    raise Hold("COLD_JOURNAL_NONCANONICAL")
                previous = hashlib.sha256(raw).hexdigest()
                old = current
                head = raw
            if names:
                # A prior append may have failed after writing complete bytes
                # but before fsync. Make the accepted head durable before any
                # later Docker operation can be dispatched.
                fd = os.open(names[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.directory)
                try:
                    opened = os.fstat(fd)
                    os.fsync(fd)
                    after = os.fstat(fd)
                    named = os.stat(names[-1], dir_fd=self.directory, follow_symlinks=False)
                    identity = lambda info: (info.st_dev, info.st_ino, info.st_size, info.st_mode,
                                             info.st_uid, info.st_gid, info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)
                    if identity(opened) != identity(after) or identity(after) != identity(named):
                        raise Hold("COLD_JOURNAL_CHANGED")
                finally:
                    os.close(fd)
                os.fsync(self.directory)
                if files.read(self.directory, names[-1], mode=0o600, maximum=16384) != head:
                    raise Hold("COLD_JOURNAL_CHANGED")
            if self._directory() != before or self._names() != names:
                raise Hold("COLD_JOURNAL_CHANGED")
            return current
        except (OSError, ValueError, TypeError, UnicodeError) as exc:
            if isinstance(exc, Hold):
                raise
            raise Hold("COLD_JOURNAL_UNREADABLE") from None

    def append(self, expected: Record | None, value: Record) -> None:
        current = self.read()
        if current != expected:
            raise Hold("COLD_JOURNAL_CHANGED")
        index = 0 if current is None else self.phases.index(current.phase) + 1
        if index >= len(self.phases):
            raise Hold("COLD_JOURNAL_TRANSITION_INVALID")
        self._validate_record(value, index)
        if current and ((current.relay_id and current.relay_id != value.relay_id)
                        or (current.proxy_id and current.proxy_id != value.proxy_id)):
            raise Hold("COLD_JOURNAL_ID_CHANGED")
        previous = "" if current is None else hashlib.sha256(
            files.read(self.directory, f"{index-1:02}.json", mode=0o600, maximum=16384)).hexdigest()
        files.create(self.directory, f"{index:02}.json", self._encode(value, previous))
        if self.read() != value:
            raise Hold("COLD_JOURNAL_CHANGED")


def _checks(backend: Backend, scope: Scope) -> None:
    backend.assert_admission(scope)
    markers = backend.marker_fingerprints(scope)
    if type(markers) is not tuple or markers != (scope.markers_sha256, scope.capacity_identity_sha256):
        raise Hold("COLD_MARKER_SCOPE_DRIFT")
    storage = backend.storage_observation(scope)
    if (type(storage) is not tuple or len(storage) != 2 or storage[0] != scope.storage_topology_sha256
            or type(storage[1]) is not tuple or len(storage[1]) != 3
            or any(type(value) is not int or value < 0 for value in storage[1])):
        raise Hold("COLD_STORAGE_TOPOLOGY_DRIFT")
    if any(value < scope.minimum_free_bytes for value in storage[1]):
        raise Hold("COLD_STORAGE_RESERVE_UNAVAILABLE")
    backend.verify_saved(scope)


def stage(backend: Backend, journal: Journal) -> Record:
    """Create and verify one inert pair; never repeat an uncertain Docker call."""
    scope = journal.scope
    with backend.maintenance(scope):
        _checks(backend, scope)
        current = journal.read()
        if current is None:
            current = Record("PREPARED")
            journal.append(None, current)
        if current.phase in ("RELAY_CREATING", "PROXY_CREATING"):
            raise Hold("COLD_CREATE_OUTCOME_AMBIGUOUS")
        if current.phase == "PREPARED":
            _checks(backend, scope)
            intent = Record("RELAY_CREATING")
            journal.append(current, intent)
            try:
                _checks(backend, scope)
                relay_id = backend.create_relay(scope)
                created = Record("RELAY_CREATED", relay_id)
                _record(scope, created, 2)
                backend.verify_relay(scope, relay_id)
                _checks(backend, scope)
                journal.append(intent, created)
            except Exception as exc:
                raise Hold("COLD_CREATE_OUTCOME_AMBIGUOUS") from exc
            current = created
        if current.phase == "RELAY_CREATED":
            _checks(backend, scope)
            backend.verify_relay(scope, current.relay_id)
            intent = Record("PROXY_CREATING", current.relay_id)
            journal.append(current, intent)
            try:
                _checks(backend, scope)
                proxy_id = backend.create_proxy(scope, current.relay_id)
                created = Record("PAIR_CREATED", current.relay_id, proxy_id)
                _record(scope, created, 4)
                backend.verify_pair(scope, current.relay_id, proxy_id)
                _checks(backend, scope)
                journal.append(intent, created)
            except Exception as exc:
                raise Hold("COLD_CREATE_OUTCOME_AMBIGUOUS") from exc
            current = created
        if current.phase == "PAIR_CREATED":
            _checks(backend, scope)
            backend.verify_pair(scope, current.relay_id, current.proxy_id)
            staged = Record("STAGED", current.relay_id, current.proxy_id)
            journal.append(current, staged)
            current = staged
        if current.phase == "STAGED":
            _checks(backend, scope)
            backend.verify_pair(scope, current.relay_id, current.proxy_id)
        return current


def reconcile_created(backend: Backend, journal: Journal, *, candidate_id: str) -> Record:
    """Adopt a separately identified create, only after backend proves it settled.

    No absent-object retry, deletion, start, or automatic call is performed.
    The caller must explicitly invoke stage() again after reconciliation.
    """
    scope = journal.scope
    with backend.maintenance(scope):
        _checks(backend, scope)
        current = journal.read()
        if current is None or current.phase not in ("RELAY_CREATING", "PROXY_CREATING"):
            raise Hold("COLD_RECONCILIATION_NOT_REQUIRED")
        kind = "relay" if current.phase == "RELAY_CREATING" else "proxy"
        candidate = (Record("RELAY_CREATED", candidate_id) if kind == "relay"
                     else Record("PAIR_CREATED", current.relay_id, candidate_id))
        _record(scope, candidate, 2 if kind == "relay" else 4)
        backend.confirm_create_settled(scope, kind, current.relay_id, candidate_id)
        if kind == "relay":
            backend.verify_relay(scope, candidate_id)
        else:
            backend.verify_pair(scope, current.relay_id, candidate_id)
        _checks(backend, scope)
        journal.append(current, candidate)
        return candidate
