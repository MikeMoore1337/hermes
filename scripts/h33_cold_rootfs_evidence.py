"""Offline comparison of authenticated Docker export files, never extract or run.

A match describes only the visible archive entries. It is not proof of bind
contents, OverlayFS origin/inode continuity, omitted xattrs, network identity,
runtime health, or permission to remove anything. No Docker or host calls.
"""
from __future__ import annotations

import hashlib
import json
import posixpath
import tarfile
from dataclasses import dataclass
from typing import BinaryIO

_CHUNK = 1024 * 1024
_MAX_ARCHIVE = 8 * 1024**3
_MAX_ENTRIES = 200_000
_MAX_METADATA = 128 * 1024


class EvidenceHold(ValueError):
    """Fixed, redacted failure reason."""


@dataclass(frozen=True)
class RootfsEvidence:
    entries: int
    manifest_sha256: str


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise EvidenceHold(reason)


class _Bounded:
    """Limit individual parser reads, including extended TAR headers."""
    def __init__(self, source: BinaryIO):
        self.source = source

    def read(self, size: int = -1) -> bytes:
        _require(0 <= size <= _CHUNK, "ROOTFS_READ_LIMIT")
        return self.source.read(size)

    def seek(self, offset: int, whence: int = 0) -> int:
        return self.source.seek(offset, whence)

    def tell(self) -> int:
        return self.source.tell()


def _path(name: str) -> str:
    _require(type(name) is str and 0 < len(name) <= 4096 and
             not any(c in name for c in ("\0", "\n", "\r", "\\")),
             "ROOTFS_PATH_INVALID")
    if name.startswith("./"):
        name = name[2:]
    if name == "":
        name = "."
    _require(not name.startswith("/") and posixpath.normpath(name) == name and
             ".." not in name.split("/"), "ROOTFS_PATH_INVALID")
    return name


def _digest_regular(archive: tarfile.TarFile, entry: tarfile.TarInfo) -> str:
    digest = hashlib.sha256()
    stream = archive.extractfile(entry)
    _require(stream is not None, "ROOTFS_FILE_UNREADABLE")
    remaining = entry.size
    with stream:
        while remaining:
            chunk = stream.read(min(_CHUNK, remaining))
            _require(bool(chunk), "ROOTFS_FILE_TRUNCATED")
            digest.update(chunk)
            remaining -= len(chunk)
    return digest.hexdigest()


def inspect_export(source: BinaryIO) -> RootfsEvidence:
    """Read an uncompressed seekable TAR, retaining only fingerprints.

    Source identity, immutability and authentic Docker-export provenance must
    be verified separately. File contents and names are never returned.
    Exact timestamps and PAX metadata are deliberately not normalized away.
    """
    try:
        size = source.seek(0, 2)
        _require(1024 <= size <= _MAX_ARCHIVE and size % 512 == 0,
                 "ROOTFS_ARCHIVE_SIZE")
        source.seek(0)
        rows = {}
        hardlinks = {}
        types = {}
        with tarfile.open(fileobj=_Bounded(source), mode="r:") as archive:
            for entry in archive:
                _require(len(rows) < _MAX_ENTRIES, "ROOTFS_ENTRY_LIMIT")
                name = _path(entry.name)
                _require(name not in rows, "ROOTFS_DUPLICATE_PATH")
                _require(entry.type in (tarfile.REGTYPE, tarfile.AREGTYPE,
                         tarfile.DIRTYPE, tarfile.SYMTYPE, tarfile.LNKTYPE)
                         and entry.sparse is None, "ROOTFS_TYPE_UNSUPPORTED")
                _require(0 <= entry.size <= size and
                         entry.offset_data + entry.size <= size,
                         "ROOTFS_MEMBER_SIZE")
                _require(entry.isreg() or entry.size == 0, "ROOTFS_MEMBER_SIZE")
                if name == ".":
                    _require(entry.isdir(), "ROOTFS_PATH_INVALID")
                metadata = dict(entry.pax_headers)
                _require(not any(key.startswith("GNU.sparse") for key in metadata),
                         "ROOTFS_TYPE_UNSUPPORTED")
                payload = None
                if entry.isreg():
                    payload = _digest_regular(archive, entry)
                elif entry.islnk():
                    payload = _path(entry.linkname)
                    hardlinks[name] = payload
                elif entry.issym():
                    payload = entry.linkname
                row = [name, entry.type.hex(), entry.mode, entry.uid, entry.gid,
                       entry.uname, entry.gname, entry.mtime, entry.size,
                       metadata, payload]
                encoded = json.dumps(row, ensure_ascii=True, sort_keys=True,
                                     separators=(",", ":"), allow_nan=False).encode("ascii")
                _require(len(encoded) <= _MAX_METADATA, "ROOTFS_METADATA_LIMIT")
                rows[name] = hashlib.sha256(encoded).digest()
                types[name] = entry.type
            end = archive.offset
        _require(size - end >= 1024, "ROOTFS_END_MARKER_MISSING")
        source.seek(end)
        while source.tell() < size:
            block = source.read(min(_CHUNK, size - source.tell()))
            _require(bool(block) and not any(block), "ROOTFS_TRAILING_DATA")
        for path, target in hardlinks.items():
            _require(path != target and types.get(target) in
                     (tarfile.REGTYPE, tarfile.AREGTYPE), "ROOTFS_HARDLINK_UNSUPPORTED")
        for name in rows:
            ancestor = posixpath.dirname(name)
            while ancestor and ancestor != ".":
                _require(ancestor not in types or types[ancestor] == tarfile.DIRTYPE,
                         "ROOTFS_PARENT_NOT_DIRECTORY")
                ancestor = posixpath.dirname(ancestor)
        _require(bool(rows), "ROOTFS_EMPTY")
        digest = hashlib.sha256()
        for name in sorted(rows):
            digest.update(rows[name])
        return RootfsEvidence(len(rows), digest.hexdigest())
    except EvidenceHold:
        raise
    except (OSError, EOFError, ValueError, TypeError, OverflowError, tarfile.TarError):
        raise EvidenceHold("ROOTFS_ARCHIVE_UNREADABLE") from None


def compare_exports(original: BinaryIO, reconstructed: BinaryIO) -> RootfsEvidence:
    """Hold on any visible difference; never return a deletion admission."""
    _require(original is not reconstructed, "ROOTFS_SAME_STREAM")
    before = inspect_export(original)
    after = inspect_export(reconstructed)
    _require(before == after, "ROOTFS_VISIBLE_EXPORT_DRIFT")
    return before
