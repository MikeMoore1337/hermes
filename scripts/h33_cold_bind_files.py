"""Durable, fail-closed staging for three approved cold-recovery bind files.

No CLI or host adapter is provided. Callers must authenticate the manifest and
escrow provenance, bind the correct directories to these descriptors, hold the
required locks, exclude competing writers, reserve space and obtain owner
approval. A partial target is left intact and is never automatically retried.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import posixpath
import re
import stat

from scripts import h33_wss_files as files
from scripts.h33_wss_transaction import Hold

_DIGEST = re.compile(r"[a-f0-9]{64}\Z")
_ID = re.compile(r"[a-f0-9]{64}\Z")
_NAME = re.compile(r"source-[0-9]{2}\.bin\Z")


@dataclass(frozen=True, repr=False)
class StagedBindSet:
    """Mapping keys are private host paths; never include them in repr/logs."""

    source_to_name: dict[str, str]

    def __repr__(self) -> str:
        return "<StagedBindSet: HOST_ADMISSION_REQUIRED>"


def _require(condition: object, reason: str) -> None:
    if not condition:
        raise Hold(reason)


def _directory(fd: int) -> tuple[int, ...]:
    info = os.fstat(fd)
    _require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
             and stat.S_IMODE(info.st_mode) == 0o700, "COLD_BIND_DIRECTORY_UNSAFE")
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid, info.st_nlink)


def _absolute(path: object) -> bool:
    return bool(isinstance(path, str) and path.startswith("/") and not path.startswith("//")
                and path != "/" and len(path) <= 4096 and not any(ch in path for ch in "\0\r\n")
                and posixpath.normpath(path) == path)


def _unique_pairs(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        _require(key not in result, "COLD_BIND_DUPLICATE_KEY")
        result[key] = value
    return result


def _inspect(source: int, expected_manifest_sha: str, expected_escrow_sha: str,
             allowed_ids: tuple[str, ...]) -> tuple[dict, list[tuple[str, str, bytes, int]]]:
    _require(type(expected_manifest_sha) is str and _DIGEST.fullmatch(expected_manifest_sha)
             and type(expected_escrow_sha) is str and _DIGEST.fullmatch(expected_escrow_sha)
             and type(allowed_ids) is tuple and len(allowed_ids) == 24
             and all(type(value) is str and _ID.fullmatch(value) for value in allowed_ids)
             and len(set(allowed_ids)) == 24, "COLD_BIND_SCOPE_INVALID")
    directory = _directory(source)
    raw = files.read(source, "manifest.json", mode=0o600, maximum=1048576)
    _require(hashlib.sha256(raw).hexdigest() == expected_manifest_sha, "COLD_BIND_MANIFEST_DRIFT")
    try:
        document = json.loads(raw, object_pairs_hook=_unique_pairs)
    except (ValueError, TypeError, UnicodeError):
        raise Hold("COLD_BIND_MANIFEST_INVALID") from None
    _require(type(document) is dict and set(document) == {"schema", "source_escrow_sha256", "files"}
             and type(document["schema"]) is int and document["schema"] == 1
             and document["source_escrow_sha256"] == expected_escrow_sha
             and type(document["files"]) is list and len(document["files"]) == 3, "COLD_BIND_MANIFEST_INVALID")
    names, sources, references, records = {"manifest.json"}, set(), set(), []
    expected_fields = {"file", "source", "references", "sha256", "size", "device", "inode", "links", "uid", "gid",
                       "mode", "mtime_ns", "ctime_ns", "xattrs_base64"}
    for item in document["files"]:
        _require(type(item) is dict and set(item) == expected_fields, "COLD_BIND_MANIFEST_INVALID")
        name, source_path = item["file"], item["source"]
        _require(type(name) is str and _NAME.fullmatch(name) and name not in names
                 and _absolute(source_path) and source_path not in sources
                 and type(item["sha256"]) is str and _DIGEST.fullmatch(item["sha256"])
                 and type(item["size"]) is int and 0 < item["size"] <= 1048576
                 and all(type(item[key]) is int and item[key] >= 0 for key in
                         ("device", "inode", "links", "uid", "gid", "mode", "mtime_ns", "ctime_ns"))
                 and item["device"] > 0 and item["inode"] > 0 and item["mtime_ns"] <= 2**63 - 1
                 and item["uid"] == item["gid"] == 0 and item["links"] == 1 and item["mode"] == 0o444
                 and item["xattrs_base64"] == {} and type(item["references"]) is list
                 and 1 <= len(item["references"]) <= 24,
                 "COLD_BIND_MANIFEST_INVALID")
        for ref in item["references"]:
            _require(type(ref) is list and len(ref) == 2 and ref[0] in allowed_ids and _absolute(ref[1])
                     and tuple(ref) not in references, "COLD_BIND_REFERENCE_INVALID")
            references.add(tuple(ref))
        data = files.read(source, name, mode=0o600, maximum=1048576)
        _require(len(data) == item["size"] and hashlib.sha256(data).hexdigest() == item["sha256"],
                 "COLD_BIND_CONTENT_DRIFT")
        names.add(name)
        sources.add(source_path)
        records.append((source_path, name, data, item["mtime_ns"]))
    _require(names == {"manifest.json", "source-01.bin", "source-02.bin", "source-03.bin"}
             and len(references) == 24 and sum(len(record[2]) for record in records) <= 1048576
             and set(files.listdir(source)) == names and _directory(source) == directory
             and files.read(source, "manifest.json", mode=0o600, maximum=1048576) == raw,
             "COLD_BIND_MANIFEST_DRIFT")
    return document, records


def _validate_target(target: int, records: list[tuple[str, str, bytes, int]]) -> None:
    expected_names = {name for _, name, _, _ in records}
    _require(set(files.listdir(target)) == expected_names, "COLD_BIND_TARGET_INCOMPLETE")
    for _, name, value, mtime_ns in records:
        def identity(info):
            return (info.st_dev, info.st_ino, info.st_size, info.st_mode, info.st_uid, info.st_gid,
                    info.st_nlink, info.st_mtime_ns, info.st_ctime_ns)
        before = os.stat(name, dir_fd=target, follow_symlinks=False)
        restored = files.read(target, name, mode=0o444, maximum=1048576)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=target)
        try:
            info = os.fstat(fd)
            _require(restored == value and info.st_mtime_ns == mtime_ns
                     and identity(before) == identity(info)
                     == identity(os.stat(name, dir_fd=target, follow_symlinks=False)), "COLD_BIND_TARGET_DRIFT")
            _require(not os.listxattr(fd), "COLD_BIND_TARGET_XATTR_DRIFT")
            _require(identity(info) == identity(os.fstat(fd))
                     == identity(os.stat(name, dir_fd=target, follow_symlinks=False)), "COLD_BIND_TARGET_DRIFT")
        finally:
            os.close(fd)


def stage(source: int, target: int, *, expected_manifest_sha: str, expected_escrow_sha: str,
          allowed_ids: tuple[str, ...]) -> StagedBindSet:
    """Stage three files once; any partial destination is retained on HOLD."""
    source_identity, target_identity = _directory(source), _directory(target)
    _require(source_identity[:2] != target_identity[:2] and not files.listdir(target), "COLD_BIND_TARGET_NOT_EMPTY")
    _, records = _inspect(source, expected_manifest_sha, expected_escrow_sha, allowed_ids)
    _require(_directory(source) == source_identity and _directory(target) == target_identity
             and not files.listdir(target), "COLD_BIND_DIRECTORY_DRIFT")
    for _, name, value, mtime_ns in records:
        files.create(target, name, value, mode=0o444)
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=target)
        try:
            before = os.fstat(fd)
            named = os.stat(name, dir_fd=target, follow_symlinks=False)
            _require((before.st_dev, before.st_ino) == (named.st_dev, named.st_ino), "COLD_BIND_TARGET_DRIFT")
            os.utime(fd, ns=(before.st_atime_ns, mtime_ns))
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(target)
    _require(_directory(source) == source_identity and _directory(target) == target_identity,
             "COLD_BIND_DIRECTORY_DRIFT")
    _inspect(source, expected_manifest_sha, expected_escrow_sha, allowed_ids)
    _validate_target(target, records)
    return StagedBindSet({source_path: name for source_path, name, _, _ in records})


def verify_staged(source: int, target: int, *, expected_manifest_sha: str, expected_escrow_sha: str,
                  allowed_ids: tuple[str, ...]) -> StagedBindSet:
    """Reopen all staged files; no mutation or repair of incomplete state."""
    source_identity, target_identity = _directory(source), _directory(target)
    _require(source_identity[:2] != target_identity[:2], "COLD_BIND_DIRECTORY_UNSAFE")
    _, records = _inspect(source, expected_manifest_sha, expected_escrow_sha, allowed_ids)
    _validate_target(target, records)
    _require(_directory(source) == source_identity and _directory(target) == target_identity,
             "COLD_BIND_DIRECTORY_DRIFT")
    return StagedBindSet({source_path: name for source_path, name, _, _ in records})
