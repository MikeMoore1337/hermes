"""Source-only Windows handle-bound *read/stat* helper for Hermes #454.

NOT deployed or exposed as MCP. Running this on the native Windows host
requires a separate owner approval for that exact process invocation.

The script takes only one of five owner-approved project identifiers and
a relative file path. It never writes, deletes, launches a subprocess, or
opens a network listener. Contents are emitted only on an explicit read.
Directory listing is bounded to the approved project root; no shell bridge.

Real Windows handles are checked for reparse points and compared against
the opened original-root handle using GetFinalPathNameByHandleW. A pure
lexical path check is not sufficient; do not bypass the handle checks.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
from ctypes import wintypes
import hashlib
import json
import ntpath
import os
import re
import sys
import time

from device_fabric.native_effect_grants import windows_reserved_component
from device_fabric.native_list_pages import PAGE_SIZE, SCAN_LIMIT, SCAN_SECONDS, page
from control_center.native_windows_policy import (READ_ROOTS, SENSITIVE_STEM,
                                                  classify_native_request)

MAX_FILE_BYTES = 256 * 1024
MAX_PATH_LENGTH = 1024
MAX_LIST_ENTRIES = PAGE_SIZE
MAX_SCAN_ENTRIES = SCAN_LIMIT
# The project root's own ancestors plus up to 64 search path components.
MAX_LIST_ANCESTORS = 80
ALLOWED_EXTENSIONS = frozenset({
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs",
    ".md", ".mdx", ".txt", ".json", ".toml", ".yaml", ".yml",
    ".html", ".css", ".scss", ".sql", ".sh", ".ps1",
    ".go", ".rs", ".c", ".h", ".cpp", ".cs", ".xml",
})
DENIED_COMPONENTS = frozenset({
    ".git", ".hg", ".svn", ".ssh", ".aws", ".gnupg", "secrets",
    ".secrets", ".vault", "vault", "private-vault", "node_modules",
    "__pycache__", ".terraform", ".next", ".cache",
})
DENIED_NAMES = frozenset({"id_rsa", "id_ed25519", "credentials", "config.local"})
DENIED_SUFFIXES = (".pem", ".key", ".p12", ".pfx", ".kdbx", ".sqlite", ".sqlite3", ".db")

FILE_ATTRIBUTE_DIRECTORY = 0x10
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
FILE_FLAG_OPEN_REPARSE_POINT = 0x00200000
FILE_FLAG_BACKUP_SEMANTICS = 0x02000000
FILE_READ_ATTRIBUTES = 0x80
FILE_READ_DATA = 0x1  # FILE_LIST_DIRECTORY for directories
GENERIC_READ = 0x80000000
OPEN_EXISTING = 3
FILE_SHARE_READ = 0x1
FILE_SHARE_WRITE = 0x2
FILE_SHARE_DELETE = 0x4
_isolated_volume_map: dict[str, str] | None = None


class NativeReadRefused(Exception):
    """Bounded generic refusal; do not leak paths or secrets."""


def build_request(project: str, relative: str, operation: str) -> tuple[str, str]:
    """Validate user-supplied relative path. This is only the FIRST gate."""
    if project not in READ_ROOTS or operation not in {"read", "stat"}:
        raise NativeReadRefused("unknown_project_or_action")
    if not isinstance(relative, str) or len(relative) > MAX_PATH_LENGTH:
        raise NativeReadRefused("unsafe_relative_path")
    if relative:
        if relative.startswith("\\") or "/" in relative or "\x00" in relative:
            raise NativeReadRefused("unsafe_relative_path")
        pieces = relative.split("\\")
        if any(not part or part in {".", ".."} or part.endswith((" ", "."))
               or ":" in part or any(ord(c) < 32 for c in part)
               or windows_reserved_component(part) for part in pieces):
            raise NativeReadRefused("unsafe_relative_path")
        lowered = [p.casefold() for p in pieces]
        if any(p in DENIED_COMPONENTS or p.startswith(".env.")
               or p in DENIED_NAMES or SENSITIVE_STEM.match(p) for p in lowered):
            raise NativeReadRefused("protected_project_content")
        if lowered[-1].endswith(DENIED_SUFFIXES):
            raise NativeReadRefused("protected_project_content")
    if operation == "read" and (
        not relative or ntpath.splitext(relative)[1].lower() not in ALLOWED_EXTENSIONS
    ):
        raise NativeReadRefused("unsupported_read_file_type")
    path = ntpath.join(READ_ROOTS[project], relative) if relative else READ_ROOTS[project]
    policy = classify_native_request(path, "read" if operation == "read" else "stat")
    if policy.status != "read_policy_approved" or policy.project != project:
        raise NativeReadRefused("path_not_in_approved_scope")
    return READ_ROOTS[project], path


class FileTime(ctypes.Structure):
    _fields_ = [("dwLowDateTime", wintypes.DWORD),
                ("dwHighDateTime", wintypes.DWORD)]


class ByHandleFileInformation(ctypes.Structure):
    _fields_ = [
        ("dwFileAttributes", wintypes.DWORD),
        ("ftCreationTime", FileTime),
        ("ftLastAccessTime", FileTime),
        ("ftLastWriteTime", FileTime),
        ("dwVolumeSerialNumber", wintypes.DWORD),
        ("nFileSizeHigh", wintypes.DWORD),
        ("nFileSizeLow", wintypes.DWORD),
        ("nNumberOfLinks", wintypes.DWORD),
        ("nFileIndexHigh", wintypes.DWORD),
        ("nFileIndexLow", wintypes.DWORD),
    ]


def canonical_windows_path(value: str) -> str:
    """Compare DOS final paths, refusing Win32 device and UNC namespace."""
    if not value.startswith("\\\\?\\") or value.startswith("\\\\?\\UNC\\"):
        raise NativeReadRefused("unexpected_windows_namespace")
    path = value[4:]
    if not re.match(r"^[A-Za-z]:\\", path):
        raise NativeReadRefused("unexpected_windows_namespace")
    return ntpath.normcase(ntpath.normpath(path))


def _winapi():
    if os.name != "nt":
        raise NativeReadRefused("native_windows_required")
    api = ctypes.WinDLL("kernel32", use_last_error=True)
    api.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD,
        wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD,
        wintypes.HANDLE]
    api.CreateFileW.restype = wintypes.HANDLE
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL
    api.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(ByHandleFileInformation)]
    api.GetFileInformationByHandle.restype = wintypes.BOOL
    api.GetFinalPathNameByHandleW.argtypes = [
        wintypes.HANDLE, wintypes.LPWSTR, wintypes.DWORD, wintypes.DWORD]
    api.GetFinalPathNameByHandleW.restype = wintypes.DWORD
    api.ReadFile.argtypes = [wintypes.HANDLE, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
    api.ReadFile.restype = wintypes.BOOL
    return api


class _DirectoryWatch:
    """Fail a pathname-based scan if its directory changes while scanning."""

    def __init__(self, path: str):
        api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.FindFirstChangeNotificationW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL, wintypes.DWORD]
        api.FindFirstChangeNotificationW.restype = wintypes.HANDLE
        api.FindCloseChangeNotification.argtypes = [wintypes.HANDLE]
        api.FindCloseChangeNotification.restype = wintypes.BOOL
        api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
        api.WaitForSingleObject.restype = wintypes.DWORD
        # The listing exposes names and kinds, not file contents or metadata.
        # Name events catch create, delete and rename without spurious delayed
        # file-write notifications from changes completed before this scan.
        handle = api.FindFirstChangeNotificationW(path, False, 0x1 | 0x2)
        if handle == ctypes.c_void_p(-1).value or not handle:
            raise NativeReadRefused("directory_watch_unavailable")
        self._api, self._handle = api, handle

    def unchanged(self) -> bool:
        # WAIT_TIMEOUT is the only successful no-change result; all other
        # statuses, including errors and signalled notifications, deny.
        return self._api.WaitForSingleObject(self._handle, 0) == 258

    def close(self) -> None:
        if self._handle is not None:
            handle, self._handle = self._handle, None
            if not self._api.FindCloseChangeNotification(handle):
                raise NativeReadRefused("directory_watch_unavailable")


def _opened(api, path: str, *, content: bool, lock_rename: bool = False):
    flags = FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
    access = GENERIC_READ if content else FILE_READ_ATTRIBUTES
    # Keep a content read stable while another process wants to write or rename.
    shares = FILE_SHARE_READ
    if not content:
        shares |= FILE_SHARE_WRITE
    if lock_rename:
        # Attribute-only handles do not enforce the deny-delete share on Windows.
        access |= FILE_READ_DATA
    elif not content:
        shares |= FILE_SHARE_DELETE
    h = api.CreateFileW(path, access, shares,
        None, OPEN_EXISTING, flags, None)
    if h == ctypes.c_void_p(-1).value:
        if content and getattr(ctypes, "get_last_error", lambda: 0)() == 32:
            raise NativeReadRefused("file_busy")
        raise NativeReadRefused("open_denied")
    return h


def _opened_relative(parent, relative: str, *, content: bool, lock_rename: bool = False):
    """Open below a trusted directory handle without reparsing any component."""
    if (not relative or relative.startswith("\\") or "/" in relative or ":" in relative
        or "\x00" in relative or any(part in ("", ".", "..") for part in relative.split("\\"))):
        raise NativeReadRefused("relative_open_denied")
    class UnicodeString(ctypes.Structure):
        _fields_ = [("Length", wintypes.USHORT), ("MaximumLength", wintypes.USHORT),
                    ("Buffer", ctypes.c_void_p)]
    class ObjectAttributes(ctypes.Structure):
        _fields_ = [("Length", wintypes.DWORD), ("RootDirectory", wintypes.HANDLE),
                    ("ObjectName", ctypes.POINTER(UnicodeString)), ("Attributes", wintypes.DWORD),
                    ("SecurityDescriptor", ctypes.c_void_p), ("SecurityQualityOfService", ctypes.c_void_p)]
    class IoStatusBlock(ctypes.Structure):
        _fields_ = [("Status", ctypes.c_void_p), ("Information", ctypes.c_size_t)]
    encoded = relative.encode("utf-16-le", errors="strict")
    if len(encoded) > 32764:
        raise NativeReadRefused("relative_open_denied")
    text = ctypes.create_string_buffer(encoded + b"\x00\x00")
    name = UnicodeString(len(encoded), len(encoded) + 2, ctypes.cast(text, ctypes.c_void_p))
    attributes = ObjectAttributes(ctypes.sizeof(ObjectAttributes), parent, ctypes.pointer(name),
                                  0x1040, None, None)  # OBJ_DONT_REPARSE | OBJ_CASE_INSENSITIVE
    native_api = ctypes.WinDLL("ntdll", use_last_error=True)
    native_api.NtCreateFile.argtypes = [ctypes.POINTER(wintypes.HANDLE), wintypes.DWORD,
        ctypes.POINTER(ObjectAttributes), ctypes.POINTER(IoStatusBlock), ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD]
    native_api.NtCreateFile.restype = ctypes.c_long
    native_api.RtlNtStatusToDosError.argtypes = [ctypes.c_long]
    result = wintypes.HANDLE()
    status_block = IoStatusBlock()
    access = (GENERIC_READ if content else FILE_READ_ATTRIBUTES) | 0x100000  # SYNCHRONIZE
    shares = FILE_SHARE_READ
    if not content:
        shares |= FILE_SHARE_WRITE
    if lock_rename:
        access |= FILE_READ_DATA
    elif not content:
        shares |= FILE_SHARE_DELETE
    status = native_api.NtCreateFile(ctypes.byref(result), access, ctypes.byref(attributes),
        ctypes.byref(status_block), None, 0, shares, 1, 0x20, None, 0)  # FILE_OPEN, synchronous
    if status != 0 or not result.value:
        if result.value:
            ctypes.WinDLL("kernel32").CloseHandle(result)
        if content and native_api.RtlNtStatusToDosError(status) == 32:
            raise NativeReadRefused("file_busy")
        raise NativeReadRefused("relative_open_denied")
    return result.value


def _directory_entries(api, handle):
    """Enumerate the locked directory handle; no pathname iterator is used."""
    class FileIdBothDirectoryInfo(ctypes.Structure):
        _fields_ = [("next", wintypes.DWORD), ("index", wintypes.DWORD),
                    ("times_sizes", ctypes.c_int64 * 6), ("attributes", wintypes.DWORD),
                    ("name_length", wintypes.DWORD), ("ea_size", wintypes.DWORD),
                    ("short_length", ctypes.c_char), ("short_name", ctypes.c_wchar * 12),
                    ("file_id", ctypes.c_int64), ("name", ctypes.c_wchar * 1)]
    api.GetFileInformationByHandleEx.argtypes = [wintypes.HANDLE, ctypes.c_int,
                                               ctypes.c_void_p, wintypes.DWORD]
    api.GetFileInformationByHandleEx.restype = wintypes.BOOL
    buffer = ctypes.create_string_buffer(65536)
    info_class = 11  # FileIdBothDirectoryRestartInfo
    while True:
        ctypes.memset(buffer, 0, len(buffer))
        if not api.GetFileInformationByHandleEx(handle, info_class, buffer, len(buffer)):
            if ctypes.get_last_error() == 18:  # ERROR_NO_MORE_FILES
                return
            raise NativeReadRefused("enumeration_unavailable")
        info_class = 10  # FileIdBothDirectoryInfo
        offset = 0
        while True:
            if offset + ctypes.sizeof(FileIdBothDirectoryInfo) > len(buffer):
                raise NativeReadRefused("enumeration_unavailable")
            info = FileIdBothDirectoryInfo.from_buffer_copy(buffer, offset)
            start = offset + FileIdBothDirectoryInfo.name.offset
            end = start + info.name_length
            if (not 0 < info.name_length <= 510 or info.name_length % 2 or end > len(buffer)
                or (info.next and (offset + info.next < end or offset + info.next >= len(buffer)))):
                raise NativeReadRefused("enumeration_unavailable")
            name = ctypes.string_at(ctypes.addressof(buffer) + start, info.name_length).decode("utf-16-le", errors="strict")
            if name not in (".", ".."):
                yield name, info.attributes, info.file_id & 0xFFFFFFFFFFFFFFFF
            if not info.next:
                break
            offset += info.next


def _metadata(api, h):
    info = ByHandleFileInformation()
    if not api.GetFileInformationByHandle(h, ctypes.byref(info)):
        raise NativeReadRefused("metadata_denied")
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT:
        raise NativeReadRefused("reparse_point_denied")
    return info


def _handle_name(api, h, flags: int) -> str:
    buf = ctypes.create_unicode_buffer(32768)
    n = api.GetFinalPathNameByHandleW(h, buf, len(buf), flags)
    if n == 0 or n >= len(buf):
        raise NativeReadRefused("final_path_unavailable")
    return buf.value


def prepare_isolated_volume_map(paths: list[str]) -> str:
    """The trusted broker proves DOS and NT names on the same live handles."""
    api = _winapi()
    volumes = {}
    for path in paths:
        expected = ntpath.normcase(ntpath.normpath(path))
        drive, tail = ntpath.splitdrive(expected)
        if not re.fullmatch(r"[a-z]:", drive) or not tail.startswith("\\"):
            raise NativeReadRefused("volume_path_denied")
        handle = _opened(api, path, content=False)
        try:
            if not _metadata(api, handle).dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY:
                raise NativeReadRefused("volume_path_denied")
            if canonical_windows_path(_handle_name(api, handle, 0)) != expected:
                raise NativeReadRefused("volume_path_denied")
            name = ntpath.normcase(_handle_name(api, handle, 2))
            match = re.fullmatch(r"(\\device\\harddiskvolume[0-9]+)(\\.*)", name)
            if not match or match[2] != tail:
                raise NativeReadRefused("volume_path_denied")
            if drive in volumes and volumes[drive] != match[1]:
                raise NativeReadRefused("volume_path_denied")
            volumes[drive] = match[1]
        finally:
            api.CloseHandle(handle)
    if not volumes or len(set(volumes.values())) != len(volumes):
        raise NativeReadRefused("volume_path_denied")
    return json.dumps(volumes, sort_keys=True, separators=(",", ":"))


def configure_isolated_volume_map(raw: str, paths: list[str]) -> None:
    """Called only in the verified, service-bound AppContainer child."""
    global _isolated_volume_map
    if _isolated_volume_map is not None or not isinstance(raw, str) or not 1 <= len(raw) <= 512:
        raise NativeReadRefused("volume_path_denied")
    expected = {ntpath.splitdrive(ntpath.normcase(path))[0] for path in paths}
    volumes = json.loads(raw)
    if (type(volumes) is not dict or set(volumes) != expected or not volumes
        or any(type(value) is not str or not re.fullmatch(r"\\device\\harddiskvolume[0-9]+", value)
               for value in volumes.values()) or len(set(volumes.values())) != len(volumes)
        or raw != json.dumps(volumes, sort_keys=True, separators=(",", ":"))):
        raise NativeReadRefused("volume_path_denied")
    _isolated_volume_map = volumes


def _final_path(api, h):
    if _isolated_volume_map is None:
        return canonical_windows_path(_handle_name(api, h, 0))
    # Mount Manager is inaccessible in an AppContainer. The full normalized
    # NT name includes the volume identity; only a broker-verified mapping
    # may convert it to the existing DOS-path contract.
    name = ntpath.normcase(_handle_name(api, h, 2))
    for drive, device in _isolated_volume_map.items():
        if name.startswith(device + "\\"):
            return drive + name[len(device):]
    raise NativeReadRefused("volume_path_denied")


def _read_file_handle(api, handle, *, initial_size: int) -> bytes:
    if initial_size > MAX_FILE_BYTES:
        raise NativeReadRefused("file_too_large")
    chunks = []
    total = 0
    while total <= MAX_FILE_BYTES:
        room = min(65536, MAX_FILE_BYTES + 1 - total)
        buf = ctypes.create_string_buffer(room)
        count = wintypes.DWORD(0)
        if not api.ReadFile(handle, buf, room, ctypes.byref(count), None):
            raise NativeReadRefused("read_denied")
        if count.value == 0:
            return b"".join(chunks)
        total += count.value
        if total > MAX_FILE_BYTES:
            raise NativeReadRefused("file_too_large")
        chunks.append(buf.raw[:count.value])
    raise NativeReadRefused("file_too_large")


def _read_verified_handle(api, target, info, resolved: str) -> bytes:
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY or info.nNumberOfLinks != 1:
        raise NativeReadRefused("file_read_denied")
    size = (info.nFileSizeHigh << 32) | info.nFileSizeLow
    body = _read_file_handle(api, target, initial_size=size)
    final_info = _metadata(api, target)
    if final_info.nNumberOfLinks != 1:
        raise NativeReadRefused("hardlink_denied")
    if (_final_path(api, target) != resolved or len(body) != size
        or (final_info.nFileSizeHigh, final_info.nFileSizeLow) != (info.nFileSizeHigh, info.nFileSizeLow)
        or (final_info.ftLastWriteTime.dwHighDateTime, final_info.ftLastWriteTime.dwLowDateTime)
            != (info.ftLastWriteTime.dwHighDateTime, info.ftLastWriteTime.dwLowDateTime)):
        raise NativeReadRefused("file_changed_during_read")
    return body


def handle_native_request(project: str, relative: str, operation: str) -> dict:
    """Use only verified live handles; no second path-based file open."""
    root, requested = build_request(project, relative, operation)
    api = _winapi()
    root_handle = _opened(api, root, content=False, lock_rename=True)
    try:
        root_info = _metadata(api, root_handle)
        if not root_info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY:
            raise NativeReadRefused("root_not_directory")
        root_final = _final_path(api, root_handle)
        if root_final != ntpath.normcase(ntpath.normpath(root)):
            raise NativeReadRefused("root_redirected")
        # Keep root handle open so its physical identity is stable while
        # the target is opened and checked.
        if _isolated_volume_map is not None:
            target = (_opened_relative(root_handle, relative, content=operation == "read")
                      if relative else root_handle)
        else:
            target = _opened(api, requested, content=operation == "read")
        try:
            info = _metadata(api, target)
            resolved = _final_path(api, target)
            if resolved != ntpath.normcase(ntpath.normpath(requested)) or not (
                resolved == root_final or resolved.startswith(root_final + "\\")
            ):
                raise NativeReadRefused("target_redirected")
            is_directory = bool(info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            if not is_directory and info.nNumberOfLinks != 1:
                raise NativeReadRefused("hardlink_denied")
            size = (info.nFileSizeHigh << 32) | info.nFileSizeLow
            result = {"status": "ok", "project": project,
                      "relative": relative, "action": operation,
                      "kind": "directory" if is_directory else "file"}
            if operation == "stat":
                result["size_bytes"] = None if is_directory else size
                return result
            if is_directory:
                raise NativeReadRefused("directory_not_readable_as_file")
            body = _read_verified_handle(api, target, info, resolved)
            return {**result, "encoding": "base64",
                    "size_bytes": len(body),
                    "sha256": hashlib.sha256(body).hexdigest(),
                    "data": base64.b64encode(body).decode("ascii")}
        finally:
            if target != root_handle:
                api.CloseHandle(target)
    finally:
        api.CloseHandle(root_handle)



def handle_native_list(project: str, relative: str = "", *, cursor: str | None = None) -> dict:
    """Enumerate safe immediate code names within one approved project.

    No recursive walk, no file contents, no alternate host directories.
    Every ancestor, from the drive root through the requested directory, is
    held without FILE_SHARE_DELETE while the path-based iterator is open.
    Every returned entry is independently opened and handle-verified.
    """
    if _isolated_volume_map is not None:
        return _isolated_list(project, relative, cursor)
    root, requested = build_request(project, relative, "stat")
    drive, tail = ntpath.splitdrive(root)
    if (len(drive) != 2 or drive[1] != ':' or not ntpath.isabs(root)
        or ntpath.normpath(root) != root):
        raise NativeReadRefused("unsafe_project_root")
    parts = [part for part in tail.split('\\') if part]
    if relative:
        parts.extend(relative.split('\\'))
    if len(parts) + 1 > MAX_LIST_ANCESTORS:
        raise NativeReadRefused("directory_depth_limit")
    api = _winapi()
    handles = []
    watch = None
    try:
        path = drive + '\\'
        for part in [None, *parts]:
            if part is not None:
                path = ntpath.join(path, part)
            handle = _opened(api, path, content=False, lock_rename=True)
            handles.append(handle)
            info = _metadata(api, handle)
            if (not info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY
                or _final_path(api, handle) != ntpath.normcase(ntpath.normpath(path))):
                raise NativeReadRefused("directory_redirected")
        if ntpath.normcase(ntpath.normpath(path)) != ntpath.normcase(ntpath.normpath(requested)):
            raise NativeReadRefused("directory_redirected")
        resolved_root = ntpath.normcase(ntpath.normpath(root))
        watch = _DirectoryWatch(requested)
        visible = []
        scanned = 0
        deadline = time.monotonic() + SCAN_SECONDS
        try:
            with os.scandir(requested) as iterator:
                for entry in iterator:
                    scanned += 1
                    if scanned > MAX_SCAN_ENTRIES or time.monotonic() >= deadline:
                        raise NativeReadRefused("directory_too_large")
                    name = entry.name
                    if not isinstance(name, str):
                        continue
                    try:
                        # Reuse the EXACT path restrictions of the native
                        # read broker for each disclosed file or directory.
                        child_relative = relative + '\\' + name if relative else name
                        _, path = build_request(project, child_relative, "stat")
                        if entry.is_symlink() or (
                            hasattr(entry, "is_junction") and entry.is_junction()
                        ):
                            continue
                        candidate = _opened(api, path, content=False, lock_rename=True)
                        try:
                            child = _metadata(api, candidate)
                            expected = ntpath.normcase(ntpath.normpath(path))
                            if _final_path(api, candidate) != expected or (
                                not expected.startswith(resolved_root + "\\")
                            ):
                                continue
                            directory = bool(child.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                            if not directory and child.nNumberOfLinks != 1:
                                continue
                            if not directory and ntpath.splitext(name)[1].lower() not in ALLOWED_EXTENSIONS:
                                continue
                            visible.append({"name": name, "kind": "directory" if directory else "file"})
                        finally:
                            api.CloseHandle(candidate)
                    except (NativeReadRefused, OSError, ValueError):
                        # Exclude inaccessible/forbidden entries by name, never
                        # disclose details, resolve symlinks, or follow into them.
                        continue
        except (OSError, UnicodeError) as exc:
            raise NativeReadRefused("enumeration_unavailable") from exc
        visible.sort(key=lambda item: (item["name"].casefold(), item["name"]))
        if not watch.unchanged():
            raise NativeReadRefused("directory_changed")
        if cursor is not None:
            try:
                selected, next_cursor = page(visible, project, relative, cursor)
            except ValueError as exc:
                raise NativeReadRefused("invalid_page") from exc
            return {"status": "ok", "project": project, "relative": relative,
                    "action": "list", "kind": "directory", "entries": selected,
                    "truncated": bool(next_cursor), "next_cursor": next_cursor}
        return {
            "status": "ok", "project": project, "relative": relative,
            "action": "list", "kind": "directory",
            "entries": visible[:MAX_LIST_ENTRIES],
            "truncated": len(visible) > MAX_LIST_ENTRIES,
        }
    finally:
        try:
            if watch is not None:
                watch.close()
        finally:
            for handle in reversed(handles):
                api.CloseHandle(handle)



def _directory_snapshot(api, handle, deadline: float) -> list[tuple[str, int, int]]:
    entries = []
    for entry in _directory_entries(api, handle):
        if len(entries) >= MAX_SCAN_ENTRIES or time.monotonic() >= deadline:
            raise NativeReadRefused("directory_too_large")
        entries.append(entry)
    return sorted(entries, key=lambda entry: (entry[0].casefold(), entry[0]))


def _isolated_list(project: str, relative: str, cursor: str | None) -> dict:
    root, requested = build_request(project, relative, "stat")
    api = _winapi()
    root_handle = _opened(api, root, content=False, lock_rename=True)
    directory = root_handle
    try:
        root_final = ntpath.normcase(ntpath.normpath(root))
        if (not _metadata(api, root_handle).dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY
            or _final_path(api, root_handle) != root_final):
            raise NativeReadRefused("directory_redirected")
        if relative:
            directory = _opened_relative(root_handle, relative, content=False, lock_rename=True)
        if (not _metadata(api, directory).dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY
            or _final_path(api, directory) != ntpath.normcase(ntpath.normpath(requested))):
            raise NativeReadRefused("directory_redirected")
        deadline = time.monotonic() + SCAN_SECONDS
        snapshot = _directory_snapshot(api, directory, deadline)
        visible = []
        for name, attributes, file_id in snapshot:
            if time.monotonic() >= deadline:
                raise NativeReadRefused("directory_too_large")
            if attributes & FILE_ATTRIBUTE_REPARSE_POINT:
                continue
            try:
                child_relative = relative + "\\" + name if relative else name
                _, path = build_request(project, child_relative, "stat")
                candidate = _opened_relative(directory, name, content=False, lock_rename=True)
                try:
                    child = _metadata(api, candidate)
                    expected = ntpath.normcase(ntpath.normpath(path))
                    actual_id = (child.nFileIndexHigh << 32) | child.nFileIndexLow
                    if (actual_id != file_id or _final_path(api, candidate) != expected
                        or not expected.startswith(root_final + "\\")):
                        raise NativeReadRefused("directory_changed")
                    is_directory = bool(child.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
                    if not is_directory and (child.nNumberOfLinks != 1 or
                            ntpath.splitext(name)[1].lower() not in ALLOWED_EXTENSIONS):
                        continue
                    visible.append({"name": name, "kind": "directory" if is_directory else "file"})
                finally:
                    api.CloseHandle(candidate)
            except NativeReadRefused as error:
                if str(error) == "directory_changed":
                    raise
                continue
        if snapshot != _directory_snapshot(api, directory, deadline):
            raise NativeReadRefused("directory_changed")
        result = {"status": "ok", "project": project, "relative": relative,
                  "action": "list", "kind": "directory"}
        if cursor is not None:
            try:
                selected, next_cursor = page(visible, project, relative, cursor)
            except ValueError as exc:
                raise NativeReadRefused("invalid_page") from exc
            return {**result, "entries": selected, "next_cursor": next_cursor,
                    "truncated": bool(next_cursor)}
        return {**result, "entries": visible[:MAX_LIST_ENTRIES], "truncated": len(visible) > MAX_LIST_ENTRIES}
    finally:
        if directory != root_handle:
            api.CloseHandle(directory)
        api.CloseHandle(root_handle)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Owner-gated native Windows file reader")
    p.add_argument("--project", required=True, choices=sorted(READ_ROOTS))
    p.add_argument("--relative", required=True)
    p.add_argument("--operation", required=True, choices=("stat", "read"))
    args = p.parse_args(argv)
    try:
        result = handle_native_request(args.project, args.relative, args.operation)
    except (NativeReadRefused, OSError, ValueError):
        print(json.dumps({"status": "refused", "reason": "native_read_denied"}))
        return 2
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
