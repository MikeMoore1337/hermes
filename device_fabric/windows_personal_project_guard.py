"""Lease the mount-time Windows project guard while a dedicated terminal job exists."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import ntpath
import os
from pathlib import Path
import threading
import time

from device_fabric.windows_appcontainer_terminal import TerminalDenied, _Accounting
from device_fabric.windows_personal_project_limits import MAX_PROJECT_ROOTS

_PORT = r"\HermesProjectGuardV1"
_VOLUME_CHARS = 48
_POLICY_BYTES = 2 * (_VOLUME_CHARS + 8192)


class ProjectGuard:
    """Keep the original job handle valid until the watcher has exited.

    An unconfirmed release disconnects without acknowledging job shutdown.
    The driver then refuses to unload or admit a replacement session.
    """

    def __init__(self, roots: tuple[str, ...]):
        self._stop = threading.Event()
        self._watcher = None
        self._job = None
        self._port = wintypes.HANDLE()
        self._kernel = None
        phase = "initialize"
        try:
            if os.name != "nt" or not 1 <= len(roots) <= MAX_PROJECT_ROOTS:
                raise ValueError()
            kernel = ctypes.WinDLL("kernel32", use_last_error=True, winmode=0x800)
            kernel.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel.CloseHandle.restype = wintypes.BOOL
            self._volume_name = kernel.GetVolumeNameForVolumeMountPointW
            self._volume_name.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD]
            self._volume_name.restype = wintypes.BOOL
            self._volume_info = kernel.GetVolumeInformationW
            self._volume_info.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, wintypes.DWORD,
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
            self._volume_info.restype = wintypes.BOOL
            flt = ctypes.WinDLL("fltlib", winmode=0x800)
            connect = flt.FilterConnectCommunicationPort
            connect.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p,
                                wintypes.WORD, ctypes.c_void_p, ctypes.POINTER(wintypes.HANDLE)]
            connect.restype = ctypes.c_long
            self._send = flt.FilterSendMessage
            self._send.argtypes = [wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
                                   ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
            self._send.restype = ctypes.c_long
            self._kernel = kernel
            phase = "connect"
            status = connect(_PORT, 0, None, 0, None, ctypes.byref(self._port))
            if status != 0 or not self._port:
                phase = f"connect_{status & 0xFFFFFFFF:08x}"
                raise ValueError()

            phase = "read_policy"
            policy = self._request(1, _POLICY_BYTES).decode("utf-16-le")
            volume, paths = policy[:_VOLUME_CHARS], policy[_VOLUME_CHARS:]
            configured = paths[:-2].split("\0")
            if not paths.endswith("\0\0") or len(configured) != len(roots):
                raise ValueError()
            normalized = []
            mounts = set()
            for root in roots:
                phase = "resolve_root"
                # Windows normalizes aliases and casing in the actual namespace.
                drive, relative = ntpath.splitdrive(str(Path(root).resolve(strict=True)))
                if len(drive) != 2 or not relative.startswith("\\"):
                    raise ValueError()
                mounts.add(drive + "\\")
                normalized.append(relative)
            phase = "verify_roots"
            if sorted(configured) != sorted(normalized):
                raise ValueError()
            phase = "verify_volume"
            self._mounts, self._volume = tuple(sorted(mounts)), volume.casefold()
            if not self._volumes_online():
                raise ValueError()
        except Exception:
            self.close()
            raise TerminalDenied("personal_project_guard_unavailable_" + phase) from None

    def _request(self, command: int, capacity: int = 0) -> bytes:
        message = ctypes.c_ubyte(command)
        actual = wintypes.DWORD()
        result = ctypes.create_string_buffer(capacity) if capacity else None
        if (self._send(self._port, ctypes.byref(message), 1, result, capacity, ctypes.byref(actual)) != 0
                or actual.value > capacity):
            raise TerminalDenied("personal_project_guard_unavailable")
        return result.raw[:actual.value] if result is not None else b""

    def _volumes_online(self) -> bool:
        for mount in self._mounts:
            name = ctypes.create_unicode_buffer(_VOLUME_CHARS + 2)
            if not self._volume_name(mount, name, len(name)):
                return False
            if (not name.value.startswith("\\\\?\\Volume{") or not name.value.endswith("\\")
                    or ("\\??\\" + name.value[4:-1]).casefold() != self._volume):
                return False
            filesystem = ctypes.create_unicode_buffer(16)
            if (not self._volume_info(mount, None, 0, None, None, None, filesystem, len(filesystem))
                    or filesystem.value != "NTFS"):
                return False
        return True

    def arm(self, kernel, job) -> None:
        # The launcher has completed its scan under the initial rename freeze.
        if not self._volumes_online():
            raise TerminalDenied("personal_project_guard_unavailable")
        self._request(4)
        self._job = job
        self._job_kernel = kernel
        watcher = threading.Thread(target=self._watch, name="hermes-project-guard", daemon=True)
        watcher.start()
        self._watcher = watcher

    def _terminate(self) -> bool:
        if self._job is None:
            return True
        kernel = self._job_kernel
        try:
            accounting = _Accounting()
            if not kernel.QueryInformationJobObject(self._job, 1, ctypes.byref(accounting),
                                                    ctypes.sizeof(accounting), None):
                return False
            if accounting.active == 0:
                return True
            if not kernel.TerminateJobObject(self._job, 1):
                return False
            deadline = time.monotonic() + 5.0
            while kernel.QueryInformationJobObject(self._job, 1, ctypes.byref(accounting),
                                                    ctypes.sizeof(accounting), None):
                if accounting.active == 0:
                    return True
                if time.monotonic() >= deadline:
                    return False
                time.sleep(0.02)
        except Exception:
            pass
        return False

    def _watch(self) -> None:
        while not self._stop.wait(0.1):
            try:
                self._request(3)
                if not self._volumes_online():
                    self._request(5)
                    raise TerminalDenied("personal_project_guard_unavailable")
            except Exception:
                self._disconnect(self._terminate())
                return

    def _disconnect(self, empty: bool) -> None:
        if self._port:
            try:
                if empty:
                    self._request(2)
            except Exception:
                pass
            finally:
                self._kernel.CloseHandle(self._port)
                self._port = wintypes.HANDLE()

    def close(self) -> None:
        self._stop.set()
        if self._watcher is not None:
            self._watcher.join()
        if self._port:
            self._disconnect(self._terminate())
