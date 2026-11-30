"""Short-lived OS handles for process selections; never reopen a PID to kill."""
from __future__ import annotations

import ntpath
import os
import re
import secrets
import select
import signal
import threading
import time
from typing import Any

MAX_PINS = 256
PIN_SECONDS = 30.0
CAPTURE_SECONDS = 2.0
ROW = re.compile(r'^PID: ([0-9]{1,10}), Command: .*?, CPU: ([^,]+), Memory: (.*)$')


def _linux_pin(pid: int) -> tuple[int, str] | None:
    if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
        return None
    fd = None
    try:
        # Do not reserve handles to processes outside the worker's OS identity.
        if os.stat(f'/proc/{pid}').st_uid != os.geteuid():
            return None
        fd = os.pidfd_open(pid, 0)
        if os.stat(f'/proc/{pid}').st_uid != os.geteuid():
            return None
        with open(f'/proc/{pid}/comm', 'r', encoding='utf-8', errors='replace') as stream:
            name = stream.read(256)
        poll = select.poll()
        poll.register(fd, select.POLLIN)
        if poll.poll(0):
            return None
        name = ''.join(ch for ch in name if ch.isprintable() and ch not in '\r\n').strip()[:80]
        if not name:
            return None
        result = (fd, name)
        fd = None
        return result
    except (OSError, ValueError):
        return None
    finally:
        if fd is not None:
            os.close(fd)


def _win_kernel():
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR,
                                                   ctypes.POINTER(wintypes.DWORD))
    kernel.QueryFullProcessImageNameW.restype = wintypes.BOOL
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    kernel.TerminateProcess.restype = wintypes.BOOL
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    return kernel


def _windows_pin(pid: int) -> tuple[Any, str] | None:
    import ctypes
    from ctypes import wintypes
    kernel = _win_kernel()
    # The existing termination right is requested now and retained; no elevated
    # identity or broader OS permission is introduced by this operation.
    handle = kernel.OpenProcess(0x0001 | 0x00100000 | 0x1000, False, pid)
    if not handle:
        return None
    try:
        buf, size = ctypes.create_unicode_buffer(32768), wintypes.DWORD(32768)
        if not kernel.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
            return None
        if kernel.WaitForSingleObject(handle, 0) != 0x102:  # WAIT_TIMEOUT = still running
            return None
        name = ''.join(ch for ch in ntpath.basename(buf.value) if ch.isprintable() and ch not in '\r\n').strip()[:80]
        if not name:
            return None
        result = (handle, name)
        handle = None
        return result
    finally:
        if handle:
            kernel.CloseHandle(handle)


def _close(handle: Any) -> None:
    if os.name == 'nt':
        _win_kernel().CloseHandle(handle)
    else:
        os.close(handle)


def _terminate(handle: Any) -> bool:
    if os.name == 'nt':
        kernel = _win_kernel()
        return bool(kernel.TerminateProcess(handle, 1)) and kernel.WaitForSingleObject(handle, 3000) == 0
    signal.pidfd_send_signal(handle, signal.SIGKILL)
    poll = select.poll()
    poll.register(handle, select.POLLIN)
    events = poll.poll(3000)
    return bool(events and events[0][1] & (select.POLLIN | select.POLLHUP))


class ProcessSnapshot:
    """Keep a bounded snapshot of exact OS process objects, not reusable PIDs."""
    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._pins: dict[int, Any] = {}
        self._deadline = 0.0
        self._snapshot_id: str | None = None
        self._timer: threading.Timer | None = None
        self._generation = 0

    def _clear_locked(self) -> None:
        self._generation += 1
        timer, self._timer = self._timer, None
        if timer:
            timer.cancel()
        pins, self._pins = self._pins, {}
        self._deadline = 0.0
        self._snapshot_id = None
        for handle in pins.values():
            try:
                _close(handle)
            except Exception:
                pass

    def close(self) -> None:
        with self._lock:
            self._clear_locked()

    def _expire(self, generation: int) -> None:
        with self._lock:
            if generation == self._generation:
                self._clear_locked()

    def capture(self, result: dict, *, excluded: set[int] | None = None, enabled: bool = True) -> dict:
        """Attach live process handles and show which rows can be terminated."""
        with self._lock:
            self._clear_locked()
            if not isinstance(result, dict):
                return {'content':[{'type':'text','text':'H454_PROCESS_LIST_UNAVAILABLE'}], 'isError':True}
            if result.get('isError') is True:
                return result
            content = result.get('content')
            if not isinstance(content, list) or len(content) != 1 or not isinstance(content[0], dict):
                return {'content':[{'type':'text','text':'H454_PROCESS_LIST_UNAVAILABLE'}], 'isError':True}
            text = content[0].get('text')
            if not isinstance(text, str):
                return {'content':[{'type':'text','text':'H454_PROCESS_LIST_UNAVAILABLE'}], 'isError':True}
            lines = []
            blocked = excluded if excluded is not None else set()
            capture_deadline = time.monotonic() + CAPTURE_SECONDS
            for line in text.splitlines():
                match = ROW.fullmatch(line)
                if not match:
                    lines.append(line)
                    continue
                pid = int(match[1])
                pinned = None
                if (enabled and time.monotonic() < capture_deadline and 2 <= pid <= 2_147_483_647 and pid not in (os.getpid(), os.getppid()) and
                        pid not in blocked and
                        pid not in self._pins and len(self._pins) < MAX_PINS):
                    try:
                        pinned = _windows_pin(pid) if os.name == 'nt' else _linux_pin(pid) if os.name == 'posix' else None
                    except Exception:
                        pinned = None
                if pinned:
                    handle, name = pinned
                    self._pins[pid] = handle
                    lines.append(f'PID: {pid}, Command: {name}, CPU: {match[2]}, Memory: {match[3]}, terminate: snapshot')
                else:
                    lines.append(line + ', terminate: unavailable')
            if self._pins:
                self._snapshot_id = secrets.token_hex(16)
                self._deadline = time.monotonic() + PIN_SECONDS
                self._timer = threading.Timer(PIN_SECONDS, self._expire, args=(self._generation,))
                self._timer.daemon = True
                self._timer.start()
            if self._snapshot_id:
                lines.append(f'snapshotId: {self._snapshot_id}')
            lines.append('Termination handles expire after 30 seconds or the next process listing; CPU and memory are from the preceding inventory snapshot.')
            return {'content':[{'type':'text','text':'\n'.join(lines)}], 'isError':False}

    def terminate(self, pid: int, snapshot_id: str) -> str:
        with self._lock:
            if time.monotonic() >= self._deadline:
                self._clear_locked()
                return 'refused'
            if self._snapshot_id is None or not secrets.compare_digest(self._snapshot_id, snapshot_id):
                return 'refused'
            handle = self._pins.pop(pid, None)
            if handle is None:
                return 'refused'
            try:
                return 'terminated' if _terminate(handle) is True else 'unknown'
            except Exception:
                return 'unknown'
            finally:
                try:
                    _close(handle)
                except Exception:
                    pass
