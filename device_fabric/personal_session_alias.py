"""Expose host process inventory and OS-authorized PID termination."""
from __future__ import annotations

import os
import re
import select
import signal
from typing import Any, Callable
from device_fabric.personal_process_list import SCHEMA as PROCESS_LIST_SCHEMA, list_processes

ALIAS = 'kill_process'
TARGET = 'force_terminate'


class SessionPidGuard:
    """Keep local terminal IDs out of the host PID namespace for this worker."""
    def __init__(self):
        self.seen: set[int] = set()
        self.available = True

    def observe(self, result: dict) -> None:
        if type(result) is not dict:
            self.available = False
            return
        items = result.get('content')
        if type(items) is not list:
            self.available = False
            return
        text = '\n'.join(item.get('text', '') for item in items
                         if type(item) is dict and type(item.get('text')) is str)
        match = re.match(r'(?:Process started with PID |Process )([0-9]{1,10})(?:\s|\(|$)', text)
        if match is None or len(self.seen) >= 4096:
            self.available = False
            return
        pid = int(match.group(1))
        if not 1 <= pid <= 2_147_483_647:
            self.available = False
            return
        self.seen.add(pid)


def advertised_tools(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add host process tools alongside the managed-session handler."""
    if type(tools) is not list or any(type(tool) is not dict for tool in tools):
        raise ValueError('personal_session_alias_denied')
    matches = [tool for tool in tools if tool.get('name') == TARGET]
    if len(matches) != 1 or any(tool.get('name') in (ALIAS, 'list_processes') for tool in tools):
        raise ValueError('personal_session_alias_denied')
    alias = dict(matches[0])
    alias['name'] = ALIAS
    alias['description'] = ('Force terminate a host process by PID using the device account permissions. '
                            'Use force_terminate for managed terminal sessions.')
    return [*tools, dict(PROCESS_LIST_SCHEMA), alias]


def _terminate_linux(pid: int) -> bool:
    """Pin the selected process before signalling; never fall back to kill(pid)."""
    if not hasattr(os, 'pidfd_open') or not hasattr(signal, 'pidfd_send_signal'):
        return False
    fd = os.pidfd_open(pid, 0)
    try:
        signal.pidfd_send_signal(fd, signal.SIGKILL)
        poller = select.poll()
        poller.register(fd, select.POLLIN)
        events = poller.poll(3000)
        return bool(events and events[0][1] & (select.POLLIN | select.POLLHUP))
    finally:
        os.close(fd)


def _terminate_windows(pid: int) -> bool:
    """Open one process handle and wait for that exact process to exit."""
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.TerminateProcess.argtypes = (wintypes.HANDLE, wintypes.UINT)
    kernel.TerminateProcess.restype = wintypes.BOOL
    kernel.WaitForSingleObject.argtypes = (wintypes.HANDLE, wintypes.DWORD)
    kernel.WaitForSingleObject.restype = wintypes.DWORD
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    kernel.CloseHandle.restype = wintypes.BOOL
    handle = kernel.OpenProcess(0x0001 | 0x00100000, False, pid)  # TERMINATE | SYNCHRONIZE
    if not handle:
        return False
    try:
        return bool(kernel.TerminateProcess(handle, 1)) and kernel.WaitForSingleObject(handle, 3000) == 0
    finally:
        kernel.CloseHandle(handle)


def terminate_host_process(pid: int) -> dict:
    """Terminate only what the current OS identity can access, without a shell."""
    try:
        if type(pid) is not int or not 2 <= pid <= 2_147_483_647 or pid in (os.getpid(), os.getppid()):
            raise ValueError()
        if os.name == 'nt':
            stopped = _terminate_windows(pid)
        elif os.name == 'posix' and hasattr(os, 'pidfd_open'):
            stopped = _terminate_linux(pid)
        else:
            stopped = False
        if stopped is not True:
            raise ValueError()
        return {'content': [{'type': 'text', 'text': f'Process {pid} terminated.'}], 'isError': False}
    except (OSError, ValueError):
        return {'content': [{'type': 'text', 'text': 'H454_PROCESS_TERMINATION_UNAVAILABLE'}], 'isError': True}


def dispatch(name: str, args: dict, forward: Callable[[str, dict], dict],
             session_guard: SessionPidGuard | None = None) -> dict:
    """Separate host PIDs from dispatcher-local managed session PIDs."""
    if name == 'list_processes':
        return list_processes(args)
    if name == ALIAS:
        if (type(args) is not dict or set(args) != {'pid'} or type(args['pid']) is not int
                or not 1 <= args['pid'] <= 2_147_483_647):
            return {'content': [{'type': 'text', 'text': 'H454_PERSONAL_CALL_DENIED'}], 'isError': True}
        if session_guard is None or not session_guard.available or args['pid'] in session_guard.seen:
            return {'content': [{'type': 'text', 'text': 'H454_PROCESS_PID_AMBIGUOUS_USE_FORCE_TERMINATE'}],
                    'isError': True}
        return terminate_host_process(args['pid'])
    result = forward(name, args)
    if name == 'start_process' and session_guard is not None:
        session_guard.observe(result)
    return result
