"""SCM dispatcher for the dedicated HC-4 account. Never run as an interactive user."""
from __future__ import annotations

import ctypes
from ctypes import wintypes as w
import threading

from device_fabric.host_service import windows_service
from scripts.hc4_service_session import _identity

NAME = "HermesCommanderHC4"


def _mode(argc, argv):
    if argc not in (1, 2) or not argv or argv[0] != NAME:
        raise ValueError()
    if argc == 1:
        return "run"
    if argv[1] != "provision":
        raise ValueError()
    return "provision"


def dispatch(acquire):
    if not _identity():
        return 1
    api = ctypes.WinDLL("advapi32", use_last_error=True)
    pointer = ctypes.c_void_p
    handler = ctypes.WINFUNCTYPE(w.DWORD, w.DWORD, w.DWORD, pointer, pointer)
    main = ctypes.WINFUNCTYPE(None, w.DWORD, ctypes.POINTER(w.LPWSTR))

    class Entry(ctypes.Structure):
        _fields_ = [("name", w.LPWSTR), ("function", main)]

    class Status(ctypes.Structure):
        _fields_ = [(key, w.DWORD) for key in
                    ("type", "state", "accept", "error", "specific", "check", "wait")]

    api.RegisterServiceCtrlHandlerExW.argtypes = [w.LPCWSTR, handler, pointer]
    api.RegisterServiceCtrlHandlerExW.restype = w.HANDLE
    api.SetServiceStatus.argtypes = [w.HANDLE, ctypes.POINTER(Status)]
    api.SetServiceStatus.restype = w.BOOL
    api.StartServiceCtrlDispatcherW.argtypes = [ctypes.POINTER(Entry)]
    api.StartServiceCtrlDispatcherW.restype = w.BOOL
    stop = threading.Event()
    outcome = [1]
    handle = None

    def report(state, code=0):
        status = Status(16, state, 5 if state == 4 else 0, code, 0,
                        int(state in (2, 3)), 30000 if state in (2, 3) else 0)
        return bool(api.SetServiceStatus(handle, ctypes.byref(status)))

    @handler
    def control(action, event, data, context):
        if action in (1, 5):
            stop.set()
            report(3)
            return 0
        return 0 if action == 4 else 120

    @main
    def service(argc, argv):
        nonlocal handle
        handle = api.RegisterServiceCtrlHandlerExW(NAME, control, None)
        if not handle:
            return
        try:
            mode = _mode(argc, argv)
            if not report(2) or not _identity() or not report(4):
                return
            if mode == "provision":
                from scripts.hc4_provision import provision
                provision(stop)
                outcome[0] = 0
                return
            windows_service(stop, acquire)
            if stop.is_set():
                outcome[0] = 0
        except Exception:
            outcome[0] = 1
        finally:
            report(1, 1067 if outcome[0] else 0)

    table = (Entry * 2)(Entry(NAME, service), Entry())
    if not api.StartServiceCtrlDispatcherW(table):
        return 1
    return outcome[0]


if __name__ == "__main__":
    from scripts.hc4_runtime import acquire
    raise SystemExit(dispatch(acquire))
