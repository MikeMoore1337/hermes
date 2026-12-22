"""Local credential-free READ process in a fixed zero-capability AppContainer."""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import json
import os
from pathlib import Path
import sys
import time

from device_fabric.windows_appcontainer_terminal import AppContainerTerminal, MAX_WRITE, _apis
from device_fabric.windows_native_service_desktop import DesktopDenied, ServiceReaderDesktop, verified_reader_desktop
from device_fabric.native_install_preview import WINDOWS_ROOTS, WINDOWS_SERVICE_PILOT_ROOTS
from scripts import h15_native_windows_mcp_stdio as mcp
from scripts import h15_native_windows_read as native

PROFILE = "HermesCommanderNativeRead"
# Deterministic service SID for HermesCommanderNative (sc.exe showsid).
SERVICE_SID = "S-1-5-80-1101030671-1908016352-2170030450-2803514658-4041339218"
SCRATCH = r"C:\ProgramData\HermesCommanderNativeReadTemp"
STATE = r"C:\ProgramData\HermesCommanderNative\device.json"
MAX_RESPONSE = 512 * 1024


class NativeReadPipeDenied(ValueError):
    """Sanitized denial; no paths, credentials or command output."""

    def __init__(self, message="native_read_pipe_denied", *, stage=None, exit_code=None):
        super().__init__(message)
        self.stage = stage
        self.exit_code = exit_code


def _profile_sid():
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    userenv.DeriveAppContainerSidFromAppContainerName.argtypes = [
        wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    userenv.DeriveAppContainerSidFromAppContainerName.restype = ctypes.c_long
    sid = ctypes.c_void_p()
    if userenv.DeriveAppContainerSidFromAppContainerName(PROFILE, ctypes.byref(sid)) != 0 or not sid.value:
        raise NativeReadPipeDenied("native_read_pipe_denied")
    return sid


def _free_sid(sid):
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    advapi.FreeSid.argtypes = [ctypes.c_void_p]
    advapi.FreeSid.restype = ctypes.c_void_p
    advapi.FreeSid(sid)


def prepare_profile() -> None:
    """Create the fixed profile once during explicitly approved provisioning."""
    userenv = ctypes.WinDLL("userenv", use_last_error=True)
    userenv.CreateAppContainerProfile.argtypes = [
        wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p)]
    userenv.CreateAppContainerProfile.restype = ctypes.c_long
    sid = ctypes.c_void_p()
    expected = None
    try:
        # A pre-existing profile is a separate reconciliation case.
        status = userenv.CreateAppContainerProfile(PROFILE, PROFILE, PROFILE,
                                                    None, 0, ctypes.byref(sid))
        if status != 0 or not sid.value:
            raise NativeReadPipeDenied(stage="profile_create", exit_code=status)
        expected = _profile_sid()
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        advapi.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        if not advapi.EqualSid(sid, expected):
            raise NativeReadPipeDenied("native_read_pipe_denied")
    finally:
        if sid.value:
            _free_sid(sid)
        if expected is not None:
            _free_sid(expected)


def verified_read_token() -> bool:
    """Require the actual package SID and no capabilities."""
    token = wintypes.HANDLE()
    sid = None
    kernel = None
    try:
        kernel, advapi = _apis()
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
            return False
        is_container = wintypes.DWORD()
        size = wintypes.DWORD()
        if (not advapi.GetTokenInformation(token, 29, ctypes.byref(is_container),
                                           ctypes.sizeof(is_container), ctypes.byref(size))
            or is_container.value != 1):
            return False
        # A package moniker is deterministic across users. Require the exact
        # service base identity and noninteractive SCM session as well.
        session = wintypes.DWORD()
        if (not advapi.GetTokenInformation(token, 12, ctypes.byref(session),
                                           ctypes.sizeof(session), ctypes.byref(size))
            or session.value != 0):
            return False
        user = ctypes.create_string_buffer(1024)
        if not advapi.GetTokenInformation(token, 1, user, len(user), ctypes.byref(size)):
            return False
        actual_user = ctypes.cast(user, ctypes.POINTER(ctypes.c_void_p)).contents.value
        service = ctypes.c_void_p()
        advapi.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        try:
            if (not actual_user or not advapi.ConvertStringSidToSidW(SERVICE_SID, ctypes.byref(service))
                or not advapi.EqualSid(actual_user, service)):
                return False
        finally:
            if service.value:
                kernel.LocalFree(service)
        sid = _profile_sid()
        advapi.GetTokenInformation(token, 31, None, 0, ctypes.byref(size))
        if not ctypes.sizeof(ctypes.c_void_p) <= size.value <= 65536:
            return False
        raw = ctypes.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(token, 31, raw, size, ctypes.byref(size)):
            return False
        actual = ctypes.cast(raw, ctypes.POINTER(ctypes.c_void_p)).contents.value
        if not actual or not advapi.EqualSid(sid, actual):
            return False
        advapi.GetTokenInformation(token, 30, None, 0, ctypes.byref(size))
        if not 4 <= size.value <= 65536:
            return False
        capabilities = ctypes.create_string_buffer(size.value)
        return bool(advapi.GetTokenInformation(token, 30, capabilities, size, ctypes.byref(size))
                    and ctypes.cast(capabilities, ctypes.POINTER(wintypes.DWORD)).contents.value == 0)
    except Exception:
        return False
    finally:
        if token.value and kernel is not None:
            kernel.CloseHandle(token)
        if sid is not None:
            _free_sid(sid)


def _open_access(api, path, right: int) -> tuple[bool, int]:
    handle = api.CreateFileW(path, right, 7, None, 3,
                             native.FILE_FLAG_OPEN_REPARSE_POINT |
                             native.FILE_FLAG_BACKUP_SEMANTICS, None)
    error = ctypes.get_last_error()
    if handle == ctypes.c_void_p(-1).value:
        return False, error
    api.CloseHandle(handle)
    return True, 0


def verified_scm_descendants() -> bool:
    """Probe access handles only. No writes or reads of repository contents."""
    try:
        if not verified_read_token() or native.READ_ROOTS != WINDOWS_SERVICE_PILOT_ROOTS:
            return False
        api = native._winapi()
        for root in WINDOWS_SERVICE_PILOT_ROOTS.values():
            source = os.path.join(root, "README.md")
            private = os.path.join(root, ".git")
            # Refuse symlinks/junctions before probing a nested path.
            for path in (root, source):
                if os.lstat(path).st_file_attributes & 0x400:
                    return False
            if not _open_access(api, source, native.FILE_READ_DATA)[0]:
                return False
            for right in (2, 4, 0x10, 0x100, 0x10000, 0x40000, 0x80000):
                if _open_access(api, source, right) != (False, 5):
                    return False
            # A fully inaccessible .git cannot be safely traversed. Require
            # access denied for the directory itself even in that case.
            protected = [private]
            try:
                entry = os.lstat(private)
            except PermissionError as exc:
                if getattr(exc, "winerror", None) != 5:
                    return False
            else:
                if entry.st_file_attributes & 0x400:
                    return False
                protected.append(os.path.join(private, "config"))
            for path in protected:
                for right in (native.FILE_READ_DATA, 2, 4, 0x10000, 0x40000):
                    if _open_access(api, path, right) != (False, 5):
                        return False
        return True
    except Exception:
        return False


def verified_read_roots(*, probe=False) -> bool:
    """Use actual kernel opens for positive READ and negative mutation probes."""
    try:
        if not verified_read_token():
            return False
        api = native._winapi()
        for root in native.READ_ROOTS.values():
            if not _open_access(api, root, native.FILE_READ_DATA)[0]:
                return False
            for right in (2, 4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000):
                if _open_access(api, root, right) != (False, 5):
                    return False
        # Before enrollment SCM verifies that device.json is absent. Only
        # the handshake-only child may use the protected existing manifest.
        if probe is True:
            return True
        return _open_access(api, STATE, native.GENERIC_READ) == (False, 5)
    except Exception:
        return False


def verified_probe_state() -> bool:
    try:
        if not verified_read_token():
            return False
        api = native._winapi()
        manifest = r"C:\ProgramData\HermesCommanderNative\manifest.json"
        return (_open_access(api, manifest, native.GENERIC_READ) == (False, 5)
                and _open_access(api, manifest, native.FILE_READ_DATA) == (False, 5)
                and _open_access(api, STATE, native.GENERIC_READ) in ((False, 2), (False, 5)))
    except Exception:
        return False


def configure_service_pilot_roots() -> bool:
    """Only the verified SCM child narrows its immutable local tool scope."""
    if not verified_read_token() or native.READ_ROOTS != WINDOWS_ROOTS:
        return False
    native.READ_ROOTS.clear()
    native.READ_ROOTS.update(WINDOWS_SERVICE_PILOT_ROOTS)
    return True


def verified_excluded_pilot_root() -> bool:
    """A newly appearing ADT path must never silently become authorized."""
    try:
        if not verified_read_token():
            return False
        api = native._winapi()
        excluded = WINDOWS_ROOTS["ai-development-toolkit"]
        for right in (native.FILE_READ_ATTRIBUTES, native.FILE_READ_DATA, native.GENERIC_READ,
                      2, 4, 0x10, 0x40, 0x100, 0x10000, 0x40000, 0x80000):
            opened, error = _open_access(api, excluded, right)
            if opened or error not in (2, 3, 5):
                return False
        return True
    except Exception:
        return False


def verified_frozen_scratch(expected: str) -> bool:
    """Prove the frozen interpreter actually extracted under its fixed scratch."""
    api = None
    handles = []
    try:
        if not getattr(sys, "frozen", False) or type(getattr(sys, "_MEIPASS", None)) is not str:
            return False
        root = Path(expected)
        extraction = Path(sys._MEIPASS)
        if not root.is_absolute() or not extraction.is_absolute():
            return False
        api = native._winapi()
        canonical = []
        for path in (root, extraction):
            handle = native._opened(api, str(path), content=False)
            handles.append(handle)
            if not native._metadata(api, handle).dwFileAttributes & native.FILE_ATTRIBUTE_DIRECTORY:
                return False
            canonical.append(native._final_path(api, handle))
        return (canonical[0] == os.path.normcase(os.path.normpath(expected))
                and os.path.dirname(canonical[1]) == canonical[0])
    except Exception:
        return False
    finally:
        if api is not None:
            for handle in handles:
                api.CloseHandle(handle)


def configure_reader_volumes(scratch: str) -> bool:
    if not verified_read_token():
        return False
    try:
        native.configure_isolated_volume_map(os.environ.get("HERMES_NATIVE_VOLUMES", ""),
                                              [*native.READ_ROOTS.values(), scratch])
        return True
    except Exception:
        return False


class NativeReadPipe:
    """Bounded MCP request/response transport. No relay state enters the pipe."""

    def __init__(self, process, desktop=None):
        self._process = process
        self._desktop = desktop
        self._buffer = bytearray()

    @classmethod
    def launch(cls, *, probe=False):
        if os.name != "nt" or not getattr(sys, "frozen", False):
            raise NativeReadPipeDenied("native_read_pipe_denied")
        sid = _profile_sid()
        desktop = None
        try:
            executable = str(Path(sys.executable))
            volumes = native.prepare_isolated_volume_map([*WINDOWS_SERVICE_PILOT_ROOTS.values(), SCRATCH])
            desktop = ServiceReaderDesktop(sid.value)
            process = AppContainerTerminal(
                sid.value, str(Path(executable).parent), application=executable,
                arguments=("--isolated-probe-stdio",) if probe is True else ("--isolated-read-stdio",),
                private_temp=SCRATCH,
                desktop=desktop.path, native_volumes=volumes)
            return cls(process, desktop)
        except Exception:
            if desktop is not None:
                desktop.close()
            raise
        finally:
            _free_sid(sid)

    def handle(self, request: dict) -> dict:
        stage = "request_encode"
        try:
            frame = json.dumps(request, ensure_ascii=True, separators=(",", ":"),
                               allow_nan=False).encode("ascii") + b"\n"
            if len(frame) > mcp.MAX_REQUEST_BYTES:
                raise ValueError()
            deadline = time.monotonic() + 15
            stage = "request_write"
            for offset in range(0, len(frame), MAX_WRITE):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError()
                self._process.write(frame[offset:offset + MAX_WRITE], timeout=min(remaining, 10))
            stage = "response_read"
            while time.monotonic() < deadline:
                marker = self._buffer.find(b"\n")
                if marker >= 0:
                    if marker > MAX_RESPONSE:
                        raise ValueError()
                    raw = bytes(self._buffer[:marker])
                    del self._buffer[:marker + 1]
                    stage = "response_parse"
                    result = json.loads(
                        raw.decode("utf-8"), object_pairs_hook=mcp._unique_object,
                        parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
                    if (self._buffer or type(result) is not dict or result.get("jsonrpc") != "2.0"
                        or type(result.get("id")) is not type(request.get("id"))
                        or result.get("id") != request.get("id")
                        or (set(result) != {"jsonrpc", "id", "result"}
                            and set(result) != {"jsonrpc", "id", "error"})):
                        raise ValueError()
                    return result
                chunk = self._process.read()
                self._buffer.extend(chunk)
                if len(self._buffer) > MAX_RESPONSE + 1 or self._process.poll() is not None:
                    raise ValueError()
                if not chunk:
                    time.sleep(0.02)
            raise ValueError()
        except Exception:
            try:
                exit_code = self._process.poll()
            except Exception:
                exit_code = None
            try:
                self.close()
            except DesktopDenied as cleanup:
                raise DesktopDenied(f"pipe_{stage}_child_{exit_code}_{cleanup.stage}", cleanup.winerror) from None
            raise NativeReadPipeDenied(stage=stage, exit_code=exit_code) from None

    def close(self):
        try:
            if self._desktop is not None:
                # The normal child returns on EOF. Its bootloader needs to
                # finish removing the private extraction directory before the
                # job is closed. A bounded forced termination remains mandatory.
                self._process.close_input()
                deadline = time.monotonic() + 5.0
                while self._process.poll() is None and time.monotonic() < deadline:
                    self._process.read()
                    time.sleep(0.02)
                if self._process.poll() is None and not self._process.terminate_confirmed():
                    raise NativeReadPipeDenied(stage="reader_job_termination")
        finally:
            try:
                self._process.close()
            finally:
                if self._desktop is not None:
                    desktop, self._desktop = self._desktop, None
                    desktop.close()
