"""Owner-local, one-shot service DPAPI handoff. No service control.

Use only an elevated private Windows console. With --pair-scm, confirm the
fresh code on the trusted VPS before starting the --provision session.
Manual mode requires a previously paired identity and an open service pipe.
Never put credentials in arguments or environment.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import getpass
import hashlib
import json
import os
from pathlib import Path
import struct
import sys
import time
import warnings

from scripts import h454_native_win32_worker as worker

PIPE = r"\\.\pipe\HermesCommanderNativeProvision"
SERVICE = "HermesCommanderNative"
EXE = r"C:\Program Files\Hermes Commander Native\HermesCommanderNativeService.exe"
INVALID = ctypes.c_void_p(-1).value


class ProvisionDenied(ValueError):
    """Never include bearer, device identifier, paths or OS errors."""


class ServiceStatus(ctypes.Structure):
    _fields_ = [(name, wintypes.DWORD) for name in (
        "type", "state", "controls", "win32_exit", "service_exit", "checkpoint",
        "hint", "pid", "flags")]


class SecurityAttributes(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p),
                ("inherit", wintypes.BOOL)]


def _service_pid(advapi) -> int:
    advapi.OpenSCManagerW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD]
    advapi.OpenSCManagerW.restype = wintypes.HANDLE
    advapi.OpenServiceW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.DWORD]
    advapi.OpenServiceW.restype = wintypes.HANDLE
    advapi.QueryServiceStatusEx.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)]
    advapi.CloseServiceHandle.argtypes = [wintypes.HANDLE]
    manager = advapi.OpenSCManagerW(None, None, 1)
    if not manager:
        raise ProvisionDenied()
    service = None
    try:
        service = advapi.OpenServiceW(manager, SERVICE, 4)
        if not service:
            raise ProvisionDenied()
        status = ServiceStatus()
        size = wintypes.DWORD()
        if (not advapi.QueryServiceStatusEx(service, 0, ctypes.byref(status),
                                             ctypes.sizeof(status), ctypes.byref(size))
            or status.state != 2 or status.pid <= 0):
            raise ProvisionDenied()
        return status.pid
    finally:
        if service:
            advapi.CloseServiceHandle(service)
        advapi.CloseServiceHandle(manager)


def _verified_server(kernel, advapi, handle, expected_hash: str) -> bool:
    kernel.GetNamedPipeServerProcessId.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.ULONG)]
    kernel.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel.OpenProcess.restype = wintypes.HANDLE
    kernel.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    pid = wintypes.ULONG()
    if (not kernel.GetNamedPipeServerProcessId(handle, ctypes.byref(pid))
        or pid.value != _service_pid(advapi)):
        return False
    process = kernel.OpenProcess(0x1000, False, pid.value)
    if not process:
        return False
    try:
        image = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(image))
        if not kernel.QueryFullProcessImageNameW(process, 0, image, ctypes.byref(size)):
            return False
        path = Path(image.value)
        if os.path.normcase(str(path)) != os.path.normcase(EXE):
            return False
        for item in (path, *path.parents):
            if item.lstat().st_file_attributes & 0x400:
                return False
        with path.open("rb") as stream:
            matches = hashlib.file_digest(stream, "sha256").hexdigest() == expected_hash
        current = wintypes.ULONG()
        return (matches and kernel.GetNamedPipeServerProcessId(handle, ctypes.byref(current))
                and current.value == pid.value == _service_pid(advapi))
    finally:
        kernel.CloseHandle(process)


def _exact(stream, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        block = stream.read(count - len(chunks))
        if not block:
            raise ProvisionDenied()
        chunks.extend(block)
    return bytes(chunks)


def _exchange(kernel, advapi, make_request, expected_hash: str) -> bytes:
    import msvcrt
    # SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION. The recipient
    # cannot impersonate the elevated administrator for access checks.
    handle = kernel.CreateFileW(PIPE, 0xC0000000, 0, None, 3, 0x00110000, None)
    if not handle or handle == INVALID:
        raise ProvisionDenied()
    try:
        if not _verified_server(kernel, advapi, handle, expected_hash):
            raise ProvisionDenied()
        fd = msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_RDWR)
        handle = None  # The file descriptor owns the handle now.
        with os.fdopen(fd, "r+b", buffering=0) as stream:
            request = make_request()
            frame = struct.pack(">I", len(request)) + request
            if stream.write(frame) != len(frame):
                raise ProvisionDenied()
            size = struct.unpack(">I", _exact(stream, 4))[0]
            if not 1 <= size <= worker.MAX_CONFIG:
                raise ProvisionDenied()
            return _exact(stream, size)
    finally:
        if handle:
            kernel.CloseHandle(handle)


def _write_new(kernel, advapi, data: bytes) -> None:
    # Exact protected leaf, never overwrite a previous or failed transaction.
    # The administrator owns it; the service receives read only.
    account = worker.SERVICE_ACCOUNT
    advapi.LookupAccountNameW.argtypes = [
        wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD)]
    size, domain, kind = wintypes.DWORD(), wintypes.DWORD(), wintypes.DWORD()
    advapi.LookupAccountNameW(None, account, None, ctypes.byref(size), None,
                              ctypes.byref(domain), ctypes.byref(kind))
    if not 1 <= size.value <= 256 or not 1 <= domain.value <= 256:
        raise ProvisionDenied()
    sid = ctypes.create_string_buffer(size.value)
    domain_buffer = ctypes.create_unicode_buffer(domain.value)
    if not advapi.LookupAccountNameW(None, account, sid, ctypes.byref(size),
        domain_buffer, ctypes.byref(domain), ctypes.byref(kind)):
        raise ProvisionDenied()
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    text = wintypes.LPWSTR()
    if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
        raise ProvisionDenied()
    descriptor = ctypes.c_void_p()
    try:
        sddl = f"O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{text.value})"
        advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
        if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, ctypes.byref(descriptor), None):
            raise ProvisionDenied()
        attrs = SecurityAttributes(ctypes.sizeof(SecurityAttributes), descriptor, False)
        handle = kernel.CreateFileW(str(worker.CONFIG), 0x40000000, 0,
                                    ctypes.byref(attrs), 1, 0x00200000, None)
        if not handle or handle == INVALID:
            raise ProvisionDenied()
        try:
            count = wintypes.DWORD()
            buffer = ctypes.create_string_buffer(data)
            if (not kernel.WriteFile(handle, buffer, len(data), ctypes.byref(count), None)
                or count.value != len(data) or not kernel.FlushFileBuffers(handle)):
                raise ProvisionDenied()
        finally:
            kernel.CloseHandle(handle)
    finally:
        kernel.LocalFree(text)
        if descriptor.value:
            kernel.LocalFree(descriptor)


def main(argv=None) -> int:
    parser = worker._SafeParser(description=__doc__)
    parser.add_argument("--pair-scm", action="store_true",
                        help="Use owner-confirmed private SCM registration before local handoff")
    parser.add_argument("--release-sha", required=True)
    parser.add_argument("--manifest-sha256", required=True)
    parser.add_argument("--service-sha256", required=True)
    try:
        args = parser.parse_args(argv)
        if (os.name != "nt" or not sys.stdin.isatty() or not sys.stderr.isatty()
            or not ctypes.windll.shell32.IsUserAnAdmin()
            or not worker.SHA40.fullmatch(args.release_sha)
            or not worker.SHA64.fullmatch(args.manifest_sha256)
            or not worker.SHA64.fullmatch(args.service_sha256)):
            raise ProvisionDenied()
        manifest = worker._private_file(worker.MANIFEST, worker.MAX_MANIFEST)
        if (hashlib.sha256(manifest).hexdigest() != args.manifest_sha256
            or worker.CONFIG.exists()):
            raise ProvisionDenied()
        from device_fabric.native_install_preview import parse_candidate
        parse_candidate(manifest, expected_release=args.release_sha, expected_target="windows",
                        windows_service_pilot=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel.CreateFileW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel.CreateFileW.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.WriteFile.argtypes = [
            wintypes.HANDLE, ctypes.c_void_p, wintypes.DWORD,
            ctypes.POINTER(wintypes.DWORD), ctypes.c_void_p]
        kernel.FlushFileBuffers.argtypes = [wintypes.HANDLE]
        from device_fabric.windows_native_reenrollment import SCM_ID
        finish = None
        device = bearer = None
        expiry = 0
        if args.pair_scm:
            from scripts.h371_windows_scm_client import begin
            if not sys.stdout.isatty() or input("Type PAIR SCM to register: ") != "PAIR SCM":
                raise ProvisionDenied()
            finish = begin(args.release_sha, lambda code: print(
                "Owner code (private VPS terminal only):", code, flush=True))
            # No poll or token until the SCM process and protected pipe are verified.
            if input("Start approved --provision session, then type READY: ") != "READY":
                raise ProvisionDenied()
        else:
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                device = getpass.getpass("Owner-paired native device ID: ")
                bearer = getpass.getpass("Owner-paired bearer: ")
        def make_request():
            nonlocal device, bearer, expiry
            if finish is not None:
                paired = finish()
                device, bearer = paired.device_id, paired.token
            if not SCM_ID.fullmatch(device):
                raise ProvisionDenied()
            expiry = int(time.time()) + 3600
            request = json.dumps({"device_id": device, "bearer": bearer, "expires_at": expiry},
                                 ensure_ascii=True, separators=(",", ":")).encode("ascii")
            if len(request) > 4096:
                raise ProvisionDenied()
            return request

        result = _exchange(kernel, advapi, make_request, args.service_sha256)
        candidate = worker.parse_local_session(
            manifest, result, expected_release=args.release_sha,
            expected_manifest_sha256=args.manifest_sha256)
        if candidate.device_id != device or candidate.expires_at != expiry:
            raise ProvisionDenied()
        if worker._private_file(worker.MANIFEST, worker.MAX_MANIFEST) != manifest:
            raise ProvisionDenied()
        _write_new(kernel, advapi, result)
        print("H371_SERVICE_DPAPI_STATE_CREATED")
        return 0
    except Exception:
        print("H371_SERVICE_PROVISION_HOLD", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
