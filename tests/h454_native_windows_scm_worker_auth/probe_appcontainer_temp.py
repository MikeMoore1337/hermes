"""Synthetic, disposable comparison with the PyInstaller temp directory setup."""
import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import sys


def result(label, value):
    print(f"H371_TEMP_{label}={value}", flush=True)


def main():
    root = Path(sys.argv[1])
    if not root.name.startswith("HermesH371Fixture-") or root.parent != Path(os.environ.get("SYSTEMDRIVE", "C:") + "\\ProgramData"):
        return 2
    scratch = root / "app-temp"
    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    crt = ctypes.CDLL("ucrtbase")
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    kernel.GetTempPathW.argtypes = [wintypes.DWORD, wintypes.LPWSTR]
    kernel.CreateDirectoryW.argtypes = [wintypes.LPCWSTR, ctypes.c_void_p]
    kernel.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel.LocalFree.argtypes = [ctypes.c_void_p]
    advapi.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    advapi.GetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
        wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [wintypes.LPCWSTR,
        wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p]
    crt._wtempnam.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR]
    crt._wtempnam.restype = ctypes.c_void_p
    crt.free.argtypes = [ctypes.c_void_p]
    actual = ctypes.create_unicode_buffer(2048)
    result("PATH_MATCH", int(bool(kernel.GetTempPathW(len(actual), actual)) and Path(actual.value) == scratch))
    result("ENV_MATCH", int(os.environ.get("HERMES_NATIVE_TMP") == str(scratch)))
    os.environ["TMP"] = str(scratch)
    result("RESET_PATH_MATCH", int(bool(kernel.GetTempPathW(len(actual), actual)) and Path(actual.value) == scratch))
    try:
        (scratch / "probe-standard").mkdir()
        (scratch / "probe-standard").rmdir()
        result("MKDIR", 0)
    except OSError as error:
        result("MKDIR", error.winerror or -1)
    proposed = crt._wtempnam(str(scratch), "_MEIprobe")
    try:
        result("W_TEMPNAM_MATCH", int(bool(proposed) and Path(ctypes.wstring_at(proposed)).parent == scratch))
    finally:
        if proposed:
            crt.free(proposed)
    token = wintypes.HANDLE()
    sids = []
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        return 3
    try:
        for token_class in (1, 31):
            raw, returned = ctypes.create_string_buffer(1024), wintypes.DWORD()
            if not advapi.GetTokenInformation(token, token_class, raw, len(raw), ctypes.byref(returned)):
                return 4
            text = wintypes.LPWSTR()
            sid = ctypes.cast(raw, ctypes.POINTER(ctypes.c_void_p)).contents
            if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                return 5
            try:
                sids.append(text.value)
            finally:
                kernel.LocalFree(text)
    finally:
        kernel.CloseHandle(token)
    descriptor = ctypes.c_void_p()
    if not advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            "D:" + "".join(f"(A;;FA;;;{sid})" for sid in sids), 1, ctypes.byref(descriptor), None):
        return 6
    class Attributes(ctypes.Structure):
        _fields_ = [("size", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]
    try:
        target = scratch / "probe-explicit"
        attributes = Attributes(ctypes.sizeof(Attributes), descriptor, False)
        created = kernel.CreateDirectoryW(str(target), ctypes.byref(attributes))
        result("PYI_DACL_CREATE", 0 if created else ctypes.get_last_error())
        if created:
            try:
                (target / "synthetic.txt").write_text("probe", encoding="ascii")
                (target / "synthetic.txt").unlink()
                target.rmdir()
                result("PYI_WRITE", 0)
            except OSError as error:
                result("PYI_WRITE", error.winerror or -1)
    finally:
        kernel.LocalFree(descriptor)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
