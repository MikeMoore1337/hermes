"""Noninteractive USER32 startup for the credential-free native reader.

Only the verified virtual service logon station may be modified. The reader
uses a separate desktop; the service's default desktop is never modified.
The original station descriptor is retained until the reader job has exited.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import re
import struct
import uuid

from device_fabric.windows_appcontainer_terminal import _apis, _SecurityAttributes

OWNER = 0x1
DACL = 0x4
LABEL = 0x10
WINDOW_OBJECT = 7
STATION_RIGHTS = 0x20327


class DesktopDenied(ValueError):
    def __init__(self, stage: str, winerror=None):
        super().__init__("native_service_desktop_denied")
        self.stage = stage
        self.winerror = winerror


def verified_reader_desktop() -> bool:
    """The reader must be on its own desktop and denied the broker default."""
    try:
        user = ctypes.WinDLL("user32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentThreadId.restype = wintypes.DWORD
        user.GetThreadDesktop.argtypes = [wintypes.DWORD]
        user.GetThreadDesktop.restype = wintypes.HANDLE
        user.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int,
            ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        user.OpenDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        user.OpenDesktopW.restype = wintypes.HANDLE
        user.CloseDesktop.argtypes = [wintypes.HANDLE]
        user.GetProcessWindowStation.restype = wintypes.HANDLE
        user.OpenWindowStationW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL, wintypes.DWORD]
        user.OpenWindowStationW.restype = wintypes.HANDLE
        user.CloseWindowStation.argtypes = [wintypes.HANDLE]
        name, returned = ctypes.create_unicode_buffer(256), wintypes.DWORD()
        current = user.GetThreadDesktop(kernel.GetCurrentThreadId())
        if (not current or not user.GetUserObjectInformationW(current, 2, name,
                ctypes.sizeof(name), ctypes.byref(returned))
            or not re.fullmatch(r"HermesNativeRead-[0-9a-f]{32}", name.value)):
            return False
        # Check each right independently; a combined request could deny
        # while still permitting one of its constituent dangerous rights.
        for mask in (0x1, 0x8, 0x80, 0x40000, 0x80000):
            default = user.OpenDesktopW("Default", 0, False, mask)
            if default:
                user.CloseDesktop(default)
                return False
            if ctypes.get_last_error() != 5:
                return False
        for mask in (0x40000, 0x80000):
            own = user.OpenDesktopW(name.value, 0, False, mask)
            if own:
                user.CloseDesktop(own)
                return False
            if ctypes.get_last_error() != 5:
                return False
        station = user.GetProcessWindowStation()
        if not station or not user.GetUserObjectInformationW(station, 2, name,
                ctypes.sizeof(name), ctypes.byref(returned)):
            return False
        for mask in (0x8, 0x40000, 0x80000):
            opened = user.OpenWindowStationW(name.value, False, mask)
            if opened:
                user.CloseWindowStation(opened)
                return False
            if ctypes.get_last_error() != 5:
                return False
        return True
    except Exception:
        return False


class ServiceReaderDesktop:
    """One fixed service station and one temporary noninteractive desktop."""

    def __init__(self, package_sid: int, *, hc4=False):
        from scripts.h454_native_win32_worker import service_sid_verified, hc4_sid_verified

        if type(hc4) is not bool or not (hc4_sid_verified() if hc4 else service_sid_verified()):
            raise DesktopDenied("service_token")
        self.kernel, self.advapi = _apis()
        self.user = ctypes.WinDLL("user32", use_last_error=True)
        self.station = None
        self.desktop = None
        self.original = ctypes.c_void_p()
        self.original_dacl = ctypes.c_void_p()
        self.original_label = ctypes.c_void_p()
        self.changed = False
        self.path = None
        self._configure_apis()
        stage = "station_identity"
        try:
            station_name, service_sid = self._station_identity()
            stage = "station_security"
            # READ_CONTROL, WRITE_DAC, WRITE_OWNER; no handle is inherited.
            self.station = self.user.OpenWindowStationW(station_name, False, 0xE0000)
            if not self.station:
                raise DesktopDenied(stage)
            owner = ctypes.c_void_p()
            if self.advapi.GetSecurityInfo(self.station, WINDOW_OBJECT, OWNER | DACL | LABEL,
                    ctypes.byref(owner), None, ctypes.byref(self.original_dacl),
                    ctypes.byref(self.original_label), ctypes.byref(self.original)) != 0:
                raise DesktopDenied(stage)
            if (not owner.value or self._sid_text(owner) != service_sid
                    or not self.original_dacl.value):
                raise DesktopDenied("station_owner")
            package = self._sid_text(package_sid)
            if not re.fullmatch(r"S-1-15-2-(?:\d+-){6}\d+", package):
                raise DesktopDenied("package_sid")
            dacl = self._sddl(self.original, DACL)
            if not dacl.startswith("D:") or package in dacl:
                raise DesktopDenied("station_existing_package")
            # Preserve the existing DACL and append only the exact package.
            # The mandatory label is needed for low-integrity USER32 startup.
            stage = "station_acl"
            # Owner Rights suppresses implicit WRITE_DAC for a token whose
            # base user also owns this station. Existing explicit service
            # rights are retained; the package receives no ACL/owner rights.
            owner_rights = "" if re.search(r";;;(?:OW|S-1-3-4)\)", dacl) else "(A;;RC;;;OW)"
            changed = self._descriptor(dacl + owner_rights +
                f"(A;;0x{STATION_RIGHTS:x};;;{package})S:(ML;;NW;;;LW)")
            try:
                new_dacl = self._acl(changed, sacl=False)
                new_label = self._acl(changed, sacl=True)
                # Mark before the call so even a partial failure is restored.
                self.changed = True
                result = self.advapi.SetSecurityInfo(self.station, WINDOW_OBJECT, DACL | LABEL,
                        None, None, new_dacl, new_label)
                if result != 0:
                    raise DesktopDenied(stage, result)
            finally:
                self.kernel.LocalFree(changed)
            stage = "private_desktop"
            name = ("HermesHC4-" if hc4 else "HermesNativeRead-") + uuid.uuid4().hex
            descriptor = self._descriptor(
                f"O:{service_sid}D:P(A;;0xF01FF;;;{service_sid})(A;;RC;;;OW)"
                f"(A;;0x201FF;;;{package})S:(ML;;NW;;;LW)")
            try:
                original_desktop = self.user.GetThreadDesktop(self.kernel.GetCurrentThreadId())
                if not original_desktop:
                    raise DesktopDenied(stage)
                attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
                self.desktop = self.user.CreateDesktopW(name, None, None, 0, 0xF01FF,
                                                        ctypes.byref(attributes))
                if not self.desktop:
                    raise DesktopDenied(stage)
                if (self.user.GetThreadDesktop(self.kernel.GetCurrentThreadId()) != original_desktop
                    and not self.user.SetThreadDesktop(original_desktop)):
                    raise DesktopDenied("broker_desktop_restore")
            finally:
                self.kernel.LocalFree(descriptor)
            self.path = station_name + "\\" + name
        except Exception as error:
            try:
                self.close()
            except DesktopDenied as cleanup:
                original_stage = error.stage if isinstance(error, DesktopDenied) else stage
                raise DesktopDenied(f"{original_stage}_{cleanup.stage}", cleanup.winerror) from None
            if isinstance(error, DesktopDenied):
                raise
            raise DesktopDenied(stage) from None

    def _configure_apis(self):
        pointer = ctypes.c_void_p
        pp = ctypes.POINTER(pointer)
        self.kernel.GetCurrentProcess.restype = wintypes.HANDLE
        self.kernel.GetCurrentThreadId.restype = wintypes.DWORD
        self.kernel.LocalFree.argtypes = [pointer]
        self.user.GetProcessWindowStation.restype = wintypes.HANDLE
        self.user.GetUserObjectInformationW.argtypes = [wintypes.HANDLE, ctypes.c_int,
            pointer, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
        self.user.OpenWindowStationW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL, wintypes.DWORD]
        self.user.OpenWindowStationW.restype = wintypes.HANDLE
        self.user.CloseWindowStation.argtypes = [wintypes.HANDLE]
        self.user.CreateDesktopW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, pointer,
            wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(_SecurityAttributes)]
        self.user.CreateDesktopW.restype = wintypes.HANDLE
        self.user.CloseDesktop.argtypes = [wintypes.HANDLE]
        self.user.GetThreadDesktop.argtypes = [wintypes.DWORD]
        self.user.GetThreadDesktop.restype = wintypes.HANDLE
        self.user.SetThreadDesktop.argtypes = [wintypes.HANDLE]
        self.advapi.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
                                               pp, pp, pp, pp, pp]
        self.advapi.SetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
                                               pointer, pointer, pointer, pointer]
        self.advapi.ConvertSidToStringSidW.argtypes = [pointer, ctypes.POINTER(wintypes.LPWSTR)]
        self.advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
            pointer, wintypes.DWORD, wintypes.DWORD, ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(wintypes.DWORD)]
        self.advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
            wintypes.LPCWSTR, wintypes.DWORD, pp, ctypes.POINTER(wintypes.DWORD)]
        self.advapi.InitializeAcl.argtypes = [pointer, wintypes.DWORD, wintypes.DWORD]
        for api in (self.advapi.GetSecurityDescriptorDacl, self.advapi.GetSecurityDescriptorSacl):
            api.argtypes = [pointer, ctypes.POINTER(wintypes.BOOL), pp, ctypes.POINTER(wintypes.BOOL)]

    def _station_identity(self) -> tuple[str, str]:
        token = wintypes.HANDLE()
        if not self.advapi.OpenProcessToken(self.kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
            raise DesktopDenied("station_token")
        try:
            returned = wintypes.DWORD()
            session = wintypes.DWORD()
            statistics = ctypes.create_string_buffer(128)
            identity = ctypes.create_string_buffer(1024)
            if not (self.advapi.GetTokenInformation(token, 12, ctypes.byref(session), 4, ctypes.byref(returned))
                    and session.value == 0
                    and self.advapi.GetTokenInformation(token, 10, statistics, len(statistics), ctypes.byref(returned))
                    and self.advapi.GetTokenInformation(token, 1, identity, len(identity), ctypes.byref(returned))):
                raise DesktopDenied("station_token")
            low, high = struct.unpack_from("<II", statistics.raw, 8)
            expected = f"service-0x{high:x}-{low:x}$"
            service = self._sid_text(ctypes.cast(identity, ctypes.POINTER(ctypes.c_void_p)).contents)
            station = self.user.GetProcessWindowStation()
            name = ctypes.create_unicode_buffer(256)
            flags = (wintypes.DWORD * 3)()
            if (not station or not self.user.GetUserObjectInformationW(station, 2, name,
                    ctypes.sizeof(name), ctypes.byref(returned)) or name.value.casefold() != expected
                or not self.user.GetUserObjectInformationW(station, 1, flags,
                    ctypes.sizeof(flags), ctypes.byref(returned)) or flags[2] & 1):
                raise DesktopDenied("station_identity")
            return name.value, service
        finally:
            self.kernel.CloseHandle(token)

    def _sid_text(self, sid) -> str:
        text = wintypes.LPWSTR()
        try:
            if not self.advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)) or not text.value:
                raise DesktopDenied("sid_text")
            return text.value
        finally:
            if text:
                self.kernel.LocalFree(text)

    def _sddl(self, descriptor, components) -> str:
        text = wintypes.LPWSTR()
        try:
            if not self.advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
                    descriptor, 1, components, ctypes.byref(text), None) or not text.value:
                raise DesktopDenied("descriptor_text")
            return text.value
        finally:
            if text:
                self.kernel.LocalFree(text)

    def _descriptor(self, sddl: str):
        descriptor = ctypes.c_void_p()
        if not self.advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl, 1, ctypes.byref(descriptor), None) or not descriptor.value:
            raise DesktopDenied("descriptor_parse")
        return descriptor

    def _acl(self, descriptor, *, sacl: bool):
        present, defaulted, acl = wintypes.BOOL(), wintypes.BOOL(), ctypes.c_void_p()
        api = self.advapi.GetSecurityDescriptorSacl if sacl else self.advapi.GetSecurityDescriptorDacl
        if not api(descriptor, ctypes.byref(present), ctypes.byref(acl), ctypes.byref(defaulted)) or not present.value:
            raise DesktopDenied("descriptor_acl")
        return acl

    def close(self):
        failures = []
        if self.desktop:
            if not self.user.CloseDesktop(self.desktop):
                failures.append(("desktop_close", ctypes.get_last_error()))
            self.desktop = None
        if self.station:
            if self.changed:
                dacl_result = self.advapi.SetSecurityInfo(self.station, WINDOW_OBJECT, DACL,
                    None, None, self.original_dacl, None)
                # NULL instructs SetSecurityInfo to leave the SACL unchanged.
                # An originally unlabelled station needs an actual empty ACL.
                label = self.original_label
                empty = None
                if not label.value:
                    empty = ctypes.create_string_buffer(8)
                    if self.advapi.InitializeAcl(empty, len(empty), 2):
                        label = ctypes.cast(empty, ctypes.c_void_p)
                    else:
                        failures.append(("restore_empty_label", ctypes.get_last_error()))
                label_result = self.advapi.SetSecurityInfo(self.station, WINDOW_OBJECT, LABEL,
                    None, None, None, label)
                if dacl_result != 0:
                    failures.append(("restore_dacl", dacl_result))
                if label_result != 0:
                    failures.append(("restore_label", label_result))
                restored = ctypes.c_void_p()
                try:
                    result = self.advapi.GetSecurityInfo(self.station, WINDOW_OBJECT, DACL | LABEL,
                        None, None, None, None, ctypes.byref(restored))
                    if result != 0:
                        failures.append(("restore_query", result))
                    if restored.value:
                        original_text = self._sddl(self.original, DACL | LABEL)
                        restored_text = self._sddl(restored, DACL | LABEL)
                        if self._sddl(self.original, DACL) != self._sddl(restored, DACL):
                            failures.append(("restore_dacl_compare", None))
                        original_label = re.search(r"\(ML;[^)]*\)", original_text)
                        restored_label = re.search(r"\(ML;[^)]*\)", restored_text)
                        if (original_label.group() if original_label else None) != (
                                restored_label.group() if restored_label else None):
                            failures.append(("restore_label_compare", None))
                except DesktopDenied:
                    failures.append(("restore_descriptor", None))
                finally:
                    if restored.value:
                        self.kernel.LocalFree(restored)
                self.changed = False
            if not self.user.CloseWindowStation(self.station):
                failures.append(("station_close", ctypes.get_last_error()))
            self.station = None
        if self.original.value:
            self.kernel.LocalFree(self.original)
            self.original = ctypes.c_void_p()
        if failures:
            stage = "_".join(item[0] for item in failures)
            raise DesktopDenied(stage, failures[0][1])
