"""Disposable SCM fixture using synthetic files and a synthetic bearer."""
import hashlib
import base64
import ctypes
from ctypes import wintypes
import io
import json
import socket
import struct
import re
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import h454_native_win32_worker as worker
from device_fabric import windows_native_read_pipe as pipe
from device_fabric.windows_appcontainer_terminal import AppContainerTerminal, TerminalDenied
from device_fabric.windows_native_service_desktop import ServiceReaderDesktop, DesktopDenied
from device_fabric.personal_replay import PersonalReplay
from tests.test_h454_windows_native_reenrollment import BEARER, DEVICE, RELEASE, manifest


class FixtureProcess:
    """Keep only a bounded diagnostic prefix from the synthetic child."""
    def __init__(self, process):
        self.process = process
        self.diagnostic = bytearray()

    def read(self):
        data = self.process.read()
        self.diagnostic.extend(data[:max(0, 2048 - len(self.diagnostic))])
        return data

    def __getattr__(self, name):
        return getattr(self.process, name)

    def sanitized_error(self):
        text = self.diagnostic.decode("utf-8", errors="replace")
        # Only exception classes, module names and fixed stage codes.
        markers = re.findall(r"(?:[A-Za-z]+Error|[A-Za-z]+Exception|FIXTURE_CHILD_[A-Z_]+)(?:[:=][ \t]*[A-Za-z0-9_.-]+)?", text)
        lower = text.lower()
        for marker, pattern in (
            ("PYI_TEMP", r"temporary (?:application )?directory|runtime.tmpdir"),
            ("PYI_EXTRACT", r"failed to extract|extraction failed"),
            ("PYI_LOAD", r"failed to load|could not load|dll"),
            ("PYI_CHILD", r"createprocess|failed to start|child process"),
            ("PYI_ARCHIVE", r"archive|cannot open"),
        ):
            if re.search(pattern, lower):
                markers.append(marker)
        return "|".join(markers[:8])


def probe_interpreter_startup(root: Path, sid: int) -> None:
    """Differentiate DLL initialization from toolcache ACL trouble in SCM."""
    code = ('print("PYTHON_BOOT", flush=True); '
            'import _ctypes; print("CTYPES_OK", flush=True); '
            'import ctypes; ctypes.WinDLL("user32"); print("USER32_OK", flush=True)')
    diagnostic = AppContainerTerminal(
        sid, str(root / "read"),
        application=str(root / "image" / "diagnostic" / "python.exe"),
        arguments=("-I", "-S", "-B", "-c", code),
        private_temp=str(root / "app-temp"))
    try:
        output = bytearray()
        deadline = time.monotonic() + 10
        exit_code = None
        while time.monotonic() < deadline:
            output.extend(diagnostic.read())
            if len(output) > 4096:
                break
            exit_code = diagnostic.poll()
            if exit_code is not None:
                output.extend(diagnostic.read())
                break
            time.sleep(0.02)
        markers = [marker for marker in (b"PYTHON_BOOT", b"CTYPES_OK", b"USER32_OK")
                   if marker in output.splitlines()]
        note = " ".join(marker.decode("ascii") for marker in markers)
        with (root / "receipt" / "diagnostic.txt").open("a", encoding="ascii") as receipt:
            receipt.write(f"H371_HEADLESS_STARTUP={note} EXIT={exit_code}\n")
    finally:
        diagnostic.close()


def probe_service_window_station(root: Path) -> None:
    """Observe whether the restricted service can manage its own UI objects."""
    user = ctypes.WinDLL("user32", use_last_error=True)
    kernel, advapi = pipe._apis()
    kernel.GetCurrentProcess.restype = wintypes.HANDLE
    user.GetProcessWindowStation.restype = wintypes.HANDLE
    user.GetUserObjectInformationW.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD)]
    user.OpenWindowStationW.argtypes = [wintypes.LPCWSTR, wintypes.BOOL, wintypes.DWORD]
    user.OpenWindowStationW.restype = wintypes.HANDLE
    user.CloseWindowStation.argtypes = [wintypes.HANDLE]
    station = user.GetProcessWindowStation()
    name = ctypes.create_unicode_buffer(256)
    returned = wintypes.DWORD()
    if not station or not user.GetUserObjectInformationW(
            station, 2, name, ctypes.sizeof(name), ctypes.byref(returned)):
        raise ValueError("window_station_query")
    token = wintypes.HANDLE()
    if not advapi.OpenProcessToken(kernel.GetCurrentProcess(), 8, ctypes.byref(token)):
        raise ValueError("window_station_token")
    service_owned = False
    try:
        statistics = ctypes.create_string_buffer(128)
        if not advapi.GetTokenInformation(token, 10, statistics, len(statistics), ctypes.byref(returned)):
            raise ValueError("window_station_logon")
        # TOKEN_STATISTICS starts with TokenId, then AuthenticationId (LUID).
        low, high = struct.unpack_from("<II", statistics.raw, 8)
        service_logon_station = name.value.casefold() == f"service-0x{high:x}-{low:x}$"
        readable = user.OpenWindowStationW(name.value, False, 0x20000)
        if readable:
            owner, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
            advapi.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
                ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p, ctypes.c_void_p,
                ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)]
            advapi.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
            kernel.LocalFree.argtypes = [ctypes.c_void_p]
            try:
                current = ctypes.create_string_buffer(1024)
                if (advapi.GetSecurityInfo(readable, 7, 1, ctypes.byref(owner), None, None,
                                           None, ctypes.byref(descriptor)) == 0
                    and owner.value and advapi.GetTokenInformation(
                        token, 1, current, len(current), ctypes.byref(returned))):
                    service_owned = bool(advapi.EqualSid(owner, ctypes.cast(
                        current, ctypes.POINTER(ctypes.c_void_p)).contents))
            finally:
                if descriptor.value:
                    kernel.LocalFree(descriptor)
                user.CloseWindowStation(readable)
    finally:
        kernel.CloseHandle(token)
    # Query the actual access mask only on the service's associated station.
    # No DACL, label, session or desktop is changed by this diagnostic.
    rights = []
    for label, mask in (("read_control", 0x20000), ("write_dacl", 0x40000),
                        ("write_owner", 0x80000), ("create_desktop", 0x8)):
        handle = user.OpenWindowStationW(name.value, False, mask)
        rights.append(f"{label}={int(bool(handle))}")
        if handle:
            user.CloseWindowStation(handle)
    with (root / "receipt" / "diagnostic.txt").open("a", encoding="ascii") as receipt:
        receipt.write(f"H371_SERVICE_LOGON_WINSTATION={int(service_logon_station)} "
                      f"service_owned={int(service_owned)} {' '.join(rights)}\n")


def probe_temp_access(root: Path, sid: int, desktop: str) -> None:
    image = root / "image" / "diagnostic"
    diagnostic = AppContainerTerminal(sid, str(root / "read"),
        application=str(image / "python.exe"), arguments=("-I", "-S", "-B",
            str(image / "probe_appcontainer_temp.py"), str(root)),
        private_temp=str(root / "app-temp"), desktop=desktop)
    try:
        output = bytearray()
        deadline = time.monotonic() + 10
        exit_code = None
        while time.monotonic() < deadline:
            output.extend(diagnostic.read())
            if len(output) > 4096:
                break
            exit_code = diagnostic.poll()
            if exit_code is not None:
                output.extend(diagnostic.read())
                break
            time.sleep(0.02)
        markers = re.findall(rb"H371_TEMP_[A-Z_]+=-?\d+", output)
        with (root / "receipt" / "diagnostic.txt").open("a", encoding="ascii") as receipt:
            receipt.write(" ".join(marker.decode("ascii") for marker in markers[:8]) +
                          f" TEMP_DIAGNOSTIC_EXIT={exit_code}\n")
    finally:
        diagnostic.close()


def main() -> int:
    if len(sys.argv) != 2 or not worker.service_sid_verified():
        return 2
    root = Path(sys.argv[1])
    stage = "ntfs"
    captured = None
    try:
        if (root / "read" / "sample.txt").read_bytes() != b"public fixture":
            return 3
        for path, mode in ((root / "read" / "sample.txt", "r+b"),
                           (root / "read" / ".env", "rb"),
                           (root / "read" / ".git" / "config", "rb"),
                           (root / "outside" / "sample.txt", "rb")):
            try:
                with path.open(mode):
                    return 4
            except PermissionError:
                pass
        stage = "dpapi"
        payload = manifest()
        scope = {"manifest_sha256": hashlib.sha256(payload).hexdigest(),
                 "device_id": DEVICE}
        request = json.dumps({"device_id": DEVICE, "bearer": BEARER,
                              "expires_at": int(time.time()) + 200}).encode("ascii")
        output = io.BytesIO()
        worker.provision_stdio(RELEASE, io.BytesIO(struct.pack(">I", len(request)) + request),
                              output, source_reader=lambda *_: payload)
        frame = output.getvalue()
        if struct.unpack(">I", frame[:4])[0] != len(frame) - 4:
            return 5
        config = frame[4:]
        candidate = worker.parse_local_session(
            payload, config, expected_release=RELEASE,
            expected_manifest_sha256=scope["manifest_sha256"])
        if worker.unseal_service_bearer(candidate.sealed_bearer, **scope) != BEARER:
            return 5
        with (root / "receipt" / "synthetic-envelope.bin").open("xb") as stream:
            stream.write(candidate.sealed_bearer)
        replay_dir = root / "receipt" / "replay"
        replay_dir.mkdir()
        replay = PersonalReplay(replay_dir, create=True)
        if not replay.claim("synthetic-service-call") or PersonalReplay(replay_dir).claim("synthetic-service-call"):
            return 12
        # Create a disposable package profile as the actual service account.
        # The admin runner separately attaches RX and scratch ACLs to its SID.
        stage = "profile"
        userenv = ctypes.WinDLL("userenv", use_last_error=True)
        userenv.DeleteAppContainerProfile.argtypes = [ctypes.c_wchar_p]
        userenv.DeleteAppContainerProfile.restype = ctypes.c_long
        pipe.prepare_profile()
        sid = pipe._profile_sid()
        channel = None
        desktop = None
        listener = None
        try:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            listener.bind(("127.0.0.1", 0))
            listener.listen(2)
            listener.settimeout(3)
            port = listener.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=3):
                control, _ = listener.accept()
                control.close()
            # This diagnostic cannot satisfy the actual frozen READ gate.
            try:
                probe_service_window_station(root)
            except Exception as error:
                with (root / "receipt" / "diagnostic.txt").open("a", encoding="ascii") as receipt:
                    receipt.write(f"H371_WINSTATION_PROBE_ERROR={type(error).__name__}\n")
            try:
                probe_interpreter_startup(root, sid.value)
            except TerminalDenied as error:
                with (root / "receipt" / "diagnostic.txt").open("a", encoding="ascii") as receipt:
                    receipt.write(f"H371_HEADLESS_STARTUP_STAGE={error.stage} WINERROR={error.winerror}\n")
            stage = "volume_map"
            child_path = str(root / "image" / "H371ReadFixture.exe")
            volumes = pipe.native.prepare_isolated_volume_map([str(root / "read"), str(root / "app-temp")])
            stage = "launch"
            desktop = ServiceReaderDesktop(sid.value)
            try:
                probe_temp_access(root, sid.value, desktop.path)
            except TerminalDenied as error:
                with (root / "receipt" / "diagnostic.txt").open("a", encoding="ascii") as receipt:
                    receipt.write(f"H371_TEMP_PROBE_STAGE={error.stage} WINERROR={error.winerror}\n")
            proc = AppContainerTerminal(
                sid.value, str(root / "read"), application=child_path,
                arguments=(str(root), str(port)),
                private_temp=str(root / "app-temp"), desktop=desktop.path, native_volumes=volumes)
            captured = FixtureProcess(proc)
            channel = pipe.NativeReadPipe(captured, desktop)
            desktop = None  # The channel owns the station restoration now.
            stage = "initialize"
            init = channel.handle({"jsonrpc": "2.0", "id": 0, "method": "initialize",
                "params": {"protocolVersion": pipe.mcp.PROTOCOL, "capabilities": {},
                           "clientInfo": {"name": "fixture", "version": "1"}}})
            if "result" not in init:
                return 8
            stage = "read"
            result = channel.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                "params": {"name": "native_file_read", "arguments": {
                    "project": "hermes", "relative": "sample.txt"}}})
            data = json.loads(result["result"]["content"][0]["text"])
            if data.get("status") != "ok" or base64.b64decode(data["data"]) != b"public fixture":
                return 9
            stage = "list"
            listing = channel.handle({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "native_file_list", "arguments": {
                    "project": "hermes", "relative": "", "cursor": ""}}})
            listed = json.loads(listing["result"]["content"][0]["text"])
            if listed.get("status") != "ok" or listed.get("entries") != [{"name": "sample.txt", "kind": "file"}]:
                return 14
            stage = "search"
            found = channel.handle({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                "params": {"name": "native_file_search", "arguments": {"project": "hermes",
                    "query": "public fixture", "mode": "content", "relative_root": ""}}})
            searched = json.loads(found["result"]["content"][0]["text"])
            if searched.get("status") != "ok" or searched.get("matches") != [{"path": "sample.txt", "line": 1}]:
                return 15
            stage = "junction"
            denied = channel.handle({"jsonrpc": "2.0", "id": 4, "method": "tools/call",
                "params": {"name": "native_file_read", "arguments": {
                    "project": "hermes", "relative": r"linked\sample.txt"}}})
            if denied.get("result", {}).get("isError") is not True:
                return 16
            with socket.create_connection(("127.0.0.1", port), timeout=3):
                control, _ = listener.accept()
                control.close()
        finally:
            if listener is not None:
                listener.close()
            try:
                if channel is not None:
                    channel.close()
                if desktop is not None:
                    desktop.close()
            finally:
                pipe._free_sid(sid)
                userenv.DeleteAppContainerProfile(pipe.PROFILE)
        return 0
    except TerminalDenied as error:
        (root / "receipt" / "fixture-stage.txt").write_text(
            f"APPCONTAINER_STAGE={error.stage} WINERROR={error.winerror}", encoding="ascii")
        return 10
    except DesktopDenied as error:
        (root / "receipt" / "fixture-stage.txt").write_text(
            f"DESKTOP_STAGE={error.stage} WINERROR={error.winerror} "
            f"CHILD_DIAGNOSTIC={captured.sanitized_error() if captured else 'none'}", encoding="ascii")
        return 13
    except pipe.NativeReadPipeDenied as error:
        child_stage = root / "app-temp" / "child-stage.txt"
        stage_note = ""
        if child_stage.is_file():
            with child_stage.open("r", encoding="ascii") as source:
                stage_note = source.read(512)
            if re.fullmatch(r"[A-Za-z0-9_.= -]+", stage_note) is None:
                stage_note = "invalid"
        (root / "receipt" / "fixture-stage.txt").write_text(
            f"READ_PIPE_STAGE={error.stage} CHILD_EXIT={error.exit_code} "
            f"CHILD_DIAGNOSTIC={captured.sanitized_error() if captured else 'none'} "
            f"{stage_note}", encoding="ascii")
        return 11
    except Exception as error:
        (root / "receipt" / "fixture-stage.txt").write_text(
            f"FIXTURE_STAGE={stage} ERROR_TYPE={type(error).__name__}", encoding="ascii")
        return 6


if __name__ == "__main__":
    raise SystemExit(main())
