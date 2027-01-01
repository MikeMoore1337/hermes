"""Disposable SCM fixture using synthetic files and a synthetic bearer."""
import hashlib
import base64
import ctypes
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
from tests.test_h454_windows_native_reenrollment import BEARER, SCM_DEVICE as DEVICE, RELEASE, service_manifest as manifest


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
            stage = "volume_map"
            child_path = str(root / "image" / "H371ReadFixture.exe")
            volumes = pipe.native.prepare_isolated_volume_map([str(root / "read"), str(root / "app-temp")])
            stage = "launch"
            desktop = ServiceReaderDesktop(sid.value)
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
            stage = "stat"
            stat = channel.handle({"jsonrpc": "2.0", "id": 5, "method": "tools/call",
                "params": {"name": "native_file_stat", "arguments": {
                    "project": "hermes", "relative": "sample.txt"}}})
            metadata = json.loads(stat["result"]["content"][0]["text"])
            if (metadata.get("status") != "ok" or metadata.get("kind") != "file"
                or metadata.get("size_bytes") != len(b"public fixture")):
                return 17
            stage = "paged_search"
            found = channel.handle({"jsonrpc": "2.0", "id": 6, "method": "tools/call",
                "params": {"name": "native_file_search", "arguments": {"project": "hermes",
                    "query": "sample", "mode": "names", "relative_root": "", "cursor": ""}}})
            searched = json.loads(found["result"]["content"][0]["text"])
            if (searched.get("status") != "ok" or searched.get("next_cursor") != ""
                or searched.get("matches") != [{"path": "sample.txt", "kind": "file"}]):
                return 18
            stage = "excluded_project"
            denied_project = channel.handle({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                "params": {"name": "native_file_stat", "arguments": {
                    "project": "ai-development-toolkit", "relative": "README.md"}}})
            if denied_project.get("result", {}).get("isError") is not True:
                return 19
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
        # Reuse the restricted CI service *after* shutting the reader down.
        # The HC-4 tests provision independent ephemeral package SIDs and roots.
        stage = "hc4"
        from tests.hc4_windows_runner import check_disposable_service, WindowsHostAppContainerTests
        if not callable(getattr(WindowsHostAppContainerTests, 'test_hc4_wire_and_real_job', None)):
            raise ValueError("missing_host_wire_fixture")
        failure = check_disposable_service(root)
        if failure:
            (root / "receipt" / "fixture-stage.txt").write_text(
                "HC4_FIXTURE=" + failure, encoding="ascii")
            return 20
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
