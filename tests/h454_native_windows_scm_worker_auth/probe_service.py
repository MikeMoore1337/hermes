"""Disposable SCM fixture using synthetic files and a synthetic bearer."""
import hashlib
import base64
import ctypes
import json
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from scripts import h454_native_win32_worker as worker
from device_fabric import windows_native_read_pipe as pipe
from device_fabric.windows_appcontainer_terminal import AppContainerTerminal, TerminalDenied
from tests.test_h454_windows_native_reenrollment import BEARER, DEVICE, RELEASE, manifest


def main() -> int:
    if len(sys.argv) != 2 or not worker.service_sid_verified():
        return 2
    root = Path(sys.argv[1])
    stage = "ntfs"
    try:
        if (root / "read" / "sample.txt").read_bytes() != b"public fixture":
            return 3
        for path, mode in ((root / "read" / "sample.txt", "r+b"),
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
        config = worker.prepare_service_device_config(
            payload, worker.Paired("windows", DEVICE, BEARER, worker.RELAY),
            expected_release=RELEASE, expires_at=int(time.time()) + 200)
        candidate = worker.parse_local_session(
            payload, config, expected_release=RELEASE,
            expected_manifest_sha256=scope["manifest_sha256"])
        if worker.unseal_service_bearer(candidate.sealed_bearer, **scope) != BEARER:
            return 5
        with (root / "receipt" / "synthetic-envelope.bin").open("xb") as stream:
            stream.write(candidate.sealed_bearer)
        # Create a disposable package profile as the actual service account.
        # The admin runner separately attaches RX and scratch ACLs to its SID.
        stage = "profile"
        userenv = ctypes.WinDLL("userenv", use_last_error=True)
        userenv.CreateAppContainerProfile.argtypes = [
            ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_wchar_p,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_void_p)]
        userenv.CreateAppContainerProfile.restype = ctypes.c_long
        userenv.DeleteAppContainerProfile.argtypes = [ctypes.c_wchar_p]
        userenv.DeleteAppContainerProfile.restype = ctypes.c_long
        sid = ctypes.c_void_p()
        if userenv.CreateAppContainerProfile(pipe.PROFILE, pipe.PROFILE, pipe.PROFILE,
                                             None, 0, ctypes.byref(sid)) != 0:
            return 7
        channel = None
        try:
            stage = "launch"
            child_path = str(Path(__file__).with_name("probe_appcontainer.py").resolve())
            proc = AppContainerTerminal(
                sid.value, str(root / "read"), application=sys.executable,
                arguments=("-B", child_path, str(root)),
                private_temp=str(root / "app-temp"))
            channel = pipe.NativeReadPipe(proc)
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
        finally:
            if channel is not None:
                channel.close()
            pipe._free_sid(sid)
            userenv.DeleteAppContainerProfile(pipe.PROFILE)
        return 0
    except TerminalDenied as error:
        (root / "receipt" / "fixture-stage.txt").write_text(
            f"APPCONTAINER_STAGE={error.stage} WINERROR={error.winerror}", encoding="ascii")
        return 10
    except pipe.NativeReadPipeDenied as error:
        (root / "receipt" / "fixture-stage.txt").write_text(
            f"READ_PIPE_STAGE={error.stage} CHILD_EXIT={error.exit_code}", encoding="ascii")
        return 11
    except Exception as error:
        (root / "receipt" / "fixture-stage.txt").write_text(
            f"FIXTURE_STAGE={stage} ERROR_TYPE={type(error).__name__}", encoding="ascii")
        return 6


if __name__ == "__main__":
    raise SystemExit(main())
