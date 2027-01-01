"""H454 original-Windows native READ worker for the existing authenticated BRC.

This runs ONE real outbound read-only WSS session as an isolated Windows
virtual service account. It reads only two fixed protected ProgramData files,
unseals the bearer under DPAPI CurrentUser for THAT service identity, verifies
live owner-bound status via the existing BRC relay, and calls the previously
reviewed Win32 handle-bound original-file adapter.

The Windows SCM binary/installer must independently check its service SID,
private ACLs and original-root permissions BEFORE launching this worker.
This module does not install, pair, change ACLs, create files or grant
process/write capabilities. No user-controlled file path, URL, token,
device ID or callback may be supplied on the public CLI.
"""
from __future__ import annotations

import argparse
import base64
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import time
from typing import Any, Callable

from device_fabric.native_brc_status import PUBLIC
from device_fabric.native_brc_enrollment import Paired
from device_fabric import windows_native_dpapi as dpapi
from device_fabric import native_private_tls as private_tls
from device_fabric import windows_native_read_pipe as read_pipe
from device_fabric.personal_replay import PersonalReplay
from device_fabric.windows_native_reenrollment import (
    PrivateWindowsSession, parse_local_session as _parse_local_session, run_once as read_session,
    SCHEMA, RELAY, MAX_BEARER_LIFETIME_SECONDS,
)

SERVICE_ACCOUNT = r"NT SERVICE\HermesCommanderNative"
STATE = Path(r"C:\ProgramData\HermesCommanderNative")
MANIFEST = STATE / "manifest.json"
CONFIG = STATE / "device.json"
CA = STATE / "ca.crt"
CA_PIN = STATE / "ca.sha256"
REPLAY = STATE / "Replay"
SHA40 = re.compile(r"[0-9a-f]{40}\Z")
SHA64 = re.compile(r"[0-9a-f]{64}\Z")
MAX_MANIFEST = 8192
MAX_CONFIG = 8192
FILE_ATTRIBUTE_REPARSE_POINT = 0x400
TOKEN_QUERY = 0x0008


class Win32WorkerDenied(ValueError):
    """Generic refusal: no host path, bearer, code or OS error message."""


def parse_local_session(manifest: bytes, config: bytes, *, expected_release: str,
                        expected_manifest_sha256: str) -> PrivateWindowsSession:
    """The SCM service accepts only the separately owner-approved four-root pilot."""
    return _parse_local_session(manifest, config, expected_release=expected_release,
        expected_manifest_sha256=expected_manifest_sha256, windows_service_pilot=True)


class _SidAndAttributes(ctypes.Structure):
    _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]


class _TokenUser(ctypes.Structure):
    _fields_ = [("user", _SidAndAttributes)]


def service_sid_verified() -> bool:
    return _restricted_account(SERVICE_ACCOUNT)


def hc4_sid_verified() -> bool:
    """Never use the native reader identity for a command session."""
    return _restricted_account(r"NT SERVICE\HermesCommanderHC4")


def _restricted_account(account: str) -> bool:
    """Check the ACTUAL kernel process token SID, not an environment flag."""
    if os.name != "nt":
        return False
    token = wintypes.HANDLE()
    kernel = None
    try:
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        kernel.CloseHandle.restype = wintypes.BOOL
        advapi.OpenProcessToken.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
        ]
        advapi.OpenProcessToken.restype = wintypes.BOOL
        advapi.GetTokenInformation.argtypes = [
            wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p,
            wintypes.DWORD, ctypes.POINTER(wintypes.DWORD),
        ]
        advapi.GetTokenInformation.restype = wintypes.BOOL
        advapi.LookupAccountNameW.argtypes = [
            wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p,
            ctypes.POINTER(wintypes.DWORD), wintypes.LPWSTR,
            ctypes.POINTER(wintypes.DWORD), ctypes.POINTER(wintypes.DWORD),
        ]
        advapi.LookupAccountNameW.restype = wintypes.BOOL
        advapi.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        advapi.EqualSid.restype = wintypes.BOOL
        advapi.IsTokenRestricted.argtypes = [wintypes.HANDLE]
        advapi.IsTokenRestricted.restype = wintypes.BOOL
        if not advapi.OpenProcessToken(
            kernel.GetCurrentProcess(), TOKEN_QUERY, ctypes.byref(token),
        ):
            return False
        is_container = wintypes.DWORD()
        returned = wintypes.DWORD()
        if (not advapi.GetTokenInformation(token, 29, ctypes.byref(is_container),
                                           ctypes.sizeof(is_container), ctypes.byref(returned))
            or is_container.value != 0):
            return False

        size = wintypes.DWORD(0)
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        if not 1 <= size.value <= 8192:
            return False
        memory = ctypes.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(
            token, 1, memory, size, ctypes.byref(size),
        ):
            return False
        current_sid = ctypes.cast(memory, ctypes.POINTER(_TokenUser)).contents.user.sid
        if not current_sid:
            return False
        sid_bytes = wintypes.DWORD(0)
        domain_chars = wintypes.DWORD(0)
        sid_type = wintypes.DWORD(0)
        advapi.LookupAccountNameW(
            None, account, None, ctypes.byref(sid_bytes),
            None, ctypes.byref(domain_chars), ctypes.byref(sid_type),
        )
        if not 1 <= sid_bytes.value <= 256 or domain_chars.value > 256:
            return False
        expected_sid = ctypes.create_string_buffer(sid_bytes.value)
        domain = ctypes.create_unicode_buffer(max(1, domain_chars.value))
        if not advapi.LookupAccountNameW(
            None, account, expected_sid, ctypes.byref(sid_bytes),
            domain, ctypes.byref(domain_chars), ctypes.byref(sid_type),
        ):
            return False
        if not (advapi.EqualSid(current_sid, expected_sid)
                and advapi.IsTokenRestricted(token)):
            return False
        # TokenRestrictedSids is a TOKEN_GROUPS structure. Require the exact
        # service SID in the restricting list, not just any restricted token.
        class RestrictedGroups(ctypes.Structure):
            _fields_ = [("count", wintypes.DWORD),
                        ("first", _SidAndAttributes)]

        size = wintypes.DWORD(0)
        advapi.GetTokenInformation(token, 11, None, 0, ctypes.byref(size))
        if not ctypes.sizeof(RestrictedGroups) <= size.value <= 65536:
            return False
        groups = ctypes.create_string_buffer(size.value)
        if not advapi.GetTokenInformation(
            token, 11, groups, size, ctypes.byref(size),
        ):
            return False
        count = ctypes.cast(groups, ctypes.POINTER(RestrictedGroups)).contents.count
        offset = RestrictedGroups.first.offset
        if not 0 < count <= (size.value - offset) // ctypes.sizeof(_SidAndAttributes):
            return False
        entries = (_SidAndAttributes * count).from_buffer(groups, offset)
        return any(entry.sid and advapi.EqualSid(entry.sid, expected_sid)
                   for entry in entries)
    except Exception:
        return False
    finally:
        try:
            if token.value and kernel is not None:
                kernel.CloseHandle(token)
        except Exception:
            pass


def _service_entropy(*, manifest_sha256: str, device_id: str) -> bytes:
    if (type(device_id) is str and re.fullmatch(r"h454-win-scm-[0-9a-f]{32}", device_id)
            and type(manifest_sha256) is str and SHA64.fullmatch(manifest_sha256)):
        return hashlib.sha256(b"H371\0SCM_V1\0" + manifest_sha256.encode("ascii")
                              + device_id.encode("ascii")).digest()
    raise Win32WorkerDenied("native_win32_worker_denied")


def seal_service_bearer(bearer: str, *, manifest_sha256: str, device_id: str) -> bytes:
    """Provisioning primitive for the verified restricted service identity."""
    if not service_sid_verified() or type(bearer) is not str or not dpapi.TOKEN.fullmatch(bearer):
        raise Win32WorkerDenied("native_win32_worker_denied")
    try:
        return dpapi._crypt(bearer.encode("ascii"), _service_entropy(
            manifest_sha256=manifest_sha256, device_id=device_id), decrypt=False)
    except Exception:
        raise Win32WorkerDenied("native_win32_worker_denied") from None


def unseal_service_bearer(sealed: bytes, *, manifest_sha256: str, device_id: str) -> str:
    if (not service_sid_verified() or type(sealed) is not bytes
        or not 32 <= len(sealed) <= dpapi.MAX_CIPHERTEXT):
        raise Win32WorkerDenied("native_win32_worker_denied")
    try:
        value = dpapi._crypt(sealed, _service_entropy(
            manifest_sha256=manifest_sha256, device_id=device_id), decrypt=True).decode("ascii")
        if not dpapi.TOKEN.fullmatch(value):
            raise ValueError()
        return value
    except Exception:
        raise Win32WorkerDenied("native_win32_worker_denied") from None


def prepare_service_device_config(
    manifest: bytes, paired: Paired, *, expected_release: str, expires_at: int,
) -> bytes:
    """Construct protected state in the actual SCM identity after enrollment.

    The trusted local provisioner must obtain the authenticated pairing,
    publish the encrypted result with an administrator-owned read-only DACL,
    and keep the existing identity available until acceptance. No disk or
    relay mutation occurs here.
    """
    try:
        if (not service_sid_verified() or type(manifest) is not bytes
            or not 0 < len(manifest) <= MAX_MANIFEST or type(paired) is not Paired
            or paired.target != "windows"
            or paired.ws_url not in (RELAY, "wss://mcp.mikemoore.top/ws")
            or type(expires_at) is not int
            or not 0 < expires_at - time.time() <= MAX_BEARER_LIFETIME_SECONDS):
            raise ValueError()
        digest = hashlib.sha256(manifest).hexdigest()
        fields = {
            "schema": SCHEMA, "target": "windows", "release_sha": expected_release,
            "manifest_sha256": digest, "device_id": paired.device_id,
            "relay_url": RELAY, "expires_at": expires_at,
            "sealed_bearer_b64": base64.b64encode(bytes(32)).decode("ascii"),
        }

        def encoded() -> bytes:
            return json.dumps(fields, ensure_ascii=True, sort_keys=True,
                              separators=(",", ":"), allow_nan=False).encode("ascii")

        # Reject malformed or mismatched manifests and device identities
        # before DPAPI receives plaintext.
        parse_local_session(manifest, encoded(), expected_release=expected_release,
                            expected_manifest_sha256=digest)
        sealed = seal_service_bearer(paired.token, manifest_sha256=digest,
                                     device_id=paired.device_id)
        fields["sealed_bearer_b64"] = base64.b64encode(sealed).decode("ascii")
        result = encoded()
        parse_local_session(manifest, result, expected_release=expected_release,
                            expected_manifest_sha256=digest)
        return result
    except Exception:
        raise Win32WorkerDenied("native_win32_worker_denied") from None


def provision_stdio(expected_release: str, source, sink, *,
                    source_reader: Callable[[Path, int], bytes] | None = None,
                    profile_prepare: Callable[[], None] | None = None) -> None:
    """One bounded private input and encrypted output under the service token.

    The supervisor owns the administrator-only local pipe. This child never
    creates credentials, reaches the relay, changes files or echoes input.
    """
    try:
        if not service_sid_verified():
            raise ValueError()
        header = source.read(4)
        if len(header) != 4:
            raise ValueError()
        size = struct.unpack(">I", header)[0]
        if not 1 <= size <= 4096:
            raise ValueError()
        raw = source.read(size)
        if len(raw) != size:
            raise ValueError()
        fields = json.loads(raw.decode("ascii"), object_pairs_hook=read_pipe.mcp._unique_object)
        if type(fields) is not dict or set(fields) != {"device_id", "bearer", "expires_at"}:
            raise ValueError()
        manifest = (source_reader or _private_file)(MANIFEST, MAX_MANIFEST)
        result = prepare_service_device_config(
            manifest, Paired("windows", fields["device_id"], fields["bearer"], RELAY),
            expected_release=expected_release, expires_at=fields["expires_at"])
        if profile_prepare is not None:
            profile_prepare()
        sink.write(struct.pack(">I", len(result)) + result)
        sink.flush()
    except Exception:
        raise Win32WorkerDenied("native_win32_worker_denied") from None


def prepare_local_runtime_state() -> None:
    """Create only the approved package profile and private replay journal."""
    if not service_sid_verified():
        raise Win32WorkerDenied("native_win32_worker_denied")
    read_pipe.prepare_profile()
    PersonalReplay(REPLAY, create=True)


def _private_file(path: Path, limit: int) -> bytes:
    """Read exact fixed local state, never paths chosen by remote requests.

    The enclosing SCM must have already verified the NTFS DACL and service
    SID. A privileged administrator changing its protected state is outside
    the unprivileged native service threat boundary.
    """
    try:
        if path not in (MANIFEST, CONFIG, CA, CA_PIN):
            raise Win32WorkerDenied("native_win32_worker_denied")
        for ancestor in (path, path.parent, path.parent.parent):
            entry = ancestor.lstat()
            if (entry.st_file_attributes & FILE_ATTRIBUTE_REPARSE_POINT):
                raise Win32WorkerDenied("native_win32_worker_denied")
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode)
            or not 0 < info.st_size <= limit
            or info.st_nlink != 1):
            raise Win32WorkerDenied("native_win32_worker_denied")
        with path.open("rb") as stream:
            payload = stream.read(limit + 1)
            final = os.fstat(stream.fileno())
        if (len(payload) != info.st_size or len(payload) > limit
            or final.st_dev != info.st_dev or final.st_ino != info.st_ino
            or final.st_size != info.st_size):
            raise Win32WorkerDenied("native_win32_worker_denied")
        return payload
    except Exception:
        raise Win32WorkerDenied("native_win32_worker_denied") from None


def run_trusted_once(
    *, expected_release: str,
    connector: Callable[..., Any] | None = None,
    sid_gate: Callable[[], bool] = service_sid_verified,
    source_reader: Callable[[Path, int], bytes] = _private_file,
    unseal: Callable[..., str] = unseal_service_bearer,
    owner_status: Callable[..., Callable[[], bool]] | None = None,
    on_verified_welcome: Callable[[], None] | None = None,
    local_session_factory: Callable[[], Any] | None = None,
) -> str:
    """Execute bounded Win32 read via actual service ID + owner status.

    Injectable gates exist only for non-host unit tests. Production CLI does
    not accept callbacks, file paths, device IDs or network endpoints.
    """
    if (type(expected_release) is not str
        or SHA40.fullmatch(expected_release) is None
        or not all(callable(x) for x in
            (sid_gate, source_reader, unseal))
        or ((connector is None) != (owner_status is None))
        or (connector is None and local_session_factory is None)
        or (owner_status is not None and not callable(owner_status))
        or (local_session_factory is not None and not callable(local_session_factory))
        or (connector is not None and not callable(connector))
        or (on_verified_welcome is not None and not callable(on_verified_welcome))):
        raise Win32WorkerDenied("native_win32_worker_denied")
    try:
        if sys.platform != "win32" or sid_gate() is not True:
            raise Win32WorkerDenied("native_win32_worker_denied")
        manifest = source_reader(MANIFEST, MAX_MANIFEST)
        config = source_reader(CONFIG, MAX_CONFIG)
        if type(manifest) is not bytes or type(config) is not bytes:
            raise Win32WorkerDenied("native_win32_worker_denied")
        digest = hashlib.sha256(manifest).hexdigest()
        candidate: PrivateWindowsSession = parse_local_session(
            manifest, config,
            expected_release=expected_release,
            expected_manifest_sha256=digest,
        )
        # Reject an expired/far-future credential before even unsealing
        # DPAPI or contacting the owner relay; also rechecked per WSS IO.
        remaining = candidate.expires_at - time.time()
        if not 0 < remaining <= 3600:
            raise Win32WorkerDenied("native_win32_worker_denied")
        if sid_gate() is not True:
            raise Win32WorkerDenied("native_win32_worker_denied")
        replay = None
        if connector is None:
            replay = PersonalReplay(REPLAY)
            # Use only the independently protected CA and exact existing
            # loopback relay. No public DNS, ambient proxy or public fallback.
            ca = source_reader(CA, private_tls.CA_MAX_BYTES)
            pin = source_reader(CA_PIN, 64)
            if (type(ca) is not bytes or type(pin) is not bytes
                or hashlib.sha256(ca).hexdigest().encode("ascii") != pin
                or ca.count(b"-----BEGIN CERTIFICATE-----") != 1
                or not ca.startswith(b"-----BEGIN CERTIFICATE-----")
                or not ca.rstrip().endswith(b"-----END CERTIFICATE-----")):
                raise Win32WorkerDenied("native_win32_worker_denied")
            private_tls._context(ca)
            relay = private_tls.PrivateRelay("windows", expected_release,
                                             private_tls.WINDOWS_LOOPBACK, ca)
            from websockets.sync.client import connect
            connector = private_tls.private_websocket_connector(relay, connect)

            def owner_status(*, target, device_id, bearer, base_url):
                if base_url != PUBLIC:
                    raise Win32WorkerDenied("native_win32_worker_denied")
                from device_fabric.h371_scm_status import active as scm_active
                return lambda: scm_active(relay, device_id, bearer)
        bearer = unseal(
            candidate.sealed_bearer,
            manifest_sha256=digest, device_id=candidate.device_id,
        )
        if type(bearer) is not str:
            raise Win32WorkerDenied("native_win32_worker_denied")
        live = owner_status(
            target="windows", device_id=candidate.device_id,
            bearer=bearer, base_url=PUBLIC,
        )
        if not callable(live) or live() is not True:
            raise Win32WorkerDenied("native_win32_worker_denied")
        def active() -> bool:
            return live() is True

        def revoke() -> bool:
            return active() is not True

        options = dict(
            connector=connector,
            service_os_verified=sid_gate,
            owner_pair_verified=active,
            is_device_revoked=revoke,
            unseal_bearer=lambda sealed: bearer
            if sealed == candidate.sealed_bearer else "",
        )
        if on_verified_welcome is not None:
            options["on_verified_welcome"] = on_verified_welcome
            options["bounded_reconnect"] = True
        if local_session_factory is not None:
            options["local_session_factory"] = local_session_factory
        if replay is not None:
            options["claim_call"] = replay.claim
            options["bounded_reconnect"] = True
        return read_session(candidate, **options)
    except Exception:
        raise Win32WorkerDenied("native_win32_worker_denied") from None


def _release_probe_profile() -> None:
    """Only invoked after this probe created and verified the fixed profile."""
    api = ctypes.WinDLL("userenv", use_last_error=True)
    api.DeleteAppContainerProfile.argtypes = [wintypes.LPCWSTR]
    api.DeleteAppContainerProfile.restype = ctypes.c_long
    if api.DeleteAppContainerProfile(read_pipe.PROFILE) != 0:
        raise Win32WorkerDenied("probe_cleanup_denied")


def _probe_request():
    return {"jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": {"protocolVersion": read_pipe.mcp.PROTOCOL,
                       "capabilities": {}, "clientInfo": {"name": "offline-acl", "version": "1"}}}


def _probe_only(source, sink):
    # No general MCP service is exposed by the pre-enrollment process.
    frame = json.dumps(_probe_request(), separators=(",", ":")).encode("ascii") + b"\n"
    if source.readline(len(frame) + 1) != frame:
        return 2
    reply = read_pipe.mcp.McpSession().handle(_probe_request())
    sink.write(json.dumps(reply, separators=(",", ":")).encode("ascii") + b"\n")
    sink.flush()
    # The broker closes stdin after consuming the response.
    return 0 if source.read(1) == b"" else 2


def offline_isolation_check() -> int:
    """Fixed stage codes only. No configuration, DPAPI, MCP tools or relay."""
    stage = 41
    try:
        if not service_sid_verified():
            return stage
        stage = 42
        if not read_pipe.verified_frozen_scratch(str(STATE / "Temp")):
            return stage
        stage = 43
        # The creator rejects existing profiles. Never delete on creation failure.
        read_pipe.prepare_profile()
        try:
            stage = 44
            reader = read_pipe.NativeReadPipe.launch(probe=True)
            try:
                stage = 45
                reply = reader.handle(_probe_request())
                result = reply.get("result")
                if (not isinstance(result, dict) or result.get("serverInfo") != read_pipe.mcp.SERVER
                        or result.get("protocolVersion") != read_pipe.mcp.PROTOCOL):
                    return stage
            except read_pipe.NativeReadPipeDenied as exc:
                if type(exc.exit_code) is int and 51 <= exc.exit_code <= 58:
                    return exc.exit_code
                return 45
            finally:
                reader.close()
        finally:
            try:
                _release_probe_profile()
            except Exception:
                stage = 46
                raise
        return 0
    except Exception:
        return stage


class _SafeParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse's default error includes unknown values, which could
        # disclose a mistaken --token argument into a service journal.
        raise Win32WorkerDenied("native_win32_worker_denied")


def main(argv: list[str] | None = None) -> int:
    actual_args = sys.argv[1:] if argv is None else argv
    if actual_args == ["--offline-isolation"]:
        return offline_isolation_check()
    probe = actual_args == ["--isolated-probe-stdio"]
    if probe or actual_args == ["--isolated-read-stdio"]:
        # This branch accepts no bearer, manifest, executable or root input.
        # Report only the gate, never paths, Win32 errors or child output.
        checks = (
            read_pipe.configure_service_pilot_roots,
            lambda: read_pipe.configure_reader_volumes(read_pipe.SCRATCH),
            lambda: read_pipe.verified_frozen_scratch(read_pipe.SCRATCH),
            read_pipe.verified_reader_desktop,
            (lambda: read_pipe.verified_read_roots(probe=True)) if probe else read_pipe.verified_read_roots,
            read_pipe.verified_scm_descendants,
            read_pipe.verified_excluded_pilot_root,
        )
        for code, check in enumerate(checks, start=51):
            try:
                if check() is not True:
                    return code
            except Exception:
                return code
        if probe:
            if read_pipe.verified_probe_state() is not True:
                return 58
            return _probe_only(sys.stdin.buffer, sys.stdout.buffer)
        return read_pipe.mcp.serve(sys.stdin.buffer, sys.stdout.buffer)
    parser = _SafeParser(
        description="Hermes original Windows native owner-paired READ worker")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--run-once", action="store_true")
    mode.add_argument("--provision-stdio", action="store_true")
    parser.add_argument("--service-supervised", action="store_true")
    parser.add_argument("--release-sha", required=True)
    try:
        opts = parser.parse_args(argv)
        if not opts.service_supervised or not read_pipe.verified_frozen_scratch(str(STATE / "Temp")):
            raise Win32WorkerDenied("native_win32_worker_denied")
        if opts.provision_stdio:
            provision_stdio(opts.release_sha, sys.stdin.buffer, sys.stdout.buffer,
                            profile_prepare=prepare_local_runtime_state)
            return 0
        options = {}
        if opts.service_supervised:
            # Only a service-SID process may reach this marker after
            # owner status and an authenticated WSS welcome both pass.
            options["on_verified_welcome"] = lambda: print(
                "H454_NATIVE_BRC_SESSION_READY=YES", flush=True)
        run_trusted_once(expected_release=opts.release_sha,
                         local_session_factory=read_pipe.NativeReadPipe.launch, **options)
        return 0
    except Win32WorkerDenied:
        print("H454_NATIVE_WIN32_WORKER=DENIED", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
