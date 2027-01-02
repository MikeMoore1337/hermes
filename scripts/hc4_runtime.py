"""Fixed HC-4 acceptance runtime. No installation or first-use trust."""
from __future__ import annotations

from contextlib import contextmanager, ExitStack
import ctypes
from ctypes import wintypes
import hashlib
import json
from pathlib import Path
import socket
import ssl
import stat

from device_fabric import host_worker, host_decision_bridge as bridge, native_private_tls as tls
from device_fabric.host_service import ServiceDenied
from device_fabric.native_effect_admission import LocalAdmissionConfig
from device_fabric.windows_host_session import WindowsHostPin
from device_fabric.windows_native_read_pipe import _free_sid
from device_fabric.windows_native_service_desktop import ServiceReaderDesktop
from scripts.hc4_service_session import _identity

BASE = Path(r"C:\ProgramData\HermesCommanderHC4")
ROOT = Path(r"D:\Pet-projects\hermes\HC4 Acceptance")
PROFILE = "HermesCommanderHC4Acceptance"
COMMANDS = frozenset({
    ("cmd", "cd & echo Привет & echo diagnostic 1>&2 & exit /b 7"),
    ("cmd", "echo HC4WIRE & exit /b 7"),
    ("cmd", "set /p answer=waiting"),
    ("powershell", "$line=[Console]::ReadLine();[Console]::Out.WriteLine($line);"
                   "[Console]::Error.WriteLine('diagnostic');exit 0"),
})


def _sid():
    derive = ctypes.WinDLL("userenv").DeriveAppContainerSidFromAppContainerName
    derive.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    derive.restype = ctypes.c_long
    sid = ctypes.c_void_p()
    if derive(PROFILE, ctypes.byref(sid)) != 0 or not sid.value:
        raise ServiceDenied()
    return sid


def _pin():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\HermesCommanderHC4",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        digest, kind = winreg.QueryValueEx(key, "ActiveManifest")
        if kind != winreg.REG_SZ or not tls.SHA64.fullmatch(digest):
            raise ServiceDenied()
        return digest


def _file(path):
    meta = path.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_nlink != 1
            or meta.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not 0 < meta.st_size <= 65536 or path.resolve(strict=True) != path):
        raise ServiceDenied()
    with path.open("rb") as stream:
        result = stream.read(65537)
    if len(result) != meta.st_size:
        raise ServiceDenied()
    return result


@contextmanager
def acquire():
    if not _identity():
        raise ServiceDenied()
    from websockets.sync.client import connect

    manifest = _pin()
    content = _file(BASE / "manifest.json")
    if hashlib.sha256(content).hexdigest() != manifest:
        raise ServiceDenied()
    cfg = json.loads(content)
    paths = ROOT, BASE / "temp", BASE / "state"
    parents = set(paths).union(*(p.parents for p in paths))
    files = ("relay.crt", "issuer.crt", "client.crt", "client.key", "verifier")
    acl = {p: bytes.fromhex(cfg["acl"][str(p)]) for p in parents}

    def verified():
        if not _identity() or _pin() != manifest:
            return False
        return (all(p.is_dir() and not p.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
                    and host_worker.windows_acl_digest(p) == digest for p, digest in acl.items())
                and all(hashlib.sha256(_file(BASE / f)).hexdigest() == cfg["files"][f]
                        for f in files))

    if not verified():
        raise ServiceDenied()
    device = cfg["device"]
    peer = bridge.DecisionPeer(device, bytes.fromhex(cfg["issuer_leaf"]))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols([bridge.ALPN])
    ctx.load_verify_locations(cafile=str(BASE / "issuer.crt"))
    ctx.load_cert_chain(str(BASE / "client.crt"), str(BASE / "client.key"), password=b"")
    with ExitStack() as stack:
        raw = stack.enter_context(socket.create_connection(("127.0.0.1", 38194), timeout=4))
        stream = stack.enter_context(ctx.wrap_socket(raw, server_hostname=bridge.AUTHORITY))
        peer.check(stream, server=False)
        sid = _sid()
        stack.callback(_free_sid, sid)
        desktop = ServiceReaderDesktop(sid.value, hc4=True)
        stack.callback(desktop.close)
        pin = WindowsHostPin(ROOT, cfg["dev"], cfg["ino"], sid.value, paths[1],
                             desktop.path, COMMANDS)
        relay = tls.PrivateRelay("windows", cfg["release"], tls.WINDOWS_LOOPBACK,
                                 _file(BASE / "relay.crt"))
        admission = LocalAdmissionConfig(paths[2], device, frozenset({"hermes"}),
                                         _file(BASE / "verifier"))
        yield stream, peer, dict(sealed=_file(BASE / "sealed"), manifest=manifest,
                                 relay=relay, client=cfg["client"], admission=admission,
                                 pin=pin, acl_pins=tuple(acl[p] for p in paths),
                                 connect=connect, service_verified=verified)
