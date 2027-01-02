"""One-shot HC-4 enrollment. Only SCM may enter this mode; no activation."""
from __future__ import annotations

import hashlib
import json
import os
import re
import socket
import ssl
import stat

from device_fabric import host_worker, native_private_tls as tls
from device_fabric.host_decision_bridge import AUTHORITY
from device_fabric.host_service import ServiceDenied
from device_fabric.personal_replay import PersonalReplay
from scripts import hc4_runtime as runtime, hc4_service_session as session


def _require(condition):
    if not condition:
        raise ServiceDenied()


def _pin():
    import winreg
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\HermesCommanderHC4",
                        0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as key:
        try:
            winreg.QueryValueEx(key, "ActiveManifest")
        except FileNotFoundError:
            pass
        else:
            raise ServiceDenied()
        digest, kind = winreg.QueryValueEx(key, "EnrollmentManifest")
        _require(kind == winreg.REG_SZ and type(digest) is str and tls.SHA64.fullmatch(digest))
        return digest


def _unique(items):
    result = dict(items)
    _require(len(result) == len(items))
    return result


def _directory(path):
    info = path.lstat()
    _require(stat.S_ISDIR(info.st_mode) and not getattr(info, "st_file_attributes", 0)
             & stat.FILE_ATTRIBUTE_REPARSE_POINT and path.resolve(strict=True) == path)
    return info.st_dev, info.st_ino


def _check(stop, expected):
    _require(not stop.is_set() and session._identity() and _pin() == expected)
    base = runtime.BASE
    paths = (runtime.ROOT, base / "temp", base / "state")
    parents = set(paths).union(*(p.parents for p in paths))
    identities = {p: _directory(p) for p in parents}
    for name in ("sealed", "verifier", "manifest.json"):
        try:
            (base / name).lstat()
        except FileNotFoundError:
            continue
        raise ServiceDenied()
    content = runtime._file(base / "enrollment.json")
    _require(hashlib.sha256(content).hexdigest() == expected)
    cfg = json.loads(content, object_pairs_hook=_unique)
    _require(type(cfg) is dict and set(cfg) == {
        "release", "client", "dev", "ino", "issuer_leaf", "acl", "files"})
    _require(tls.SHA40.fullmatch(cfg["release"]) and tls.SHA64.fullmatch(cfg["issuer_leaf"])
             and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", cfg["client"]))
    _require(all(type(cfg[k]) is int and cfg[k] > 0 for k in ("dev", "ino"))
             and identities[runtime.ROOT] == (cfg["dev"], cfg["ino"]))
    _require(type(cfg["acl"]) is dict and set(cfg["acl"]) == {str(p) for p in parents})
    for path in parents:
        _require(host_worker.windows_acl_digest(path).hex() == cfg["acl"][str(path)])
    _require(type(cfg["files"]) is dict and set(cfg["files"]) == {
        "relay.crt", "issuer.crt", "client.crt", "client.key"})
    for name, digest in cfg["files"].items():
        _require(hashlib.sha256(runtime._file(base / name)).hexdigest() == digest)
    return cfg


def _fetch(cfg, stop, expected):
    from scripts import hc4_pair_channel
    base = runtime.BASE
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols([hc4_pair_channel.ALPN])
    context.load_verify_locations(cafile=str(base / "issuer.crt"))
    context.load_cert_chain(str(base / "client.crt"), str(base / "client.key"), password=b"")
    with socket.create_connection(("127.0.0.1", 38194), timeout=4) as raw:
        with context.wrap_socket(raw, server_hostname=AUTHORITY) as stream:
            _require(_check(stop, expected) == cfg)
            return hc4_pair_channel.receive(stream, bytes.fromhex(cfg["issuer_leaf"]),
                                            cfg["client"], cfg["release"])


def _provision(stop):
    _require(not stop.is_set() and session._identity())
    pin = _pin()
    cfg = _check(stop, pin)
    state = runtime.BASE / "state"
    _require(not any(state.iterdir()))
    pending = state / "pending"
    # Fail closed after any partial attempt. The service never resets its ledger,
    # installs the returned files, changes registry pins or retries enrollment.
    pending.mkdir(mode=0o700)
    identity = _directory(pending)
    acl = host_worker.windows_acl_digest(pending)
    PersonalReplay(state, create=True)
    _require(_check(stop, pin) == cfg)
    device, bearer, verifier = _fetch(cfg, stop, pin)
    _require(_check(stop, pin) == cfg and type(verifier) is bytes and len(verifier) == 48)
    manifest = dict(cfg, device=device, files=dict(cfg["files"],
                                                  verifier=hashlib.sha256(verifier).hexdigest()))
    data = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("ascii")
    _require(len(data) <= 65536)
    sealed = session.seal(bearer, device=device, manifest=hashlib.sha256(data).hexdigest())
    _require(type(sealed) is bytes and 32 <= len(sealed) <= min(65536, session.dpapi.MAX_CIPHERTEXT))
    for name, value in (("verifier", verifier), ("sealed", sealed), ("manifest.json", data)):
        _require(_check(stop, pin) == cfg and _directory(pending) == identity
                 and host_worker.windows_acl_digest(pending) == acl)
        with (pending / name).open("xb") as output:
            _require(output.write(value) == len(value))
            output.flush()
            os.fsync(output.fileno())
        _require(runtime._file(pending / name) == value)


def provision(stop):
    try:
        _provision(stop)
    except Exception:
        raise ServiceDenied() from None
