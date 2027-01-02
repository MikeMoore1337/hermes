"""One systemd Accept=yes connection, one pinned device, no grant creation API."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path
import socket
import ssl
import stat
import struct
import threading
import time

from device_fabric import host_decision_bridge as bridge, host_protocol
from device_fabric.host_service import DecisionBroker, ServiceDenied, _peer
from device_fabric.native_owner_issuer import LocalOwnerIssuerConfig


def _private_credential(path, info, *, directory):
    uid = os.geteuid()
    mode = stat.S_IMODE(info.st_mode)
    if uid <= 0 or info.st_uid not in (0, uid):
        return False
    if mode & 0o077 == 0:
        return True
    # systemd 255 grants the service a named user ACL. Group mode bits
    # represent the ACL mask, not permissions of the owning group.
    access = 5 if directory else 4
    if (info.st_uid != 0 or info.st_gid != 0 or mode != ((access << 6) | (access << 3))
            or not os.statvfs(path).f_flag & os.ST_RDONLY):
        return False
    undefined = 0xffffffff
    entries = ((1, access, undefined), (2, access, uid), (4, 0, undefined),
               (16, access, undefined), (32, 0, undefined))
    expected = struct.pack("<I", 2) + b"".join(struct.pack("<HHI", *e) for e in entries)
    try:
        return os.getxattr(path, "system.posix_acl_access", follow_symlinks=False) == expected
    except OSError:
        return False


def credential(name, limit=8192):
    root = Path(os.environ["CREDENTIALS_DIRECTORY"])
    if (not name or Path(name).name != name or name in (".", "..")
            or root.parent != Path("/run/credentials") or root.resolve(strict=True) != root
            or not root.is_dir() or not _private_credential(root, root.stat(), directory=True)):
        raise ServiceDenied()
    path = root / name
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or not _private_credential(path, info, directory=False)
            or not 0 < info.st_size <= limit):
        raise ServiceDenied()
    return path


def approved(device):
    # A missing, replaced, writable or malformed enable file means revoked.
    try:
        directory = Path("/etc/hermes-host/enabled")
        for item in (directory, *directory.parents):
            st = item.lstat()
            if not stat.S_ISDIR(st.st_mode) or st.st_uid or st.st_mode & 0o022:
                return False
        path = directory / device
        st = path.lstat()
        return (stat.S_ISREG(st.st_mode) and not st.st_uid and not st.st_mode & 0o022
                and st.st_nlink == 1 and st.st_size == 8 and path.read_bytes() == b"enabled\n")
    except OSError:
        return False


def request_ticket(device, action, relative, payload):
    # HC-4 binds the decision to a random session and sequence. A static
    # list cannot predict either. Only the independent local authority signs.
    body = json.dumps([device, "hermes", action, relative, base64.b64encode(payload).decode("ascii")],
                      separators=(",", ":")).encode("ascii")
    if len(body) > 65536:
        raise ServiceDenied()
    until = time.monotonic() + 20
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(1)
        conn.connect("/run/hermes-host-authority.sock")
        _peer(conn, 0, activated=True)
        conn.sendall(len(body).to_bytes(4, "big") + body)
        return host_protocol._receive(conn, until, 4096)


def serve(channel, stop):
    if os.geteuid() == 0:
        raise ServiceDenied()
    cfg = json.loads(credential("profile").read_bytes())
    device = cfg["device"]
    target = cfg["target"]
    if target not in ("hc2", "hc4") or not host_protocol.PROFILES[target][0].fullmatch(device):
        raise ServiceDenied()
    if not approved(device):
        raise ServiceDenied()
    config = LocalOwnerIssuerConfig(Path("/var/lib/hermes-issuer") / device, cfg["owner"],
                                    device, frozenset({"hermes"}), credential("authority").read_bytes(),
                                    credential("issuer").read_bytes())
    broker = DecisionBroker(config, revoked=lambda: not approved(device),
                            authority=request_ticket if target == "hc4" or cfg.get("interactive") is True else None)
    tickets = json.loads(credential("tickets", 262144).read_bytes())
    if type(tickets) is not list or len(tickets) > 64 or (broker._authority is not None and tickets):
        raise ServiceDenied()
    for signed in tickets:
        broker.submit(base64.b64decode(signed, validate=True))
    if target == "hc2":
        broker.serve(channel, stop=stop, worker_uid=cfg["worker_uid"])
        return
    peer = bridge.DecisionPeer(device, bytes.fromhex(cfg["leaf_sha256"]))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_alpn_protocols([bridge.ALPN])
    ctx.load_verify_locations(cafile=str(credential("ca")))
    ctx.load_cert_chain(str(credential("cert")), str(credential("key")), password=b"")
    channel.settimeout(4)
    with ctx.wrap_socket(channel, server_side=True) as stream:
        broker.serve(stream, stop=stop, peer=peer)


def main():
    try:
        if os.environ.get("LISTEN_PID") != str(os.getpid()) or os.environ.get("LISTEN_FDS") != "1":
            raise ServiceDenied()
        os.set_inheritable(3, False)
        with socket.socket(fileno=3) as channel:
            serve(channel, threading.Event())
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
