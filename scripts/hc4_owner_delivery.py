"""One owner-started, non-root handoff of an already paired HC-4 profile."""
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import time

from scripts import hc4_pair_channel as channel
from scripts.hc_owner_broker import credential

STATE = Path("/var/lib/hermes-hc4-delivery")


def reserve(root, device, deadline):
    if (not channel.PROFILES["hc4"][0].fullmatch(device)
            or type(deadline) is not int or not 0 < deadline - time.time() <= 300):
        raise ValueError()
    # DynamicUser may expose a root-managed StateDirectory link, or a
    # directly mounted directory inside the service mount namespace.
    if root.is_symlink():
        private = STATE.parent / "private" / STATE.name
        if (root != STATE or root.lstat().st_uid != 0
                or root.resolve(strict=True) != private
                or private.parent.is_symlink() or private.is_symlink()):
            raise ValueError()
        root = private
    meta = root.lstat()
    if (not stat.S_ISDIR(meta.st_mode) or meta.st_uid != os.geteuid()
            or stat.S_IMODE(meta.st_mode) != 0o700):
        raise ValueError()
    # Claim before reading any bearer. A failed transfer cannot be replayed.
    filename = hashlib.sha256(device.encode("ascii")).hexdigest()
    directory = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                     0o600, dir_fd=directory)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
        os.fsync(directory)
    finally:
        os.close(directory)


def run():
    if os.geteuid() == 0:
        raise ValueError()
    cfg = json.loads(credential("delivery").read_bytes())
    if (set(cfg) != {"device", "release", "client", "leaf", "deadline"}
            or not re.fullmatch("[0-9a-f]{64}", cfg["leaf"])
            or type(cfg["deadline"]) is not int or not 0 < cfg["deadline"]-time.time() <= 300):
        raise ValueError()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.set_alpn_protocols([channel.ALPN])
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cafile=str(credential("ca")))
    ctx.load_cert_chain(str(credential("cert")), str(credential("key")), password=b"")

    def take():
        reserve(STATE, cfg["device"], cfg["deadline"])
        token = credential("bearer", 512).read_text("ascii")
        verifier = credential("issuer", 48).read_bytes()
        if time.time() >= cfg["deadline"]:
            raise ValueError()
        return cfg["device"], token, verifier

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 38194))
        listener.listen(1)
        listener.settimeout(max(0, cfg["deadline"]-time.time()))
        conn, _ = listener.accept()
        with conn:
            conn.settimeout(5)
            with ctx.wrap_socket(conn, server_side=True) as stream:
                channel.deliver(stream, bytes.fromhex(cfg["leaf"]), cfg["client"],
                                cfg["release"], take_once=take)


if __name__ == "__main__":
    try:
        run()
    except Exception:
        raise SystemExit(1) from None
