"""HC-2 systemd entry. Only the fixed acceptance marker, no configurable shell."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import signal
import socket
import threading

from device_fabric import host_worker, native_private_tls as tls
from device_fabric.host_protocol import OwnerPipe, PROFILES
from device_fabric.host_service import linux_service, ServiceDenied
from device_fabric.linux_host_profile import HostPin
from device_fabric.linux_native_process import LocalProcessPolicy, encode_process_request
from device_fabric.native_effect_admission import LocalAdmissionConfig
from scripts.hc_owner_broker import approved, credential

ROOT = Path("/opt/hermes-agent-owner/hc2-acceptance")
HOME = Path("/var/lib/hermes-hc2/home")
STATE = Path("/var/lib/hermes-hc2/live")
SOCKET = "/run/hermes-hc2-issuer.sock"


def probe(uid, device, inode):
    program = str(Path("/usr/bin/python3").resolve(strict=True))
    script = ("import os,sys,stat; s=os.stat('.');"
              f"assert os.geteuid()=={uid}!=0 and (s.st_dev,s.st_ino)=={device,inode};"
              "fd=os.open('hc2-probe.txt',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK);"
              "f=os.fstat(fd);assert stat.S_ISREG(f.st_mode) and f.st_nlink==1;"
              "v=os.read(fd,32);os.close(fd);sys.exit({b'before':7,b'after':0}[v])")
    return program, encode_process_request([program, "-I", "-B", "-S", "-c", script], 5)


def run(stop):
    from websockets.sync.client import connect

    cfg = json.loads(credential("profile").read_bytes())
    uid, gid = cfg["uid"], cfg["gid"]
    device = cfg["device"]
    if not PROFILES["hc2"][0].fullmatch(device) or not host_worker._linux_unit(uid, gid):
        raise ServiceDenied()
    for field in ("dev", "ino"):
        if type(cfg[field]) is not int or cfg[field] <= 0:
            raise ServiceDenied()
    program, request = probe(uid, cfg["dev"], cfg["ino"])
    pin = HostPin(ROOT, cfg["dev"], cfg["ino"], uid, frozenset({request}))

    def isolated():
        return (not stop.is_set() and approved(device) and host_worker._linux_unit(uid, gid)
                and all(p.resolve(strict=True) == p and p.stat().st_uid == uid
                        and not p.stat().st_mode & 0o077 for p in (ROOT, HOME, STATE))
                and os.statvfs(ROOT).f_bavail * os.statvfs(ROOT).f_frsize >= 5 * 1024**3 + 16777216)

    @contextmanager
    def acquire():
        if not isolated():
            raise ServiceDenied()
        relay = tls.PrivateRelay("hermes-vps", cfg["release"], cfg["relay_ipv4"],
                                 credential("ca").read_bytes())
        admission = LocalAdmissionConfig(STATE, device, frozenset({"hermes"}),
                                         credential("verifier").read_bytes())
        policy = LocalProcessPolicy(HOME, frozenset({program}), isolated)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(4)
            sock.connect(SOCKET)
            link = host_worker.HostLink(relay, cfg["client"], credential("bearer").read_text("ascii"),
                                        admission, OwnerPipe(sock))
            yield link, connect, pin, policy

    linux_service(stop, acquire, uid=uid, gid=gid, broker_uid=0)


def main():
    stop = threading.Event()
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    try:
        run(stop)
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
