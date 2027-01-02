"""Single-process owner authority. No bearer, shell or signing endpoint on HTTP."""
import base64
import hashlib
import json
import os
import pwd
import re
import socket
import sqlite3
import threading
import time
import uuid

from device_fabric import native_effect_grants as grants, native_owner_issuer as owner
from device_fabric.host_protocol import PROFILES, REFUSED, _receive
from device_fabric.host_service import _peer
from device_fabric.linux_host_profile import PROBE, edit_payload
from device_fabric.windows_host_session import PROFILE, START, INPUT
from scripts.hc4_runtime import COMMANDS
from scripts.hc_owner_broker import approved, credential

WINDOW = 18


def describe(target, action, relative, payload, probe):
    if target == "hc2":
        if action == "process_run" and relative == "" and payload == probe:
            return "hermes-test · hc2-probe.txt · 5 с"
        if action == "file_edit" and relative == PROBE:
            for a, b in ((b"before", b"after"), (b"after", b"before")):
                if payload == edit_payload(a, b):
                    return a.decode() + " -> " + b.decode()
        raise ValueError()
    if target != "hc4" or action != "process_run" or relative:
        raise ValueError()
    values = json.loads(payload)
    if type(values) is not list or json.dumps(
            values, sort_keys=True, separators=(",", ":")).encode("ascii") != payload:
        raise ValueError()
    profile, volume, inode, session, seq, tool, args = values
    if (profile != PROFILE or any(type(n) is not int or n < 0 for n in (volume, inode, seq))
            or not re.fullmatch("[a-f0-9]{32}", session) or type(args) is not dict):
        raise ValueError()
    if (tool == START and set(args) == {"shell", "command"}
            and (args["shell"], args["command"]) in COMMANDS):
        detail = args["shell"] + " · " + args["command"]
    elif tool == INPUT and args == {"input": "Привет из Hermes"}:
        detail = "Ввод · " + args["input"]
    else:
        raise ValueError()
    return f"HC4 Acceptance · {detail} · {session} / {seq}"


class Authority:
    def __init__(self, github, profiles, path):
        if type(github) is not int or github <= 0:
            raise ValueError()
        self.github = github
        self.profiles = profiles
        self.lock = threading.Lock()
        self.pending = {}
        self.db = sqlite3.connect(path, check_same_thread=False)
        with self.db:
            self.db.execute("CREATE TABLE IF NOT EXISTS audit (id TEXT, digest TEXT, "
                            "action TEXT, result TEXT, at INTEGER, owner INTEGER, payload TEXT)")
            for verb in ("UPDATE", "DELETE"):
                self.db.execute(f"CREATE TRIGGER IF NOT EXISTS block_{verb} BEFORE {verb} ON audit "
                                "BEGIN SELECT RAISE(ABORT, 'append only'); END")
            self.db.execute("INSERT INTO audit SELECT id,digest,action,'expired',?,owner,payload "
                            "FROM audit WHERE result='pending' AND id NOT IN "
                            "(SELECT id FROM audit WHERE result != 'pending')", (int(time.time()),))

    def record(self, row, result):
        with self.db:
            self.db.execute("INSERT INTO audit VALUES (?,?,?,?,?,?,?)",
                            (row["id"], row["digest"], row["action"], result,
                             int(time.time()), self.github, row["payload_sha256"]))

    def control(self, message):
        op, github, *rest = message
        if type(github) is not int or github != self.github:
            raise ValueError()
        with self.lock:
            if op == "overview" and not rest:
                history = self.db.execute("SELECT action,result,at,id,digest,payload FROM audit WHERE result "
                                          "!= 'pending' ORDER BY rowid DESC LIMIT 20")
                return {"pending": [r.copy() for r, end, event in self.pending.values()
                                    if not event.is_set() and time.monotonic() < end],
                        "history": [dict(action=a, result=r, at=t, id=i, digest=d, payload_sha256=h)
                                    for a, r, t, i, d, h in history]}
            if op != "decide" or len(rest) != 1 or type(rest[0]) is not dict:
                raise ValueError()
            body = rest[0]
            if set(body) != {"id", "digest", "decision"} or body["id"] not in self.pending:
                raise ValueError()
            row, end, event = self.pending[body["id"]]
            result = body["decision"]
            if (event.is_set() or body["digest"] != row["digest"] or result not in ("approve", "deny")
                    or time.monotonic() >= end or time.time() >= row["expires_at"]):
                raise ValueError()
            self.record(row, result)
            row["result"] = result
            event.set()
            return {"ok": True}

    def request(self, message):
        device, project, action, relative, encoded = message
        if project != "hermes" or device not in self.profiles or not approved(device):
            raise ValueError()
        target, identity, key, probe = self.profiles[device]
        payload = base64.b64decode(encoded, validate=True)
        detail = describe(target, action, relative, payload, probe)
        token = uuid.uuid4().hex
        digest = hashlib.sha256(json.dumps([token, *message], separators=(",", ":")).encode()).hexdigest()
        end = time.monotonic() + WINDOW
        row = dict(id=token, device=device, project=project, action=action, relative=relative,
                   description=detail, payload_sha256=hashlib.sha256(payload).hexdigest(),
                   expires_at=int(time.time()) + WINDOW, digest=digest)
        event = threading.Event()
        with self.lock:
            if any(r["device"] == device for r, _, _ in self.pending.values()):
                raise ValueError()
            self.record(row, "pending")
            self.pending[token] = row, end, event
        try:
            event.wait(max(0, end - time.monotonic()))
        finally:
            with self.lock:
                del self.pending[token]
                if not event.is_set():
                    self.record(row, "expired")
        now = int(time.time())
        if (row.get("result") != "approve" or time.monotonic() >= end
                or now >= row["expires_at"] or not approved(device)):
            return REFUSED
        effect = grants.NativeEffect(grants.SCHEMA, device, project, str(uuid.UUID(hex=token)),
                                     action, relative, hashlib.sha256(payload).hexdigest(), now + 60)
        return owner.seal_owner_decision(owner.OwnerDecision(owner.SCHEMA, identity, now, effect),
                                         authority_key=key)


def handle(conn, uid, control, authority, slots):
    with conn:
        try:
            _peer(conn, uid)
            message = json.loads(_receive(conn, time.monotonic() + 2, 65536))
            if type(message) is not list:
                raise ValueError()
            if control:
                try:
                    result = authority.control(message)
                except ValueError:
                    result = {"ok": False}
                reply = json.dumps(result, separators=(",", ":")).encode("ascii")
            else:
                reply = authority.request(message)
            conn.settimeout(1)
            conn.sendall(len(reply).to_bytes(4, "big") + reply)
        except Exception:
            # Drop malformed requests without logging payloads or credentials.
            return
        finally:
            slots.release()


def main():
    import selectors
    if (os.geteuid() == 0 or os.getenv("LISTEN_PID") != str(os.getpid())
            or os.getenv("LISTEN_FDS") != "2"):
        raise ValueError()
    profiles = {}
    cfg = json.loads(credential("config").read_bytes())
    for target in ("hc2", "hc4"):
        if target not in cfg:
            continue
        device = cfg[target]["device"]
        if not PROFILES[target][0].fullmatch(device):
            raise ValueError()
        probe = credential("probe").read_bytes() if target == "hc2" else None
        profiles[device] = target, cfg[target]["owner"], credential(target).read_bytes(), probe
    authority = Authority(cfg["github"], profiles, "/var/lib/hermes-authority/audit.sqlite")
    routes = {"/run/hermes-host-authority.sock": ("hermes-issuer", False),
              "/run/hermes-host-control.sock": ("hermes-control", True)}
    with selectors.DefaultSelector() as selector:
        for fd in (3, 4):
            os.set_inheritable(fd, False)
            listener = socket.socket(fileno=fd)
            user, control = routes.pop(listener.getsockname())
            selector.register(listener, selectors.EVENT_READ,
                              (pwd.getpwnam(user).pw_uid, control, threading.BoundedSemaphore(4)))
        while True:
            for key, _ in selector.select():
                conn, _ = key.fileobj.accept()
                uid, control, slots = key.data
                if not slots.acquire(False):
                    conn.close()
                    continue
                threading.Thread(target=handle, args=(conn, uid, control, authority, slots),
                                 daemon=True).start()


if __name__ == "__main__":
    main()
