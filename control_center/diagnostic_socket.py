"""Optional one-request bridge from the isolated, explicitly paired BRC relay.

Only systemd can supply the listening socket. The host keeps its parent private
and exposes the socket inode to just that relay. UID alone is not an identity.
"""
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
import re
import socket
import struct
from threading import Thread
from time import monotonic

from control_center import diagnostics
from control_center.diagnostic_mcp import MAX_REPLY, NAME, OwnerDiagnostics, SCOPE, VerifiedSession
from control_center.operator_inbox import read_owner_inbox

LISTENER = "/run/hermes-cc-diagnostics/owner.sock"
FRAME = re.compile(rb"(chatgpt|codex) ([a-f0-9]{64}) hermes:diagnostics:read ([1-9][0-9]{9}) (list|call)\n")
MAX_FRAME = 128


def relay_uid():
    # owner-relay.sh overrides the image's nobody UID at launch.
    try:
        import pwd
        uid = pwd.getpwnam("hermes-brc-relay").pw_uid
    except (ImportError, KeyError, OSError):
        return None
    return uid if uid > 0 and uid != 65534 else None


def paired_owner(config, relay):
    if (config.mode != "github" or type(config.owner_id) is not int
            or config.owner_id <= 0 or not diagnostics.enabled()):
        return None
    pairing = sha256(f"{config.owner_id}:{relay}".encode("ascii")).hexdigest()
    if pairing == os.environ.get("HERMES_CC_MCP_BINDING"):
        return config.owner_id
    return None


def respond(frame, config, *, read=read_owner_inbox, clock=lambda: datetime.now(UTC)):
    match = FRAME.fullmatch(frame)
    if not match:
        raise ValueError
    client, relay, expiry, method = (part.decode("ascii") for part in match.groups())
    owner = paired_owner(config, relay)
    if not owner or not 0 < int(expiry) - clock().timestamp() <= 3600:
        raise PermissionError
    binding = VerifiedSession(owner, client, SCOPE, datetime.fromtimestamp(int(expiry), UTC))
    adapter = OwnerDiagnostics(current_owner=lambda: paired_owner(config, relay),
                               verify_session=lambda: binding, client=client, read=read, clock=clock)
    request = dict(jsonrpc="2.0", id=1, method="tools/" + method)
    if method == "call":
        request["params"] = {"name": NAME, "arguments": {}}
    response = adapter.handle(json.dumps(request).encode())
    if ("result" not in response or paired_owner(config, relay) != owner
            or binding.expires_at <= clock()):
        raise PermissionError
    body = json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode()
    if len(body) > MAX_REPLY:
        raise ValueError
    return body


def exchange(conn, config):
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    if struct.unpack("3i", creds)[1] != relay_uid():
        raise PermissionError
    deadline = monotonic() + 1
    frame = bytearray()
    while len(frame) <= MAX_FRAME:
        conn.settimeout(max(0, deadline - monotonic()))
        chunk = conn.recv(MAX_FRAME + 1 - len(frame))
        if not chunk:
            reply = respond(bytes(frame), config)
            conn.settimeout(1)
            conn.sendall(reply)
            return
        frame.extend(chunk)
    raise ValueError


def serve(listener, config):
    with listener:
        while True:
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            with conn:
                try:
                    exchange(conn, config)
                except (OSError, ValueError, OverflowError):
                    # Never serialize a request, a credential or a local exception.
                    continue


def start_if_enabled(config):
    if (not diagnostics.enabled() or config.mode != "github"
            or not re.fullmatch("[a-f0-9]{64}", os.environ.get("HERMES_CC_MCP_BINDING", ""))
            or not hasattr(socket, "SO_PEERCRED")
            or os.environ.get("LISTEN_PID") != str(os.getpid())
            or os.environ.get("LISTEN_FDS") != "1"
            or os.environ.get("LISTEN_FDNAMES") != "hermes-diagnostics"
            or relay_uid() is None):
        return
    try:
        listener = socket.socket(fileno=os.dup(3))
        if (listener.family != socket.AF_UNIX or listener.type != socket.SOCK_STREAM
                or listener.getsockname() != LISTENER
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            listener.close()
            return
        Thread(target=serve, args=(listener, config), daemon=True, name="owner-diagnostics").start()
    except (OSError, RuntimeError):
        return
