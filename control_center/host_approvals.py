"""Owner UI client. Only the systemd socket accepts approval decisions."""
import json
import socket
import struct
import time


def _exchange(message):
    data = json.dumps(message, separators=(",", ":")).encode("ascii")
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(2)
        conn.connect("/run/hermes-host-control.sock")
        pid, uid, _ = struct.unpack("3i", conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))
        if uid or pid != 1:
            raise OSError()
        conn.sendall(len(data).to_bytes(4, "big") + data)
        until = time.monotonic() + 2

        def read(size):
            buf = bytearray()
            while len(buf) < size:
                conn.settimeout(max(0, until - time.monotonic()))
                part = conn.recv(size - len(buf))
                if not part:
                    raise OSError()
                buf.extend(part)
            return bytes(buf)

        size = int.from_bytes(read(4), "big")
        if not 0 < size <= 65536:
            raise OSError()
        reply = json.loads(read(size))
        if type(reply) is not dict or reply.get("ok") is False:
            raise ValueError()
        return reply


def overview(owner_id: int) -> dict:
    return _exchange(["overview", owner_id])


def decide(owner_id: int, body: dict) -> dict:
    return _exchange(["decide", owner_id, body])
