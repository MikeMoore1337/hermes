"""Private owner pipe for fresh list_devices samples, never OAuth credentials."""
import json
import os
import secrets
import select
import socket
import ssl
import time

from scripts import h371_pair_upgrade as pair
from scripts.h371_pair_owner import Owner


class Samples:
    """One trusted controller per transaction. Do not accept public socket input."""

    def __init__(self, reader, writer, timeout=10):
        self.reader, self.writer, self.timeout = reader, writer, timeout

    def __call__(self):
        nonce = secrets.token_hex(16)
        end = time.monotonic() + self.timeout
        request = ("LIST_DEVICES " + nonce + "\n").encode()
        if not select.select([], [self.writer], [], self.timeout)[1]:
            raise TimeoutError("MCP_WRITE_TIMEOUT")
        os.set_blocking(self.writer, False)
        try:
            pair.require(os.write(self.writer, request) == len(request), "SHORT_REQUEST")
        except BlockingIOError:
            raise TimeoutError("MCP_WRITE_TIMEOUT") from None
        raw = bytearray()
        while len(raw) < 8192:
            remaining = end - time.monotonic()
            if remaining <= 0 or not select.select([self.reader], [], [], remaining)[0]:
                raise TimeoutError("MCP_SAMPLE_TIMEOUT")
            chunk = os.read(self.reader, 8192 - len(raw))
            pair.require(chunk, "MCP_DISCONNECTED")
            raw.extend(chunk)
            if b"\n" in raw:
                break
        pair.require(raw.endswith(b"\n") and raw.count(b"\n") == 1, "MCP_FRAME")
        obj = json.loads(raw)
        pair.require(set(obj) == {"nonce", "devices"} and obj["nonce"] == nonce, "STALE_SAMPLE")
        return {"devices": obj["devices"]}


def probe_wss(ids):
    from scripts.h371_docker_host import inspect
    pair.require(tuple(inspect(n)["Id"] for n in pair.NAMES) == ids, "PAIR_CHANGED")
    tls = ssl.create_default_context(cafile="/var/lib/hermes-h454-wss-tls/ca.crt")
    with socket.create_connection(("172.29.251.2", 3001), 3) as sock:
        with tls.wrap_socket(sock, server_hostname="brc-agent.internal") as channel:
            return channel.version() in ("TLSv1.2", "TLSv1.3")


def connected_owner(reader, writer):
    return Owner(Samples(reader, writer), probe_wss)
