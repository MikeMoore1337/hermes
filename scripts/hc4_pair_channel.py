"""One private HC-4 enrollment handoff. No pairing approval or network listener."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import socket
import ssl
import time

from device_fabric.host_decision_bridge import AUTHORITY
from device_fabric.host_protocol import PROFILES, _receive
from device_fabric.native_brc_enrollment import TOKEN
from device_fabric.windows_native_dpapi import TOKEN as DPAPI_TOKEN

ALPN = "hermes-hc4-enroll/1"


def _peer(stream, leaf, server):
    if (type(stream) is not ssl.SSLSocket or type(leaf) is not bytes or len(leaf) != 32
            or stream.server_side is not server or stream.get_inheritable()
            or stream.context.verify_mode != ssl.CERT_REQUIRED or stream.version() != "TLSv1.3"
            or stream.selected_alpn_protocol() != ALPN
            or (not server and (not stream.context.check_hostname or stream.server_hostname != AUTHORITY))):
        raise ValueError()
    if stream.family != getattr(socket, "AF_UNIX", None) and (
            stream.family != socket.AF_INET or stream.getpeername()[0] != "127.0.0.1"
            or stream.getsockname()[0] != "127.0.0.1"):
        raise ValueError()
    cert = stream.getpeercert(binary_form=True)
    if not cert or not hmac.compare_digest(hashlib.sha256(cert).digest(), leaf):
        raise ValueError()


def _scope(client, release):
    if (type(client) is not str or not re.fullmatch(r"[a-zA-Z0-9._:-]{1,128}", client)
            or type(release) is not str or not re.fullmatch("[a-f0-9]{40}", release)):
        raise ValueError()
    return [ALPN, "hc4", hashlib.sha256(client.encode()).hexdigest(), release]


def _send(stream, values):
    raw = json.dumps(values, separators=(",", ":")).encode("ascii")
    stream.settimeout(4)
    stream.sendall(len(raw).to_bytes(4, "big") + raw)


def _read(stream):
    raw = _receive(stream, time.monotonic() + 8, 1024)
    fields = json.loads(raw.decode("ascii"))
    if type(fields) is not list or any(type(v) is not str for v in fields):
        raise ValueError()
    return fields


def _validate(device, bearer, verifier):
    if (type(device) is not str or not PROFILES["hc4"][0].fullmatch(device)
            or type(bearer) is not str or not TOKEN.fullmatch(bearer) or not DPAPI_TOKEN.fullmatch(bearer)
            or type(verifier) is not bytes or len(verifier) != 48):
        raise ValueError()


def receive(stream, leaf, client, release):
    """For the restricted SCM enrollment mode only. No fallback or log of data."""
    try:
        _peer(stream, leaf, False)
        hello = [*_scope(client, release), secrets.token_hex(32)]
        _send(stream, hello)
        reply = _read(stream)
        if reply[:5] != hello or len(reply) != 8:
            raise ValueError()
        device, bearer, encoded = reply[5:]
        verifier = base64.b64decode(encoded, validate=True)
        _validate(device, bearer, verifier)
        return device, bearer, verifier
    except Exception:
        raise ValueError("hc4_pair_denied") from None


def deliver(stream, leaf, client, release, *, take_once):
    """Operator supplies a durable one-use reservation for a confirmed device."""
    try:
        _peer(stream, leaf, True)
        scope = _scope(client, release)
        hello = _read(stream)
        if len(hello) != 5 or hello[:4] != scope or not re.fullmatch("[0-9a-f]{64}", hello[4]):
            raise ValueError()
        device, bearer, verifier = take_once()
        _validate(device, bearer, verifier)
        _send(stream, [*hello, device, bearer, base64.b64encode(verifier).decode("ascii")])
    except Exception:
        raise ValueError("hc4_pair_denied") from None
