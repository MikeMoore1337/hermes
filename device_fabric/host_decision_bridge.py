"""HC-4 owner broker over a preconnected, mutually authenticated private link.

The service owns a local socketpair. Only its separate broker owns the TLS
channel. There is no dialer, listener, key provisioning or automatic approval.
One channel belongs to one device. Never retry a failed exchange.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
import socket
import ssl
import sys
import time

from device_fabric.host_protocol import PROFILES, _decision_request, _issue_decision, _receive
from device_fabric.native_effect_grants import MAX_ENVELOPE_BYTES

ALPN = "hermes-hc4-decision/1"
AUTHORITY = "hc4-owner.internal"


@dataclass(frozen=True, repr=False, slots=True)
class DecisionPeer:
    """Provision locally, outside the agent. Pin the peer's DER leaf per device."""

    device: str
    certificate_sha256: bytes

    def check(self, stream: ssl.SSLSocket, *, server: bool) -> None:
        if (type(self.device) is not str or not PROFILES["hc4"][0].fullmatch(self.device)
                or type(self.certificate_sha256) is not bytes or len(self.certificate_sha256) != 32
                or type(stream) is not ssl.SSLSocket or stream.server_side is not server
                or stream.get_inheritable() or stream.context.verify_mode != ssl.CERT_REQUIRED
                or stream.version() != "TLSv1.3" or stream.selected_alpn_protocol() != ALPN
                or (not server and (not stream.context.check_hostname
                                    or stream.server_hostname != AUTHORITY))):
            raise ValueError()
        # A local tunnel or a local test socketpair only. No public endpoints.
        if stream.family != getattr(socket, "AF_UNIX", None) and (
            stream.family != socket.AF_INET or stream.getpeername()[0] != "127.0.0.1"
            or stream.getsockname()[0] != "127.0.0.1"
        ):
            raise ValueError()
        cert = stream.getpeercert(binary_form=True)
        if not cert or not hmac.compare_digest(hashlib.sha256(cert).digest(), self.certificate_sha256):
            raise ValueError()


def forward_windows_decision(local: socket.socket, stream: ssl.SSLSocket, *, peer: DecisionPeer) -> None:
    """Forward a single bounded local request, never a command to execute here."""
    try:
        if type(peer) is not DecisionPeer or type(local) is not socket.socket:
            raise ValueError()
        # Windows socketpair uses a loopback TCP pair. Never accept a remote
        # socket as the local worker end, even if it speaks the same framing.
        if local.type != socket.SOCK_STREAM or local.get_inheritable():
            raise ValueError()
        if local.family != getattr(socket, "AF_UNIX", None):
            if (sys.platform != "win32" or local.family != socket.AF_INET
                    or local.getpeername()[0] != "127.0.0.1" or local.getsockname()[0] != "127.0.0.1"):
                raise ValueError()
        peer.check(stream, server=False)
        raw = _receive(local, time.monotonic() + 60, 65536)
        until = time.monotonic() + 22
        _decision_request(raw, peer.device)
        stream.settimeout(1)
        stream.sendall(len(raw).to_bytes(4, "big") + raw)
        envelope = _receive(stream, until, MAX_ENVELOPE_BYTES)
        if time.monotonic() >= until:
            raise ValueError()
        # Host admission still verifies the signature, exact operation and
        # lifetime, checks revocation and consumes the UUID before any effect.
        local.settimeout(.5)
        local.sendall(len(envelope).to_bytes(4, "big") + envelope)
    except Exception:
        for endpoint in (local, stream):
            if isinstance(endpoint, socket.socket):
                endpoint.close()
        raise ValueError("host_forward_denied") from None


def serve_windows_decision(stream: ssl.SSLSocket, *, peer: DecisionPeer, lookup_ticket, issuer) -> None:
    """Trusted Linux end. Accept only the device pinned to the client certificate."""
    try:
        if type(peer) is not DecisionPeer:
            raise ValueError()
        peer.check(stream, server=True)
        _issue_decision(stream, device=peer.device, lookup_ticket=lookup_ticket, issuer=issuer)
    except Exception:
        if isinstance(stream, socket.socket):
            stream.close()
        raise ValueError("host_approval_denied") from None
