"""Long-lived HC supervisors. Installation supplies the OS-protected session context."""
from __future__ import annotations

from contextlib import contextmanager
import hashlib
import os
import select
import socket
import struct
import threading
import time

from device_fabric import host_worker, host_protocol, host_decision_bridge as bridge
from device_fabric.native_owner_issuer import (
    LocalOwnerIssuerConfig, NativeOwnerGrantIssuer, verify_owner_decision,
)


class ServiceDenied(ValueError):
    def __init__(self):
        super().__init__("host_service_denied")


def _peer(channel, uid, *, activated=False):
    if (type(uid) is not int or uid < 0 or (uid == 0 and not activated) or uid == os.geteuid()
            or type(channel) is not socket.socket or channel.family != socket.AF_UNIX
            or channel.type != socket.SOCK_STREAM or channel.get_inheritable()):
        raise ServiceDenied()
    pid, actual, _ = struct.unpack("3i", channel.getsockopt(socket.SOL_SOCKET,
                                                          socket.SO_PEERCRED, 12))
    if actual != uid or pid <= 0:
        raise ServiceDenied()


class DecisionBroker:
    """Only the isolated issuer process may construct this object or submit tickets."""

    def __init__(self, config, *, revoked, authority=None):
        if type(config) is not LocalOwnerIssuerConfig or config.projects != frozenset({"hermes"}):
            raise ServiceDenied()
        self._profile, = (name for name, spec in host_protocol.PROFILES.items()
                          if spec[0].fullmatch(config.device_id))
        self._issuer = NativeOwnerGrantIssuer(config, is_device_revoked=revoked)
        self._config = config
        self._revoked = revoked
        self._authority = authority
        self._pending = {}
        self._lock = threading.Lock()

    def submit(self, signed):
        # Never construct an approval from the worker's request.
        with self._lock:
            cfg = self._config
            now = int(time.time())
            if self._revoked() is not False:
                self._pending.clear()
                raise ServiceDenied()
            effect = verify_owner_decision(signed, authority_key=cfg.authority_verifier_key,
                                           expected_owner=cfg.owner_id, now=now).effect
            if effect.device_id != cfg.device_id or effect.project != "hermes":
                raise ServiceDenied()
            key = (effect.device_id, effect.action, effect.relative, effect.payload_sha256)
            self._pending = {k: v for k, v in self._pending.items() if v[0] > now}
            if key in self._pending or len(self._pending) >= 64 or effect.expires_at <= now:
                raise ServiceDenied()
            self._pending[key] = (effect.expires_at, signed)

    def _take(self, device, action, relative, payload):
        if self._authority is not None:
            reply = self._authority(device, action, relative, payload)
            if reply == host_protocol.REFUSED:
                return reply
            self.submit(reply)
        with self._lock:
            if self._revoked() is not False:
                self._pending.clear()
                raise ServiceDenied()
            key = (device, action, relative, hashlib.sha256(payload).hexdigest())
            entry = self._pending.pop(key, None)
            if not entry or entry[0] <= int(time.time()):
                raise ServiceDenied()
            return entry[1]  # issuer revalidates and commits UUID before responding

    def serve(self, channel, *, stop, worker_uid=None, peer=None):
        with channel:
            if self._profile == "hc2":
                _peer(channel, worker_uid)
                if peer is not None:
                    raise ServiceDenied()
            elif (self._profile != "hc4" or type(peer) is not bridge.DecisionPeer
                  or peer.device != self._config.device_id or worker_uid is not None):
                raise ServiceDenied()
            else:
                peer.check(channel, server=True)
            while not stop.is_set():
                if self._revoked() is not False:
                    with self._lock:
                        self._pending.clear()
                    raise ServiceDenied()
                if not ((peer and channel.pending()) or select.select([channel], [], [], .25)[0]):
                    continue
                if peer is None:
                    host_protocol.serve_decision(channel, device=self._config.device_id,
                                                 lookup_ticket=self._take, issuer=self._issuer)
                else:
                    bridge.serve_windows_decision(channel, peer=peer, lookup_ticket=self._take,
                                                  issuer=self._issuer)


def _sessions(stop, acquire, dispatch):
    # A new authenticated channel per session. Never replay a failed request.
    while not stop.is_set():
        with acquire() as session:
            if stop.is_set():
                return
            reason = dispatch(session)
        if reason not in ("idle_timeout", "call_budget_exhausted"):
            raise ServiceDenied()
        if stop.wait(1):
            return


def linux_service(stop, acquire, *, uid, gid, broker_uid):
    def dispatch(session):
        link, connect, pin, policy = session
        if not host_worker._linux_unit(uid, gid) or pin.service_uid != uid:
            raise ServiceDenied()
        _peer(link.owner.channel, broker_uid, activated=True)
        return host_worker.run_linux(link, connect=connect, pin=pin, policy=policy, gid=gid)

    if not host_worker._linux_unit(uid, gid):
        raise ServiceDenied()
    _sessions(stop, acquire, dispatch)


@contextmanager
def _forward(stream, peer):
    local, worker = socket.socketpair()
    done = threading.Event()
    error = threading.Event()

    def pump():
        try:
            while not done.is_set():
                if not select.select([local], [], [], .25)[0]:
                    continue
                bridge.forward_windows_decision(local, stream, peer=peer)
        except Exception:
            error.set()
            local.close()

    with stream, local, worker:
        peer.check(stream, server=False)
        thread = threading.Thread(target=pump, daemon=True)
        thread.start()
        try:
            yield host_protocol.OwnerPipe(worker), error
        finally:
            done.set()
            thread.join(1)
            if thread.is_alive() or error.is_set():
                raise ServiceDenied()


def windows_service(stop, acquire):
    from scripts import hc4_service_session as windows

    def dispatch(session):
        stream, peer, options = session
        if (type(peer) is not bridge.DecisionPeer or peer.device != options["admission"].device_id
                or not windows._identity()):
            raise ServiceDenied()
        verified = options["service_verified"]
        with _forward(stream, peer) as (owner, failed):
            def active():
                return not stop.is_set() and not failed.is_set() and verified() is True
            return windows.serve(**{**options, "service_verified": active}, owner=owner)

    if not windows._identity():
        raise ServiceDenied()
    _sessions(stop, acquire, dispatch)
