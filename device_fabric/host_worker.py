"""Single-connection service entrypoints for the two opt-in Hermes host profiles.

The local service owns protected startup inputs, the independent decision pipe
and one already provisioned replay database. No client can register a service,
choose local roots, pass a grant or select another client's terminal.
"""
from __future__ import annotations

from dataclasses import dataclass, replace
import hashlib
import json
import os
from pathlib import Path
import threading
import time
from typing import Callable
import uuid

from device_fabric import native_private_tls as tls
from device_fabric.host_protocol import PROFILES, OwnerPipe, OwnerRefused, tools
from device_fabric.linux_personal_status import _query_status
from device_fabric.native_brc_enrollment import TOKEN
from device_fabric.native_effect_admission import LocalAdmissionConfig
from device_fabric.personal_replay import PersonalReplay
from device_fabric.windows_personal_commander_transport import run_session


@dataclass(frozen=True, repr=False)
class HostLink:
    relay: tls.PrivateRelay
    client: str
    bearer: str
    admission: LocalAdmissionConfig
    owner: OwnerPipe


class _Live:
    """Refresh on every frame, after approval and during an active job."""
    def __init__(self, link: HostLink, target: str):
        relay = link.relay
        if (type(relay) is not tls.PrivateRelay or not tls.SHA40.fullmatch(relay.release_sha)
                or type(link.admission) is not LocalAdmissionConfig
                or link.admission.projects != frozenset({"hermes"})
                or not PROFILES[target][0].fullmatch(link.admission.device_id)
                or not TOKEN.fullmatch(link.bearer) or type(link.owner) is not OwnerPipe
                or (target == "hc2" and (relay.target != "hermes-vps"
                                         or not tls._private_ip(relay.relay_ipv4)))
                or (target == "hc4" and (relay.target != "windows"
                                         or relay.relay_ipv4 != tls.WINDOWS_LOOPBACK))):
            raise ValueError("host_link_denied")
        self.link = link
        self.lock = threading.Lock()
        self.until = 0.0
        self.denied = False

    def active(self, *, refresh=True):
        with self.lock:
            if self.denied:
                return False
            now = time.monotonic()
            if refresh or now >= self.until:
                self.denied = True
                link = self.link
                if _query_status(link.relay, link.admission.device_id, link.bearer, 1.0) is not True:
                    return False
                self.until = now + 1
                self.denied = time.monotonic() >= self.until
            return not self.denied

    def revoked(self):
        return not self.active(refresh=False)

    def grant(self, payload: bytes, action="process_run", relative="") -> bytes:
        if self.revoked():
            raise ValueError()
        link = self.link
        envelope = link.owner.request(link.admission.device_id, action, relative, payload)
        if not self.active():
            raise ValueError()
        return envelope


def _serve(target: str, live: _Live, connect: Callable, dispatch: Callable, pin) -> str:
    link = live.link
    replay = PersonalReplay(link.admission.state_directory)
    # The operator compares this with the separately observed host directory.
    root_binding = hashlib.sha256(f"{target}:{pin.device}:{pin.inode}".encode("ascii")).hexdigest()

    def invoke(tool, args):
        # The relay already consumed deviceId. Reject attempts to inject it.
        if "deviceId" in args:
            raise ValueError()
        try:
            result = {**dispatch(tool, args), "root_binding_sha256": root_binding}
        except OwnerRefused:
            return {"isError": True, "content": [{"type": "text", "text": "host_owner_refused"}]}
        return {"content": [{"type": "text", "text": json.dumps(result, separators=(",", ":"))}]}

    return run_session(device_id=link.admission.device_id, bearer=link.bearer, tools=tools(target),
                       target=target, host_client=link.client, claim_call=replay.claim,
                       connector=tls.private_websocket_connector(link.relay, connect),
                       dispatch=invoke, is_active=live.active)


def _linux_unit(uid: int, gid: int) -> bool:
    from scripts.h454_native_linux_service import _unit_evidence
    return _unit_evidence(Path("/proc/self/status").read_text(encoding="ascii"),
                          Path("/proc/self/cgroup").read_text(encoding="ascii"),
                          os.environ.get("INVOCATION_ID", ""), uid=uid, gid=gid,
                          unit="hermes-hc2.service")


def run_linux(link: HostLink, *, connect: Callable, pin, policy, gid: int) -> str:
    """A single locally pinned test. No arbitrary argv, shell, cwd or file writes."""
    from device_fabric.linux_host_profile import LinuxHostProfile, PROBE, edit_payload
    from device_fabric.linux_native_process import _request
    from device_fabric.linux_native_read_dispatch import READ, STAT, SEARCH
    live = _Live(link, "hc2")
    request, = pin.tests
    _, timeout = _request(request)

    def isolated():
        return _linux_unit(pin.service_uid, gid) and policy.isolation_verified() is True

    if not isolated():
        raise ValueError("host_unit_denied")
    profile = LinuxHostProfile(pin, link.admission, replace(policy, isolation_verified=isolated),
                               is_revoked=live.revoked)

    def dispatch(tool, args):
        if tool == "start_process":
            if (set(args) != {"command", "timeout_ms"} or args["command"] != "hermes-test"
                    or type(args["timeout_ms"]) is not int or args["timeout_ms"] != timeout * 1000):
                raise ValueError()
            return profile.run(live.grant(request), request)
        if tool == "edit_block":
            count = args.pop("expected_replacements", 1)
            if (set(args) != {"file_path", "old_string", "new_string"} or args["file_path"] != PROBE
                    or type(count) is not int or count != 1):
                raise ValueError()
            old, new = args["old_string"].encode("utf-8"), args["new_string"].encode("utf-8")
            grant = live.grant(edit_payload(old, new), "file_edit", PROBE)
            return profile.edit_probe(grant, old, new)
        if tool == "start_search":
            if (set(args) != {"path", "pattern", "searchType"} or args["path"] != "."
                    or type(args["pattern"]) is not str or not 1 <= len(args["pattern"]) <= 128):
                raise ValueError()
            native = SEARCH
            params = {"mode": {"files": "names", "content": "content"}[args["searchType"]],
                      "query": args["pattern"], "relative_root": ""}
        else:
            if args != {"path": PROBE}:
                raise ValueError()
            native = {"read_file": READ, "get_file_info": STAT}[tool]
            params = {"relative": PROBE}
        return profile.read(json.dumps({"type": "call", "id": uuid.uuid4().hex, "tool": native,
                                        "args": {"project": "hermes", **params}}).encode("ascii"))

    try:
        return _serve("hc2", live, connect, dispatch, pin)
    finally:
        profile.close()


def windows_acl_digest(path: Path) -> bytes:
    """Hash the live self-relative owner/group/DACL descriptor, including control flags."""
    import ctypes
    from ctypes import wintypes
    api = ctypes.WinDLL("advapi32", use_last_error=True).GetFileSecurityW
    api.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, ctypes.c_void_p,
                    wintypes.DWORD, ctypes.POINTER(wintypes.DWORD)]
    api.restype = wintypes.BOOL
    size = wintypes.DWORD()
    if (api(str(path), 7, None, 0, ctypes.byref(size)) or ctypes.get_last_error() != 122
            or not 20 <= size.value <= 65536):
        raise ValueError("host_acl_denied")
    data = ctypes.create_string_buffer(size.value)
    if not api(str(path), 7, data, len(data), ctypes.byref(size)) or size.value != len(data):
        raise ValueError("host_acl_denied")
    return hashlib.sha256(data.raw).digest()


def run_windows(link: HostLink, *, connect: Callable, pin, acl_pins: tuple[bytes, ...],
                service_verified: Callable[[], bool]) -> str:
    """Use one restricted service desktop and a fresh channel per WSS connection."""
    from device_fabric.windows_host_session import WindowsHostSession, START, restricted_service_token
    live = _Live(link, "hc4")
    paths = (pin.root, pin.private_temp, link.admission.state_directory)

    def verified():
        return (service_verified() is True and type(acl_pins) is tuple and len(acl_pins) == len(paths)
                and all(p.resolve(strict=True) == p and windows_acl_digest(p) == expected
                        for p, expected in zip(paths, acl_pins)))

    if not restricted_service_token() or not verified():
        raise ValueError("host_service_denied")
    channel = object()
    session = None

    def dispatch(tool, args):
        nonlocal session
        if session is None:
            if tool != START:
                raise ValueError()
            session = WindowsHostSession(pin, link.admission, channel=channel,
                                         verified=verified, revoked=live.revoked)
        result = session.relay_call(channel, tool, args, request_grant=live.grant)
        if result["status"] in ("finished", "terminated", "unconfirmed"):
            session.close()
            session = None
        return result

    try:
        return _serve("hc4", live, connect, dispatch, pin)
    finally:
        if session is not None:
            session.close()
