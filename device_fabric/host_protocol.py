"""Opt-in BRC host identities. Credentials and approvals never travel in tool args."""
from __future__ import annotations

import base64
from dataclasses import dataclass
import json
import re
import socket
import time

from device_fabric.native_brc_enrollment import Paired, Pending
from device_fabric.native_effect_grants import MAX_ENVELOPE_BYTES

REFUSED = b"hc-owner-refused-v1"


class OwnerRefused(ValueError):
    """Authenticated refusal. No effect or grant was issued."""


PROFILES = {
    "hc2": (re.compile(r"hc2-lin-[0-9a-f]{32}\Z"), "HC-2 Hermes VPS host",
            "linux", None, "hc2-hermes"),
    "hc4": (re.compile(r"hc4-win-[0-9a-f]{32}\Z"), "HC-4 Windows host",
            "win32", "x64", "hc4-hermes"),
}
OPERATIONS = {
    "hc2": frozenset({"read_file", "get_file_info", "start_search", "edit_block", "start_process"}),
    "hc4": frozenset({"start_process", "read_process_output", "interact_with_process", "force_terminate"}),
}


def start(target: str, *, post) -> Pending:
    """The owner binds the ID. A local host never selects its own identity."""
    from device_fabric.linux_personal_enrollment import _start
    return _start(target, post=post, names={k: p[1] for k, p in PROFILES.items()})


def poll(pending: Pending, *, post, expected_ws_url: str,
         sleep=time.sleep, monotonic=time.monotonic) -> Paired:
    from device_fabric.linux_personal_enrollment import _poll
    return _poll(pending, post=post, expected_ws_url=expected_ws_url, sleep=sleep,
                 monotonic=monotonic, identities={k: p[0] for k, p in PROFILES.items()},
                 names={k: p[1] for k, p in PROFILES.items()},
                 platforms={k: p[2] for k, p in PROFILES.items()})


def tools(target: str) -> list[dict]:
    # The relay publishes its pinned BRC schemas. These are the narrower agent schemas.
    fields = {
        "read_file": ("path",), "get_file_info": ("path",),
        "start_search": ("path", "searchType", "pattern"),
        "edit_block": ("file_path", "old_string", "new_string", "expected_replacements"),
        "start_process": ("command", "timeout_ms") if target == "hc2"
                         else ("shell", "command", "timeout_ms"),
        "interact_with_process": ("pid", "input", "timeout_ms"),
        "read_process_output": ("pid", "timeout_ms"), "force_terminate": ("pid",),
    }
    optional = {"expected_replacements"} if target == "hc2" else {"timeout_ms"}
    integers = {"pid", "timeout_ms", "expected_replacements"}
    return [{"name": name, "description": PROFILES[target][1] + " " + name,
             "inputSchema": {"type": "object", "additionalProperties": False,
                             "required": sorted(set(fields[name]) - optional),
                             "properties": {k: {"type": "integer" if k in integers else "string"}
                                            for k in fields[name]}}}
            for name in sorted(OPERATIONS[target])]


@dataclass(frozen=True, repr=False)
class OwnerPipe:
    """One local inherited socketpair endpoint, never a network listener.

    The other endpoint belongs to the protected owner decision broker. The broker
    must match an independent approval. The worker has no automatic grant path.
    Any ambiguous exchange is fatal to the channel and is never retried.
    """
    channel: socket.socket

    def request(self, device: str, action: str, relative: str, payload: bytes) -> bytes:
        sock = self.channel
        try:
            frame = json.dumps({"schema": "hermes-host-decision-v1", "device": device,
                                "project": "hermes", "action": action, "relative": relative,
                                "payload": base64.b64encode(payload).decode("ascii")},
                               separators=(",", ":")).encode("ascii")
            if len(frame) > 65536:
                raise ValueError()
            until = time.monotonic() + 23
            sock.settimeout(5)
            sock.sendall(len(frame).to_bytes(4, "big") + frame)

            reply = _receive(sock, until, MAX_ENVELOPE_BYTES)
            if reply == REFUSED:
                raise OwnerRefused()
            return reply
        except OwnerRefused:
            raise
        except Exception:
            sock.close()
            raise ValueError("host_decision_denied") from None


def _receive(sock, until: float, maximum: int) -> bytes:
    def read(size: int) -> bytes:
        result = bytearray()
        while len(result) < size:
            sock.settimeout(max(0, until - time.monotonic()))
            part = sock.recv(size - len(result))
            if not part:
                raise ValueError()
            result.extend(part)
        return bytes(result)

    size = int.from_bytes(read(4), "big")
    if not 0 < size <= maximum:
        raise ValueError()
    return read(size)


def _decision_request(raw: bytes, device: str) -> tuple[str, str, bytes]:
    from device_fabric.native_brc_enrollment import _unique
    request = json.loads(raw.decode("ascii"), object_pairs_hook=_unique)
    if (type(request) is not dict
            or set(request) != {"schema", "device", "project", "action", "relative", "payload"}
            or request["schema"] != "hermes-host-decision-v1" or request["device"] != device
            or request["project"] != "hermes" or type(request["payload"]) is not str):
        raise ValueError()
    action, relative = request["action"], request["relative"]
    if not ((action == "process_run" and relative == "" and
             any(p[0].fullmatch(device) for p in PROFILES.values()))
            or (action == "file_edit" and relative == "hc2-probe.txt"
                and PROFILES["hc2"][0].fullmatch(device))):
        raise ValueError()
    payload = base64.b64decode(request["payload"], validate=True)
    if not payload or base64.b64encode(payload).decode("ascii") != request["payload"]:
        raise ValueError()
    return action, relative, payload


def _issue_decision(sock, *, device: str, lookup_ticket, issuer) -> None:
    """Only after validating the local endpoint or the remote device identity."""
    from device_fabric.native_owner_issuer import NativeOwnerGrantIssuer
    if type(issuer) is not NativeOwnerGrantIssuer:
        raise ValueError()
    raw = _receive(sock, time.monotonic() + 60, 65536)
    action, relative, payload = _decision_request(raw, device)
    ticket = lookup_ticket(device, action, relative, payload)
    grant = (REFUSED if ticket == REFUSED else
             issuer.issue(ticket, payload, expected_scope=(device, "hermes", action, relative)))
    sock.settimeout(1)
    sock.sendall(len(grant).to_bytes(4, "big") + grant)


def serve_decision(sock, *, device: str, lookup_ticket, issuer) -> None:
    """HC-2 only. The local broker matches independently approved tickets.

    Remote HC-4 decisions must use the authenticated bridge instead.
    """
    try:
        if (type(sock) is not socket.socket or sock.family != getattr(socket, "AF_UNIX", None)
                or sock.type != socket.SOCK_STREAM or sock.get_inheritable()
                or not PROFILES["hc2"][0].fullmatch(device)):
            raise ValueError()
        _issue_decision(sock, device=device, lookup_ticket=lookup_ticket, issuer=issuer)
    except Exception:
        if isinstance(sock, socket.socket):
            sock.close()
        raise ValueError("host_approval_denied") from None
