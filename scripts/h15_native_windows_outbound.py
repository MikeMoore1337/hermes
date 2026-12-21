"""Dormant outbound BRC websocket bridge for ORIGINAL Windows read-only files (#454).

This file does not run during import. --single-session requires a separately
approved Windows host process launch, pinned local source, paired owner token,
and a restricted Windows OS identity. It does not install a service, pair an
agent, open a listener, run shell commands, or write files.

Optional free transport dependency (not installed by this repo):
  websockets==17.2 (sync API, Python 3.14)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlsplit

from scripts.h15_native_windows_mcp_stdio import (
    McpSession, PROTOCOL, SERVER, TOOLS,
)

HOST = "hermes.mikemoore.top"
LOOPBACK = "127.0.0.1"
DEVICE_NAME = "H15 Windows native read-only"
FRESH_DEVICE_NAME = "H454 Windows native read-only"
FRESH_DEVICE_ID = re.compile(r"h454-win-native-[0-9a-f]{32}\Z")
FRESH_BEARER = re.compile(r"brc_dev_[A-Za-z0-9_-]{40,256}\Z")
# Never let a newly registered device impersonate the owner's original host.
EXPECTED_DEVICE_ID = "h454-win-01335a1f6e6705b4"
WIRE_VERSION = 1
MAX_INCOMING = 8192
MAX_CALLS = 16
MAX_SEEN_IDS = 64
MAX_RECONNECT_ATTEMPTS = 5
RECONNECT_DELAYS = (1, 2, 4, 8)
MAX_SUPERVISED_HEARTBEATS = 184
MAX_HEARTBEATS_PER_MINUTE = 12
READONLY_NAMES = frozenset({'native_file_stat', 'native_file_read', 'native_file_list', 'native_file_search'})
DEVICE_ID = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
TOKEN = re.compile(r"^[A-Za-z0-9_.~-]{24,1024}$")


class NativeTransportDenied(Exception):
    """Bounded error without auth token, file contents or original paths."""


@dataclass(frozen=True, repr=False)
class Settings:
    websocket_url: str
    device_id: str
    device_token: str

    def __repr__(self) -> str:
        # Never disclose the owner-paired bearer via an incidental log.
        return "Settings([REDACTED])"


def parse_settings(relay_url: str, device_id: str, token: str,
                   *, tunneled_loopback: bool = False) -> Settings:
    """Pin the transport: public TLS or explicitly requested local SSH forward.

    Loopback is NOT evidence that the expected SSH tunnel exists. Never enable
    this mode without a separately approved, identity-verified local SSH
    forward and a short-lived owner-scoped device credential.
    """
    if (not isinstance(relay_url, str) or len(relay_url) > 256
        or any(ord(c) < 33 or ord(c) > 126 for c in relay_url)
        or "?" in relay_url or "#" in relay_url or "@" in relay_url):
        raise NativeTransportDenied("invalid_relay")
    try:
        uri = urlsplit(relay_url)
        port = uri.port
    except ValueError as exc:
        raise NativeTransportDenied("invalid_relay") from exc
    if tunneled_loopback:
        allowed = (uri.scheme == "ws" and uri.hostname == LOOPBACK
                   and port is not None and 1024 <= port <= 65535
                   and uri.netloc == f"{LOOPBACK}:{port}"
                   and uri.path == "/ws")
    else:
        allowed = (uri.scheme == "wss" and uri.hostname == HOST
                   and port in (None, 443)
                   and uri.netloc in (HOST, f"{HOST}:443")
                   and uri.path == "/ws")
    if not allowed:
        raise NativeTransportDenied("relay_not_allowlisted")
    if (type(device_id) is not str or device_id != EXPECTED_DEVICE_ID
        or not DEVICE_ID.fullmatch(device_id)):
        raise NativeTransportDenied("invalid_device")
    if type(token) is not str or not TOKEN.fullmatch(token):
        raise NativeTransportDenied("invalid_credentials")
    return Settings(relay_url, device_id, token)


def tools_advertised() -> list[dict[str, Any]]:
    """Never inherit generic BRC read/write/shell tool catalogs."""
    return list(TOOLS)


def hello(config: Settings) -> dict[str, Any]:
    return {"type": "hello", "protocol": WIRE_VERSION, "device": {
        "deviceId": config.device_id,
        "name": DEVICE_NAME,
        "platform": "win32",
        "arch": "x64",
        "hostname": "hermes-native-readonly",
        "agentVersion": SERVER["version"],
        "coreVersion": "hermes-readonly-1",
    }, "tools": tools_advertised()}


def fresh_native_hello(config: Settings, *, legacy_catalog: bool = False) -> dict[str, Any]:
    """Use the owner-bound H454 identity, never the revoked H15 name.

    The original parse_settings()/hello() contract stays unchanged for the
    legacy device. The new source must opt in explicitly and pass the exact
    fresh device ID, protocol token and pinned encrypted relay.
    """
    if (type(legacy_catalog) is not bool or type(config) is not Settings
        or type(config.device_id) is not str
        or FRESH_DEVICE_ID.fullmatch(config.device_id) is None
        or type(config.device_token) is not str
        or FRESH_BEARER.fullmatch(config.device_token) is None
        or config.websocket_url != "wss://hermes.mikemoore.top/ws"):
        raise NativeTransportDenied("fresh_native_hello_denied")
    frame = hello(config)
    frame["device"]["name"] = FRESH_DEVICE_NAME
    if legacy_catalog:
        frame["tools"] = [tool for tool in frame["tools"] if tool.get("name") != "native_file_search"]
    return frame


def decode_frame(raw: str | bytes) -> dict[str, Any]:
    if not isinstance(raw, (bytes, str)) or len(raw) > MAX_INCOMING:
        raise NativeTransportDenied("frame_size_invalid")
    try:
        def unique(items):
            result = {}
            for key, value in items:
                if key in result:
                    raise ValueError("duplicate_key")
                result[key] = value
            return result
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError("invalid_constant")))
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise NativeTransportDenied("frame_json_invalid") from exc
    if not isinstance(value, dict) or type(value.get("type")) is not str:
        raise NativeTransportDenied("frame_invalid")
    return value


def safe_call(session: McpSession, message: dict[str, Any],
              seen: set[str], claim_call: Callable[[str], bool] | None = None) -> dict[str, Any] | None:
    """Translate only two remote BRC operations into checked local MCP calls."""
    if set(message) - {"type", "id", "tool", "args", "client", "timeoutMs"}:
        return None
    if message.get("type") != "call":
        return None
    ident = message.get("id")
    name = message.get("tool")
    args = message.get("args")
    if (type(ident) is not str or not 1 <= len(ident) <= 128
        or type(name) is not str or name not in READONLY_NAMES
        or not isinstance(args, dict)
        or (set(args) != ({"project", "query", "mode", "relative_root"} if name == "native_file_search"
                          else {"project", "relative"})
            and not (name == "native_file_list" and set(args) == {"project", "relative", "cursor"})
            and not (name == "native_file_search" and set(args) == {"project", "query", "mode", "relative_root", "cursor"}))
        or not all(type(v) is str for v in args.values())):
        return None
    if name == "native_file_list" and "cursor" in args:
        from device_fabric.native_list_pages import parse_cursor
        try:
            parse_cursor(args["cursor"])
        except ValueError:
            return None
    if name == "native_file_search" and "cursor" in args:
        from device_fabric.native_search_pages import parse_search_cursor
        try:
            parse_search_cursor(args['cursor'])
        except ValueError:
            return None
    if ident in seen or len(seen) >= MAX_SEEN_IDS:
        return None
    if claim_call is not None:
        try:
            claimed = claim_call(ident)
        except Exception:
            raise NativeTransportDenied("replay_journal_denied") from None
        if claimed is False:
            return None
        if claimed is not True:
            raise NativeTransportDenied("replay_journal_denied")
    seen.add(ident)
    rpc = session.handle({
        "jsonrpc": "2.0", "id": ident, "method": "tools/call",
        "params": {"name": name, "arguments": args},
    })
    if (not isinstance(rpc, dict) or rpc.get("id") != ident
        or not isinstance(rpc.get("result"), dict)):
        return None
    return {"type": "result", "id": ident, "result": rpc["result"]}


def run_session(config: Settings, connector: Callable[..., Any],
                *, seen_ids: set[str] | None = None,
                fresh_native: bool = False,
                on_verified_welcome: Callable[[], None] | None = None,
                continue_on_idle: bool = False,
                claim_call: Callable[[str], bool] | None = None,
                legacy_catalog: bool = False,
                local_session_factory: Callable[[], Any] | None = None) -> str:
    """One authenticated outbound TLS socket, one bounded local tool session.

    The connector is injected for offline tests. Production uses the
    documented websockets.sync.client.connect; it does not auto-install.
    """
    # Validate the HELLO profile before opening a socket. This is not a
    # generic caller-supplied device name or tool catalog.
    if (type(fresh_native) is not bool or type(continue_on_idle) is not bool
        or type(legacy_catalog) is not bool or (legacy_catalog and not fresh_native)
        or type(config) is not Settings
        or (claim_call is not None and not callable(claim_call))
        or (claim_call is not None and not (fresh_native and continue_on_idle))
        or (local_session_factory is not None and
            (not callable(local_session_factory) or not fresh_native))
        or (on_verified_welcome is not None and not callable(on_verified_welcome))):
        raise NativeTransportDenied("invalid_native_profile")
    if (fresh_native and local_session_factory is not None and not legacy_catalog
        and type(config.device_id) is str
        and re.fullmatch(r"h454-win-scm-[0-9a-f]{32}", config.device_id)):
        if (type(config.device_token) is not str
            or not FRESH_BEARER.fullmatch(config.device_token)
            or config.websocket_url != "wss://hermes.mikemoore.top/ws"):
            raise NativeTransportDenied("scm_hello_denied")
        greeting = hello(config)
        greeting["device"]["name"] = "H454 Windows SCM read-only"
    elif fresh_native:
        greeting = fresh_native_hello(config, legacy_catalog=legacy_catalog)
    else:
        if config.device_id != EXPECTED_DEVICE_ID:
            raise NativeTransportDenied("legacy_device_id_denied")
        greeting = hello(config)
    def new_local_session() -> McpSession:
        value = local_session_factory() if local_session_factory is not None else McpSession()
        try:
            init = value.handle({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": PROTOCOL, "capabilities": {},
                       "clientInfo": {"name": "brc-readonly-adapter", "version": "1"}},
            })
            if not isinstance(init, dict) or "result" not in init:
                raise NativeTransportDenied("internal_mcp_init_failed")
            return value
        except Exception:
            if local_session_factory is not None:
                value.close()
            raise NativeTransportDenied("internal_mcp_init_failed") from None
    session = new_local_session()
    seen: set[str] = seen_ids if seen_ids is not None else set()
    sent = 0
    try:
        connection = connector(
            config.websocket_url,
            additional_headers={
                "Authorization": "Bearer " + config.device_token,
                "X-BRC-Protocol": str(WIRE_VERSION),
            },
            open_timeout=10,
            close_timeout=3,
            compression=None,
            proxy=None,
            max_size=MAX_INCOMING,
            ping_interval=20,
            ping_timeout=20,
        )
        with connection as ws:
            ws.send(json.dumps(greeting, separators=(",", ":")))
            welcome = False
            # No unbounded reconnect/daemon behavior. Explicit owner action
            # required to launch a future new host process.
            remaining = MAX_SEEN_IDS + 16
            heartbeats = 0
            heartbeat_times: list[float] = []
            while remaining:
                try:
                    raw = ws.recv(timeout=50)
                except TimeoutError:
                    remaining -= 1
                    if welcome and continue_on_idle:
                        continue
                    return "idle_timeout"
                msg = decode_frame(raw)
                kind = msg["type"]
                if kind == "ping" and welcome and fresh_native and continue_on_idle:
                    now = time.monotonic()
                    heartbeat_times = [t for t in heartbeat_times if now - t < 60]
                    if (heartbeats >= MAX_SUPERVISED_HEARTBEATS or
                        len(heartbeat_times) >= MAX_HEARTBEATS_PER_MINUTE):
                        raise NativeTransportDenied("heartbeat_rate_denied")
                    heartbeats += 1
                    heartbeat_times.append(now)
                else:
                    remaining -= 1
                if kind == "welcome":
                    if (welcome or set(msg) != {"type", "protocol", "relayVersion",
                                               "serverTime"}
                        or type(msg["protocol"]) is not int
                        or msg["protocol"] != WIRE_VERSION
                        or type(msg["relayVersion"]) is not str
                        or not 1 <= len(msg["relayVersion"]) <= 80
                        or type(msg["serverTime"]) is not int
                        or msg["serverTime"] < 0):
                        raise NativeTransportDenied("invalid_welcome")
                    welcome = True
                    # Windows SCM accepts readiness only after an authenticated
                    # BRC WSS welcome has been validated by this protocol.
                    if on_verified_welcome is not None:
                        on_verified_welcome()
                elif kind == "ping":
                    if type(msg.get("ts")) not in (int, float):
                        raise NativeTransportDenied("invalid_ping")
                    ws.send(json.dumps({"type": "pong", "ts": msg["ts"]},
                                       separators=(",", ":")))
                elif kind == "call" and welcome:
                    if legacy_catalog and msg.get("tool") == "native_file_search":
                        raise NativeTransportDenied("unadvertised_tool_denied")
                    out = safe_call(session, msg, seen, claim_call)
                    if out is not None:
                        # Never include the auth token in tool responses.
                        ws.send(json.dumps(out, separators=(",", ":"),
                                           ensure_ascii=True))
                        sent += 1
                    if sent >= MAX_CALLS or len(seen) >= MAX_CALLS:
                        if claim_call is None:
                            return "read_budget_exhausted"
                        # The personal agent reserves IDs durably before every
                        # READ. Keep its socket open during the same five-second
                        # bounded pause formerly used between sessions.
                        time.sleep(5)
                        if local_session_factory is not None:
                            session.close()
                        session = new_local_session()
                        seen.clear()
                        sent = 0
                        remaining = MAX_SEEN_IDS + 16
                elif kind == "error" and msg.get("fatal") is True:
                    raise NativeTransportDenied("relay_rejected")
                elif not welcome:
                    raise NativeTransportDenied("welcome_required")
            return "session_budget_exhausted"
    except NativeTransportDenied:
        raise
    except Exception as exc:
        # Any OS/library exception can contain bearer tokens, file names or
        # connection headers. Never log or return it.
        raise NativeTransportDenied("transport_failed") from None
    finally:
        if local_session_factory is not None:
            session.close()


def run_bounded_reconnect(
    config: Settings, connector: Callable[..., Any],
    *, pause: Callable[[float], Any] = time.sleep,
    fresh_native: bool = False,
    on_verified_welcome: Callable[[], None] | None = None,
    recheck: Callable[[], None] | None = None,
    claim_call: Callable[[str], bool] | None = None,
    legacy_catalog: bool = False,
    local_session_factory: Callable[[], Any] | None = None,
) -> str:
    """At most five sequential *read-only* sessions, no queued call replay.

    Authentication stays with the existing paired device credential; there
    is no token refresh, new registration, daemon or background task.
    Nothing is persisted. On restart owner-scoped re-pair may be required.
    Fatal protocol/relay refusal does NOT get retried.
    """
    if (type(fresh_native) is not bool or type(legacy_catalog) is not bool
        or (legacy_catalog and not fresh_native) or not callable(pause)
        or (on_verified_welcome is not None and not callable(on_verified_welcome))
        or (fresh_native and not callable(recheck))
        or (claim_call is not None and not callable(claim_call))
        or (local_session_factory is not None and
            (not callable(local_session_factory) or not fresh_native))
        or {tool.get("name") for tool in TOOLS} != READONLY_NAMES or len(TOOLS) != len(READONLY_NAMES)):
        raise NativeTransportDenied("reconnect_requires_readonly_catalog")
    seen_ids: set[str] = set()
    for index in range(MAX_RECONNECT_ATTEMPTS):
        try:
            # Preserve prior in-process request IDs over a connection reset;
            # a relay redelivery must not dispatch the same ID twice.
            if fresh_native:
                recheck()
                options = {"seen_ids": seen_ids, "fresh_native": True,
                           "on_verified_welcome": on_verified_welcome, "continue_on_idle": True}
                if claim_call is not None:
                    options["claim_call"] = claim_call
                if legacy_catalog:
                    options["legacy_catalog"] = True
                if local_session_factory is not None:
                    options["local_session_factory"] = local_session_factory
                end = run_session(config, connector, **options)
            else:
                end = run_session(config, connector, seen_ids=seen_ids)
        except NativeTransportDenied as exc:
            if str(exc) != "transport_failed":
                raise
            end = "transport_failed"
        if end not in ("idle_timeout", "transport_failed"):
            return end
        if fresh_native:
            recheck()
        if index == MAX_RECONNECT_ATTEMPTS - 1:
            return "reconnect_budget_exhausted"
        # Bound duration and prevent an uncontrolled tight connection loop.
        pause(RECONNECT_DELAYS[index])
        if fresh_native:
            recheck()
    return "reconnect_budget_exhausted"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Dormant outbound native read-only BRC device")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--single-session", action="store_true",
                      help="Native Windows launch requires specific owner approval")
    mode.add_argument("--bounded-reconnect", action="store_true",
                      help="Up to five read-only reconnects, explicit host owner approval")
    parser.add_argument("--tunneled-loopback", action="store_true",
                        help="Use only a previously owner-approved and verified SSH local forward")
    opts = parser.parse_args(argv)
    if not (opts.single_session or opts.bounded_reconnect) or os.name != "nt":
        return 2
    # Never allow an unpaired session, arbitrary public URLs or plaintext ws.
    try:
        if opts.tunneled_loopback and os.environ.get("HERMES_NATIVE_BRC_WSS"):
            raise NativeTransportDenied("ambiguous_transport")
        config = parse_settings(
            os.environ.get("HERMES_NATIVE_BRC_LOOPBACK", "") if opts.tunneled_loopback
            else os.environ.get("HERMES_NATIVE_BRC_WSS", ""),
            os.environ.get("HERMES_NATIVE_BRC_DEVICE_ID", ""),
            os.environ.get("HERMES_NATIVE_BRC_TOKEN", ""),
            tunneled_loopback=opts.tunneled_loopback,
        )
        # Deferred import permits offline protocol testing without installing
        # a package or opening any remote connection.
        from websockets.sync.client import connect
        outcome = (run_bounded_reconnect(config, connect) if opts.bounded_reconnect
                   else run_session(config, connect))
        if outcome == "reconnect_budget_exhausted":
            print("H454_NATIVE_READ_RECONNECT=EXHAUSTED", file=sys.stderr)
            return 2
    except (ImportError, NativeTransportDenied):
        print("H454_NATIVE_READ_BRIDGE=REFUSED", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
