"""Bounded BRC session for separately paired personal agents.

The connector and local dispatcher are supplied by a trusted worker. This
module does not launch a process, store a bearer, or install a service.
"""
from __future__ import annotations

import json
import platform
import re
import threading
import time
from collections import OrderedDict
from typing import Any, Callable

from device_fabric.native_brc_enrollment import TOKEN
from device_fabric.windows_personal_commander_enrollment import DEVICE, NAME

ENDPOINT = "wss://hermes.mikemoore.top/ws"
MAX_FRAME = 1024 * 1024
MAX_CALLS = 64
IDLE_RECEIVE_SECONDS = 50
ID = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
OPERATION_ID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
ADAPTER_TOOLS = frozenset({"read_file", "read_multiple_files", "write_file", "write_pdf", "edit_block",
    "create_directory", "list_directory", "move_file", "get_file_info", "start_search",
    "get_more_search_results", "stop_search", "list_searches", "start_process",
    "read_process_output", "interact_with_process", "force_terminate", "list_sessions"})
TOOLS = ADAPTER_TOOLS | {"import_public_project"}
ALIASED_TOOLS = ADAPTER_TOOLS | {"kill_process"}
ALIASED_IMPORT_TOOLS = TOOLS | {"kill_process"}
PROCESS_LIST_TOOLS = ALIASED_TOOLS | {"list_processes"}
PROCESS_LIST_IMPORT_TOOLS = ALIASED_IMPORT_TOOLS | {"list_processes"}
VPS_REGISTRATION_TOOL = "connect_original_vps_project"
WINDOWS_REGISTRATION_TOOL = "connect_original_windows_project"
CONFIG_TOOL = "hermes_inspect_personal_config"
CONFIG_SET_TOOL = "hermes_configure_personal_session"
CONFIG_IDLE_TOOL = "hermes_configure_personal_idle_timeout"
CONFIG_RESULT_TOOL = "hermes_configure_personal_result_limit"
CONFIG_REQUEST_TOOL = "hermes_configure_personal_request_limit"
CONFIG_TERMINAL_TOOL = "hermes_configure_personal_terminal_limit"
LOCAL_LIMITS_TOOL = "hermes_local_limits"
CONFIG_SCHEMA = {"name": CONFIG_TOOL,
                 "description": "Internal read of this worker's declared local scope.",
                 "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}
CONFIG_SET_SCHEMA = {"name": CONFIG_SET_TOOL,
                     "description": "Internal versioned change of the bounded session call limit.",
                     "inputSchema": {"type": "object", "properties": {
                         "expected_revision": {"type": "integer", "minimum": 0},
                         "value": {"type": "integer", "minimum": 1, "maximum": MAX_CALLS}},
                         "required": ["expected_revision", "value"], "additionalProperties": False}}
CONFIG_IDLE_SCHEMA = {"name": CONFIG_IDLE_TOOL,
                      "description": "Internal versioned change of the bounded receive idle timeout.",
                      "inputSchema": {"type": "object", "properties": {
                          "expected_revision": {"type": "integer", "minimum": 0},
                          "value": {"type": "integer", "minimum": 5, "maximum": IDLE_RECEIVE_SECONDS}},
                          "required": ["expected_revision", "value"], "additionalProperties": False}}
CONFIG_RESULT_SCHEMA = {"name": CONFIG_RESULT_TOOL,
                        "description": "Internal versioned change of the bounded tool result size.",
                        "inputSchema": {"type": "object", "properties": {
                            "expected_revision": {"type": "integer", "minimum": 0},
                            "value": {"type": "integer", "minimum": 8192, "maximum": MAX_FRAME}},
                            "required": ["expected_revision", "value"], "additionalProperties": False}}
CONFIG_REQUEST_SCHEMA = {"name": CONFIG_REQUEST_TOOL,
                         "description": "Internal versioned change of the bounded tool argument size.",
                         "inputSchema": {"type": "object", "properties": {
                             "expected_revision": {"type": "integer", "minimum": 0},
                             "value": {"type": "integer", "minimum": 8192, "maximum": MAX_FRAME}},
                             "required": ["expected_revision", "value"], "additionalProperties": False}}
CONFIG_TERMINAL_SCHEMA = {"name": CONFIG_TERMINAL_TOOL,
                          "description": "Internal versioned change of the active terminal session ceiling.",
                          "inputSchema": {"type": "object", "properties": {
                              "expected_revision": {"type": "integer", "minimum": 0},
                              "value": {"type": "integer", "minimum": 1, "maximum": 8}},
                              "required": ["expected_revision", "value"], "additionalProperties": False}}
RECOVERY_TOOL = "hermes_get_cached_result"
RECOVERY_SCHEMA = {"name": RECOVERY_TOOL,
                   "description": "Internal owner-bound read of a recent operation result; never re-executes it.",
                   "inputSchema": {"type": "object", "properties": {"operationId": {"type": "string"}},
                                   "required": ["operationId"], "additionalProperties": False}}
RESULT_CACHE_SECONDS = 15 * 60
RESULT_CACHE_ITEMS = 64
RESULT_CACHE_BYTES = 60 * 1024
RECOVERABLE_CALL_VERSION = 'hermes-recovery-v1'


class PersonalResultCache:
    """Per-worker, memory-only bounded results; the transport validates each result."""

    def __init__(self, *, clock: Callable[[], float] = time.monotonic):
        self._clock = clock
        self._condition = threading.Condition()
        self._items: OrderedDict[str, tuple[float, str]] = OrderedDict()
        self._closed = False
        self._thread = threading.Thread(target=self._expire, daemon=True, name="hermes-result-expiry")
        self._thread.start()

    def _purge(self) -> None:
        now = self._clock()
        for ident, (expiry, _) in list(self._items.items()):
            if expiry <= now:
                del self._items[ident]

    def _expire(self) -> None:
        with self._condition:
            while not self._closed:
                self._purge()
                wait = max(0.0, min(item[0] for item in self._items.values()) - self._clock()) if self._items else None
                self._condition.wait(wait)

    def record(self, ident: str, result: dict) -> bool:
        try:
            if type(ident) is not str or OPERATION_ID.fullmatch(ident) is None or type(result) is not dict:
                return False
            encoded = json.dumps(result, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
            if len(encoded.encode("ascii")) > RESULT_CACHE_BYTES:
                return False
            with self._condition:
                if self._closed:
                    return False
                self._purge()
                self._items.pop(ident, None)
                while len(self._items) >= RESULT_CACHE_ITEMS:
                    self._items.popitem(last=False)
                self._items[ident] = (self._clock() + RESULT_CACHE_SECONDS, encoded)
                self._condition.notify()
            return True
        except Exception:
            return False

    def get(self, ident: str) -> dict | None:
        if type(ident) is not str or OPERATION_ID.fullmatch(ident) is None:
            return None
        with self._condition:
            if self._closed:
                return None
            self._purge()
            value = self._items.get(ident)
            return json.loads(value[1]) if value is not None else None

    def close(self) -> None:
        with self._condition:
            self._closed = True
            self._items.clear()
            self._condition.notify_all()
        self._thread.join(timeout=1)


class PersonalTransportDenied(ValueError):
    """Constant denial; never expose token, command, path or relay errors."""


def _unique(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise ValueError()
        value[key] = item
    return value


def _decode(raw: str | bytes) -> dict[str, Any]:
    if type(raw) not in (str, bytes) or len(raw) > MAX_FRAME:
        raise PersonalTransportDenied("personal_transport_denied")
    try:
        if type(raw) is str and len(raw.encode("utf-8")) > MAX_FRAME:
            raise ValueError()
        frame = json.loads(raw, object_pairs_hook=_unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if type(frame) is not dict or type(frame.get("type")) is not str:
            raise ValueError()
        return frame
    except Exception:
        raise PersonalTransportDenied("personal_transport_denied") from None


def _active(check: Callable[[], bool]) -> None:
    try:
        if check() is not True:
            raise ValueError()
    except Exception:
        raise PersonalTransportDenied("personal_transport_denied") from None


def run_session(*, device_id: str, bearer: str, tools: list[dict[str, Any]],
                connector: Callable[..., Any], dispatch: Callable[[str, dict], dict],
                is_active: Callable[[], bool], claim_call: Callable[[str], bool],
                target: str = 'windows', reload_pending: Callable[[], bool] | None = None,
                result_cache: PersonalResultCache | None = None,
                config_roots: tuple[str, ...] | None = None,
                config_original_roots: tuple[str, ...] | None = None,
                config_limits: Callable[[], dict] | None = None,
                config_release_sha: str | None = None,
                config_bundle_sha256: str | None = None,
                session_settings: Any | None = None,
                active_terminal_sessions: int | None = None,
                host_client: str | None = None) -> str:
    """Run one authenticated session with durable pre-dispatch call claims.

    The owner-status callback, local target and claim journal must be
    independently trusted; no network frame can supply them. An ambiguous
    effect is never retried. This transport does not provide OS isolation,
    implement file or process operations, or install a Linux service.
    """
    try:
        profiles = {
            'windows': (DEVICE, NAME, 'win32', 'x64', 'personal-windows'),
            'hermes-vps': (re.compile(r'h454-linux-personal-hermes-[0-9a-f]{32}\Z'),
                'H454 Hermes VPS personal Commander', 'linux', None, 'personal-hermes'),
            'yfc-vps': (re.compile(r'h454-linux-personal-yfc-[0-9a-f]{32}\Z'),
                'H454 YFC VPS personal Commander', 'linux', None, 'personal-yfc'),
        }
        host = target in ('hc2', 'hc4')
        if host:
            # Keep the optional host code out of the signed Personal bundle.
            from device_fabric.host_protocol import PROFILES, OPERATIONS
            if (type(host_client) is not str or not re.fullmatch(r'[A-Za-z0-9._:-]{1,128}', host_client)
                    or any(v is not None for v in (reload_pending, result_cache, config_roots,
                        config_original_roots, config_limits, config_release_sha, config_bundle_sha256,
                        session_settings, active_terminal_sessions))):
                raise ValueError()
            profiles.update(PROFILES)
        elif host_client is not None:
            raise ValueError()
        if type(target) is not str or target not in profiles:
            raise ValueError()
        pattern, device_name, system, arch, hostname = profiles[target]
        if system == 'linux':
            arch = {'x86_64': 'x64', 'amd64': 'x64', 'aarch64': 'arm64',
                    'arm64': 'arm64'}.get(platform.machine().lower())
        allowed_tool_sets = (ADAPTER_TOOLS, TOOLS, ALIASED_TOOLS, ALIASED_IMPORT_TOOLS,
                             PROCESS_LIST_TOOLS, PROCESS_LIST_IMPORT_TOOLS)
        if host:
            allowed_tool_sets = (OPERATIONS[target],)
        if target == 'windows':
            base = allowed_tool_sets
            allowed_tool_sets += tuple(group | extra for group in base for extra in (
                {VPS_REGISTRATION_TOOL}, {WINDOWS_REGISTRATION_TOOL},
                {VPS_REGISTRATION_TOOL, WINDOWS_REGISTRATION_TOOL}))
        if result_cache is not None:
            if not isinstance(result_cache, PersonalResultCache):
                raise ValueError()
            allowed_tool_sets += tuple(group | {RECOVERY_TOOL} for group in allowed_tool_sets)
        if config_roots is not None:
            if config_original_roots is None:
                config_original_roots = config_roots
            if (type(config_roots) is not tuple or not 1 <= len(config_roots) <= 16 or
                    type(config_original_roots) is not tuple or len(config_roots) != len(config_original_roots) or
                    any(type(root) is not str or not 1 <= len(root) <= 2048 or
                        any(ord(char) < 32 for char in root) for root in config_roots + config_original_roots)):
                raise ValueError()
            allowed_tool_sets += tuple(group | {CONFIG_TOOL} for group in allowed_tool_sets)
        elif config_original_roots is not None:
            raise ValueError()
        if session_settings is not None:
            if (config_roots is None or not callable(getattr(session_settings, 'read', None)) or
                    not callable(getattr(session_settings, 'set_max_calls', None))):
                raise ValueError()
            with_config = tuple(group | {CONFIG_SET_TOOL} for group in allowed_tool_sets if CONFIG_TOOL in group)
            allowed_tool_sets += with_config
            if callable(getattr(session_settings, 'read_idle', None)) and callable(getattr(session_settings, 'set_idle', None)):
                allowed_tool_sets += tuple(group | {CONFIG_IDLE_TOOL} for group in with_config)
            if callable(getattr(session_settings, 'read_result', None)) and callable(getattr(session_settings, 'set_result', None)):
                allowed_tool_sets += tuple(group | {CONFIG_RESULT_TOOL} for group in allowed_tool_sets if CONFIG_SET_TOOL in group)
            if callable(getattr(session_settings, 'read_request', None)) and callable(getattr(session_settings, 'set_request', None)):
                allowed_tool_sets += tuple(group | {CONFIG_REQUEST_TOOL} for group in allowed_tool_sets if CONFIG_SET_TOOL in group)
            if (target == 'windows' and active_terminal_sessions is not None and
                    callable(getattr(session_settings, 'read_terminal', None)) and
                    callable(getattr(session_settings, 'set_terminal', None))):
                allowed_tool_sets += tuple(group | {CONFIG_TERMINAL_TOOL} for group in allowed_tool_sets if CONFIG_SET_TOOL in group)
        if (active_terminal_sessions is not None and
                (target != 'windows' or session_settings is None or type(active_terminal_sessions) is not int or
                 not 1 <= active_terminal_sessions <= 8)):
            raise ValueError()
        if config_limits is not None and (config_roots is None or not callable(config_limits)):
            raise ValueError()
        if config_release_sha is not None and (config_roots is None or type(config_release_sha) is not str or
                                               re.fullmatch(r'[a-f0-9]{40}', config_release_sha) is None):
            raise ValueError()
        if config_bundle_sha256 is not None and (config_roots is None or type(config_bundle_sha256) is not str or
                                                  re.fullmatch(r'[a-f0-9]{64}', config_bundle_sha256) is None):
            raise ValueError()
        if (arch not in ('x64', 'arm64') or type(device_id) is not str or pattern.fullmatch(device_id) is None
            or type(bearer) is not str or TOKEN.fullmatch(bearer) is None
            or type(tools) is not list
            or any(type(tool) is not dict or type(tool.get("name")) is not str for tool in tools)
            or len({tool["name"] for tool in tools}) != len(tools)
            or {tool["name"] for tool in tools} not in allowed_tool_sets
            or len(json.dumps(tools, ensure_ascii=True).encode("ascii")) > MAX_FRAME
            or not all(callable(value) for value in (connector, dispatch, is_active, claim_call))
            or (reload_pending is not None and not callable(reload_pending))):
            raise ValueError()
        _active(is_active)
        active_calls = MAX_CALLS
        active_idle = IDLE_RECEIVE_SECONDS
        active_result = MAX_FRAME
        active_request = MAX_FRAME
        if session_settings is not None:
            configured = session_settings.read()
            if (type(configured) is not dict or set(configured) != {'revision', 'max_calls_per_connection',
                    'previous_max_calls_per_connection'} or
                    type(configured['revision']) is not int or not 0 <= configured['revision'] <= 2**53 - 1 or
                    type(configured['max_calls_per_connection']) is not int or
                    not 1 <= configured['max_calls_per_connection'] <= MAX_CALLS or
                    (configured['previous_max_calls_per_connection'] is not None and
                     (type(configured['previous_max_calls_per_connection']) is not int or
                      not 1 <= configured['previous_max_calls_per_connection'] <= MAX_CALLS)) or
                    (configured['revision'] == 0) != (configured['previous_max_calls_per_connection'] is None)):
                raise ValueError()
            active_calls = configured['max_calls_per_connection']
            if callable(getattr(session_settings, 'read_idle', None)):
                idle = session_settings.read_idle()
                if (type(idle) is not dict or set(idle) != {'revision', 'idle_receive_timeout_seconds',
                        'previous_idle_receive_timeout_seconds'} or type(idle['revision']) is not int or
                        not 0 <= idle['revision'] <= 2**53 - 1 or
                        type(idle['idle_receive_timeout_seconds']) is not int or
                        not 5 <= idle['idle_receive_timeout_seconds'] <= IDLE_RECEIVE_SECONDS or
                        (idle['previous_idle_receive_timeout_seconds'] is not None and
                         (type(idle['previous_idle_receive_timeout_seconds']) is not int or
                          not 5 <= idle['previous_idle_receive_timeout_seconds'] <= IDLE_RECEIVE_SECONDS)) or
                        (idle['revision'] == 0) != (idle['previous_idle_receive_timeout_seconds'] is None)):
                    raise ValueError()
                active_idle = idle['idle_receive_timeout_seconds']
            if callable(getattr(session_settings, 'read_result', None)):
                limit = session_settings.read_result()
                if (type(limit) is not dict or set(limit) != {'revision', 'max_tool_result_bytes',
                        'previous_max_tool_result_bytes'} or type(limit['revision']) is not int or
                        not 0 <= limit['revision'] <= 2**53 - 1 or type(limit['max_tool_result_bytes']) is not int or
                        not 8192 <= limit['max_tool_result_bytes'] <= MAX_FRAME or
                        (limit['previous_max_tool_result_bytes'] is not None and
                         (type(limit['previous_max_tool_result_bytes']) is not int or
                          not 8192 <= limit['previous_max_tool_result_bytes'] <= MAX_FRAME)) or
                        (limit['revision'] == 0) != (limit['previous_max_tool_result_bytes'] is None)):
                    raise ValueError()
                active_result = limit['max_tool_result_bytes']
            if callable(getattr(session_settings, 'read_request', None)):
                limit = session_settings.read_request()
                if (type(limit) is not dict or set(limit) != {'revision', 'max_tool_request_bytes',
                        'previous_max_tool_request_bytes'} or type(limit['revision']) is not int or
                        not 0 <= limit['revision'] <= 2**53 - 1 or type(limit['max_tool_request_bytes']) is not int or
                        not 8192 <= limit['max_tool_request_bytes'] <= MAX_FRAME or
                        (limit['previous_max_tool_request_bytes'] is not None and
                         (type(limit['previous_max_tool_request_bytes']) is not int or
                          not 8192 <= limit['previous_max_tool_request_bytes'] <= MAX_FRAME)) or
                        (limit['revision'] == 0) != (limit['previous_max_tool_request_bytes'] is None)):
                    raise ValueError()
                active_request = limit['max_tool_request_bytes']
        greeting = {"type": "hello", "protocol": 1, "device": {"deviceId": device_id,
            "name": device_name, "platform": system, "arch": arch, "hostname": hostname,
            "agentVersion": "2.0.2", "coreVersion": "hermes-personal-1"}, "tools": tools}
        connection = connector(ENDPOINT, additional_headers={"Authorization": "Bearer " + bearer,
            "X-BRC-Protocol": "1"}, open_timeout=10, close_timeout=3, compression=None,
            proxy=None, max_size=MAX_FRAME, ping_interval=20, ping_timeout=20)
        with connection as ws:
            ws.send(json.dumps(greeting, separators=(",", ":"), ensure_ascii=True))
            welcomed = False
            seen: set[str] = set()
            while len(seen) < active_calls:
                try:
                    message = _decode(ws.recv(timeout=active_idle))
                except TimeoutError:
                    return "idle_timeout"
                _active(is_active)
                kind = message["type"]
                if kind == "welcome":
                    if (welcomed or set(message) != {"type", "protocol", "relayVersion", "serverTime"}
                        or type(message["protocol"]) is not int or message["protocol"] != 1
                        or type(message["relayVersion"]) is not str
                        or not 1 <= len(message["relayVersion"]) <= 80
                        or type(message["serverTime"]) is not int or message["serverTime"] < 0):
                        raise ValueError()
                    welcomed = True
                    continue
                if not welcomed:
                    raise ValueError()
                if kind == "ping":
                    if set(message) != {"type", "ts"} or type(message["ts"]) not in (int, float):
                        raise ValueError()
                    ws.send(json.dumps({"type": "pong", "ts": message["ts"]}, separators=(",", ":")))
                    continue
                if kind != "call" or set(message) - {"type", "id", "tool", "args", "client", "timeoutMs"}:
                    raise ValueError()
                ident, name, args = message.get("id"), message.get("tool"), message.get("args")
                if (type(ident) is not str or ID.fullmatch(ident) is None
                    or type(name) is not str or name not in {tool['name'] for tool in tools} or type(args) is not dict):
                    raise ValueError()
                if host:
                    client = message.get('client')
                    if (type(client) is not dict or client.get('name') != host_client
                            or set(client) - {'name', 'version'}
                            or ('version' in client and client['version'] != RECOVERABLE_CALL_VERSION)):
                        raise ValueError()
                if ident in seen:
                    raise ValueError()
                # Reserve before any filesystem/process effect, including one
                # whose response is lost or whose worker is interrupted.
                if claim_call(ident) is not True:
                    raise ValueError()
                seen.add(ident)
                _active(is_active)
                settings_reload = False
                if name == CONFIG_TOOL:
                    if config_roots is None or args:
                        raise ValueError()
                    body = {'schema': 'hermes-personal-config-v1',
                            'roots': [{'access_path': access, 'original_path': original}
                                      for access, original in zip(config_roots, config_original_roots)],
                            'operations': sorted(tool['name'] for tool in tools
                                                 if tool['name'] not in (CONFIG_TOOL, CONFIG_SET_TOOL, CONFIG_IDLE_TOOL, CONFIG_RESULT_TOOL, CONFIG_REQUEST_TOOL, CONFIG_TERMINAL_TOOL, RECOVERY_TOOL)),
                            'transport_limits': {'max_message_bytes': MAX_FRAME,
                                                 'max_calls_per_connection': active_calls,
                                                 'idle_receive_timeout_seconds': active_idle}}
                    if session_settings is not None:
                        body['session_settings'] = session_settings.read()
                        if CONFIG_IDLE_TOOL in {tool['name'] for tool in tools}:
                            body['idle_session_settings'] = session_settings.read_idle()
                        if CONFIG_RESULT_TOOL in {tool['name'] for tool in tools}:
                            body['result_session_settings'] = session_settings.read_result()
                            body['active_max_tool_result_bytes'] = active_result
                        if CONFIG_REQUEST_TOOL in {tool['name'] for tool in tools}:
                            body['request_session_settings'] = session_settings.read_request()
                            body['active_max_tool_request_bytes'] = active_request
                        if CONFIG_TERMINAL_TOOL in {tool['name'] for tool in tools}:
                            body['terminal_session_settings'] = session_settings.read_terminal()
                            body['active_max_terminal_sessions'] = active_terminal_sessions
                    if config_release_sha is not None:
                        body['configured_release_sha'] = config_release_sha
                    if config_bundle_sha256 is not None:
                        body['startup_verified_manifest_sha256'] = config_bundle_sha256
                    if config_limits is not None:
                        local = config_limits()
                        if (type(local) is not dict or local.get('isError') is True or
                                type(local.get('content')) is not list or len(local['content']) != 1 or
                                type(local['content'][0]) is not dict or local['content'][0].get('type') != 'text' or
                                type(local['content'][0].get('text')) is not str or len(local['content'][0]['text']) > 16384):
                            raise ValueError()
                        limits = json.loads(local['content'][0]['text'], object_pairs_hook=_unique)
                        required = {'file_read_lines', 'file_write_lines', 'telemetry_enabled'}
                        if (type(limits) is not dict or set(limits) not in (required, required | {'blocked_commands', 'default_shell'}) or
                                any(limits[key] is not None and (type(limits[key]) is not int or not 1 <= limits[key] <= 1_000_000)
                                    for key in ('file_read_lines', 'file_write_lines')) or
                                limits['telemetry_enabled'] is not None and type(limits['telemetry_enabled']) is not bool):
                            raise ValueError()
                        if 'blocked_commands' in limits:
                            commands = limits['blocked_commands']
                            if (commands is not None and (type(commands) is not list or len(commands) > 128 or
                                any(type(name) is not str or re.fullmatch(r'[A-Za-z0-9._+_-]{1,64}', name) is None for name in commands)) or
                                limits['default_shell'] is not None and limits['default_shell'] not in
                                ('cmd.exe', 'powershell.exe', 'pwsh.exe', 'sh', 'bash', 'zsh', 'fish')):
                                raise ValueError()
                        body['limits'] = limits
                    result = {'content': [{'type': 'text', 'text': json.dumps(body, ensure_ascii=True, separators=(',', ':'))}]}
                elif name == CONFIG_SET_TOOL:
                    if (session_settings is None or set(args) != {'expected_revision', 'value'} or
                            type(args['expected_revision']) is not int or not 0 <= args['expected_revision'] < 2**53 - 1 or
                            type(args['value']) is not int or not 1 <= args['value'] <= MAX_CALLS):
                        raise ValueError()
                    from device_fabric.personal_session_settings import SettingsConflict
                    settings_reload = True
                    try:
                        changed = session_settings.set_max_calls(expected_revision=args['expected_revision'],
                                                                 value=args['value'], request_id=ident)
                        if (type(changed) is not dict or set(changed) != {'revision', 'max_calls_per_connection',
                                'previous_max_calls_per_connection'} or changed['revision'] != args['expected_revision'] + 1 or
                                changed['max_calls_per_connection'] != args['value'] or
                                type(changed['previous_max_calls_per_connection']) is not int or
                                not 1 <= changed['previous_max_calls_per_connection'] <= MAX_CALLS):
                            raise ValueError()
                        body = {'status':'changed', **changed, 'active_max_calls_per_connection':active_calls,
                                'applies_after_reconnect':True}
                        result = {'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except SettingsConflict:
                        body = {'status':'conflict', 'reason':'settings_revision_changed'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except Exception:
                        body = {'status':'unknown', 'reason':'settings_write_unknown_do_not_retry'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                elif name == CONFIG_IDLE_TOOL:
                    if (session_settings is None or set(args) != {'expected_revision', 'value'} or
                            type(args['expected_revision']) is not int or not 0 <= args['expected_revision'] < 2**53 - 1 or
                            type(args['value']) is not int or not 5 <= args['value'] <= IDLE_RECEIVE_SECONDS):
                        raise ValueError()
                    from device_fabric.personal_session_settings import SettingsConflict
                    settings_reload = True
                    try:
                        changed = session_settings.set_idle(expected_revision=args['expected_revision'],
                                                            value=args['value'], request_id=ident)
                        if (type(changed) is not dict or set(changed) != {'revision', 'idle_receive_timeout_seconds',
                                'previous_idle_receive_timeout_seconds'} or changed['revision'] != args['expected_revision'] + 1 or
                                changed['idle_receive_timeout_seconds'] != args['value'] or
                                type(changed['previous_idle_receive_timeout_seconds']) is not int or
                                not 5 <= changed['previous_idle_receive_timeout_seconds'] <= IDLE_RECEIVE_SECONDS):
                            raise ValueError()
                        body = {'status':'changed', **changed, 'active_idle_receive_timeout_seconds':active_idle,
                                'applies_after_reconnect':True}
                        result = {'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except SettingsConflict:
                        body = {'status':'conflict', 'reason':'settings_revision_changed'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except Exception:
                        body = {'status':'unknown', 'reason':'settings_write_unknown_do_not_retry'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                elif name == CONFIG_RESULT_TOOL:
                    if (session_settings is None or set(args) != {'expected_revision', 'value'} or
                            type(args['expected_revision']) is not int or not 0 <= args['expected_revision'] < 2**53 - 1 or
                            type(args['value']) is not int or not 8192 <= args['value'] <= MAX_FRAME):
                        raise ValueError()
                    from device_fabric.personal_session_settings import SettingsConflict
                    settings_reload = True
                    try:
                        changed = session_settings.set_result(expected_revision=args['expected_revision'],
                                                              value=args['value'], request_id=ident)
                        if (type(changed) is not dict or set(changed) != {'revision', 'max_tool_result_bytes',
                                'previous_max_tool_result_bytes'} or changed['revision'] != args['expected_revision'] + 1 or
                                changed['max_tool_result_bytes'] != args['value'] or
                                type(changed['previous_max_tool_result_bytes']) is not int or
                                not 8192 <= changed['previous_max_tool_result_bytes'] <= MAX_FRAME):
                            raise ValueError()
                        body = {'status':'changed', **changed, 'active_max_tool_result_bytes':active_result,
                                'applies_after_reconnect':True}
                        result = {'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except SettingsConflict:
                        body = {'status':'conflict', 'reason':'settings_revision_changed'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except Exception:
                        body = {'status':'unknown', 'reason':'settings_write_unknown_do_not_retry'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                elif name == CONFIG_REQUEST_TOOL:
                    if (session_settings is None or set(args) != {'expected_revision', 'value'} or
                            type(args['expected_revision']) is not int or not 0 <= args['expected_revision'] < 2**53 - 1 or
                            type(args['value']) is not int or not 8192 <= args['value'] <= MAX_FRAME):
                        raise ValueError()
                    from device_fabric.personal_session_settings import SettingsConflict
                    settings_reload = True
                    try:
                        changed = session_settings.set_request(expected_revision=args['expected_revision'],
                                                               value=args['value'], request_id=ident)
                        if (type(changed) is not dict or set(changed) != {'revision', 'max_tool_request_bytes',
                                'previous_max_tool_request_bytes'} or changed['revision'] != args['expected_revision'] + 1 or
                                changed['max_tool_request_bytes'] != args['value'] or
                                type(changed['previous_max_tool_request_bytes']) is not int or
                                not 8192 <= changed['previous_max_tool_request_bytes'] <= MAX_FRAME):
                            raise ValueError()
                        body = {'status':'changed', **changed, 'active_max_tool_request_bytes':active_request,
                                'applies_after_reconnect':True}
                        result = {'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except SettingsConflict:
                        body = {'status':'conflict', 'reason':'settings_revision_changed'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except Exception:
                        body = {'status':'unknown', 'reason':'settings_write_unknown_do_not_retry'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                elif name == CONFIG_TERMINAL_TOOL:
                    if (session_settings is None or active_terminal_sessions is None or
                            set(args) != {'expected_revision', 'value'} or
                            type(args['expected_revision']) is not int or not 0 <= args['expected_revision'] < 2**53 - 1 or
                            type(args['value']) is not int or not 1 <= args['value'] <= 8):
                        raise ValueError()
                    from device_fabric.personal_session_settings import SettingsConflict
                    settings_reload = True
                    try:
                        changed = session_settings.set_terminal(expected_revision=args['expected_revision'],
                                                                value=args['value'], request_id=ident)
                        if (type(changed) is not dict or set(changed) != {'revision', 'max_terminal_sessions',
                                'previous_max_terminal_sessions'} or changed['revision'] != args['expected_revision'] + 1 or
                                changed['max_terminal_sessions'] != args['value'] or
                                type(changed['previous_max_terminal_sessions']) is not int or
                                not 1 <= changed['previous_max_terminal_sessions'] <= 8):
                            raise ValueError()
                        body = {'status':'changed', **changed, 'active_max_terminal_sessions':active_terminal_sessions,
                                'applies_after_reconnect':True}
                        result = {'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except SettingsConflict:
                        body = {'status':'conflict', 'reason':'settings_revision_changed'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                    except Exception:
                        body = {'status':'unknown', 'reason':'settings_write_unknown_do_not_retry'}
                        result = {'isError':True, 'content':[{'type':'text','text':json.dumps(body, separators=(',', ':'))}]}
                elif name == RECOVERY_TOOL:
                    if (result_cache is None or set(args) != {'operationId'} or
                            type(args.get('operationId')) is not str or OPERATION_ID.fullmatch(args['operationId']) is None):
                        raise ValueError()
                    recovered = result_cache.get(args['operationId'])
                    body = {'status': 'found', 'result': recovered} if recovered is not None else {'status': 'unavailable'}
                    result = {'content': [{'type': 'text', 'text': json.dumps(body, ensure_ascii=True, separators=(',', ':'))}]}
                else:
                    try:
                        request_bytes = len(json.dumps(args, ensure_ascii=False, separators=(',', ':'),
                                                       allow_nan=False).encode('utf-8', errors='backslashreplace'))
                    except (ValueError, OverflowError, TypeError, UnicodeError):
                        result = {'isError':True, 'content':[{'type':'text',
                                  'text':'HERMES_TOOL_REQUEST_INVALID_BEFORE_DISPATCH'}]}
                    else:
                        if request_bytes > active_request:
                            result = {'isError':True, 'content':[{'type':'text',
                                      'text':'HERMES_TOOL_REQUEST_SIZE_LIMIT_EXCEEDED_BEFORE_DISPATCH'}]}
                        else:
                            result = dispatch(name, args)
                if type(result) is not dict or type(result.get("content")) is not list:
                    raise ValueError()
                raw = json.dumps({"type": "result", "id": ident, "result": result},
                                 separators=(",", ":"), ensure_ascii=True, allow_nan=False)
                if bearer in raw:
                    raise ValueError()
                if name not in (CONFIG_TOOL, CONFIG_SET_TOOL, CONFIG_IDLE_TOOL, CONFIG_RESULT_TOOL, CONFIG_REQUEST_TOOL, CONFIG_TERMINAL_TOOL) and len(raw.encode('ascii')) > active_result:
                    result = {'isError':True, 'content':[{'type':'text',
                              'text':'H454_PERSONAL_OPERATION_RESULT_UNKNOWN_DO_NOT_RETRY'},
                              {'type':'text','text':'HERMES_TOOL_RESULT_SIZE_LIMIT_EXCEEDED'}]}
                    raw = json.dumps({'type':'result','id':ident,'result':result}, separators=(',', ':'), ensure_ascii=True)
                if len(raw.encode('ascii')) > MAX_FRAME:
                    raise ValueError()
                client = message.get('client')
                if (result_cache is not None and name not in (RECOVERY_TOOL, CONFIG_TOOL, CONFIG_SET_TOOL, CONFIG_IDLE_TOOL, CONFIG_RESULT_TOOL, CONFIG_REQUEST_TOOL, CONFIG_TERMINAL_TOOL) and type(client) is dict
                        and client.get('version') == RECOVERABLE_CALL_VERSION):
                    result_cache.record(ident, result)
                _active(is_active)
                ws.send(raw)
                if settings_reload:
                    return 'settings_reload_requested'
                # Emit the result of a committed local config change before
                # closing this worker and reloading the updated scope.
                if reload_pending is not None and reload_pending() is True:
                    return 'reload_requested'
            return "call_budget_exhausted"
    except PersonalTransportDenied:
        raise
    except Exception:
        raise PersonalTransportDenied("personal_transport_denied") from None
