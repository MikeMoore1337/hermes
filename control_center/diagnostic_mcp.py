"""Dormant owner-only MCP tool. No listener, registration or transport.

The host binds a verified session and its current owner lookup outside JSON-RPC.
The existing OAuth transport remains responsible for token, audience, session,
client and revocation verification. Client-provided identity is never accepted.
"""
from dataclasses import dataclass
from datetime import UTC, datetime
import json
import re

from control_center import diagnostics
from control_center.diagnostic_data import unique
from control_center.operator_inbox import read_owner_inbox

NAME = "hermes_diagnostics"
SCOPE = "hermes:diagnostics:read"
MAX_REQUEST = 1024
MAX_REPLY = 65536


@dataclass(frozen=True)
class VerifiedSession:
    subject: int
    client: str
    scope: str
    expires_at: datetime


class OwnerDiagnostics:
    """One instance per approved client binding. No bearer cache or fallback."""

    def __init__(self, *, current_owner, verify_session, client, read=read_owner_inbox,
                 clock=lambda: datetime.now(UTC)):
        self.current_owner = current_owner
        self.verify_session = verify_session
        self.client = client
        self.read = read
        self.clock = clock

    def _authorize(self):
        session = self.verify_session()
        owner = self.current_owner()
        if (not diagnostics.enabled() or type(session) is not VerifiedSession
                or type(owner) is not int or owner <= 0 or type(session.subject) is not int
                or session.subject != owner or session.scope != SCOPE
                or self.client not in ("chatgpt", "codex") or session.client != self.client
                or not session.expires_at > self.clock()):
            raise PermissionError
        return session

    def handle(self, request: bytes):
        ident = None

        def error(code, message):
            return dict(jsonrpc="2.0", id=ident, error=dict(code=code, message=message))

        try:
            binding = self._authorize()
        except Exception:
            return error(-32001, "owner_required")
        try:
            if type(request) is not bytes or not 1 <= len(request) <= MAX_REQUEST:
                raise ValueError
            message = json.loads(request.decode("utf-8"), object_pairs_hook=unique)
            if (type(message) is not dict or set(message) - {"jsonrpc", "id", "method", "params"}
                    or message.get("jsonrpc") != "2.0"):
                raise ValueError
            key = message.get("id")
            if not ((type(key) is int and abs(key) < 2**53)
                    or (type(key) is str and re.fullmatch("[a-zA-Z0-9_-]{1,48}", key))):
                raise ValueError
            ident = key
            params = message.get("params", {})
            if message.get("method") == "tools/list" and params == {}:
                return dict(jsonrpc="2.0", id=ident, result={"tools": [{
                    "name": NAME, "description": "Состояние Hermes для владельца. Только чтение.",
                    "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
                    "annotations": {"readOnlyHint": True, "destructiveHint": False,
                                    "idempotentHint": True, "openWorldHint": False},
                }]})
            if message.get("method") != "tools/call":
                return error(-32601, "method_denied")
            if params not in ({"name": NAME}, {"name": NAME, "arguments": {}}):
                return error(-32602, "arguments_denied")
        except (ValueError, RecursionError):
            return error(-32600, "invalid_request")
        try:
            report = self.read(now=self.clock())["diagnostics"]
            if self._authorize() != binding:
                raise PermissionError
            # The same result supports structured consumers and text-only clients.
            result = dict(structuredContent=report, isError=False, content=[
                dict(type="text", text=json.dumps(report, ensure_ascii=False, separators=(",", ":")))])
            reply = dict(jsonrpc="2.0", id=ident, result=result)
            if len(json.dumps(reply, ensure_ascii=False).encode()) > MAX_REPLY:
                return error(-32603, "response_limit")
            return reply
        except PermissionError:
            return error(-32001, "owner_required")
        except Exception:
            return error(-32603, "unavailable")
