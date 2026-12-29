"""Isolated Streamable HTTP peer. Only its synthetic issuer can mint a lab identity."""

import base64
from collections import Counter
from contextlib import contextmanager
import hashlib
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import secrets
from threading import Thread
import time
from urllib.parse import parse_qs, urlencode, urlsplit

from scripts.ha3.access import READS, Refused, require


def opaque():
    return secrets.token_urlsafe(24)


def fields(query):
    values = parse_qs(query, max_num_fields=24)
    require(all(len(v) == 1 for v in values.values()), "duplicate")
    return {k: v[0] for k, v in values.items()}


class Grant:
    """One public client, one browser interaction, single-use codes and rotating refresh."""

    def __init__(self, base, who):
        self.base = base
        self.who = who
        self.redirect = self.pending = self.code = self.access = self.refresh = None
        self.revoked = False
        self.events = Counter()

    def register(self, data):
        require(not self.revoked and self.redirect is None
                and data.get("token_endpoint_auth_method", "none") == "none", "invalid_client")
        redirect, = data["redirect_uris"]
        uri = urlsplit(redirect)
        require(uri.scheme == "http" and uri.hostname == "127.0.0.1" and uri.port
                and uri.path == "/callback" and not uri.query and not uri.fragment, "invalid_redirect")
        self.redirect = redirect
        self.events["registration"] += 1
        return {**data, "client_id": self.who.client, "token_endpoint_auth_method": "none"}

    def consent(self, data):
        require(not self.revoked and self.redirect and data.get("redirect_uri") == self.redirect
                and data.get("client_id") == self.who.client and data.get("response_type") == "code"
                and data.get("code_challenge_method") == "S256" and data.get("code_challenge")
                and data.get("state") and self.refresh is None and self.pending is None,
                "invalid_request")
        self.code, self.pending = opaque(), data
        return self.redirect + "?" + urlencode({"code": self.code, "state": data["state"]})

    def exchange(self, form):
        require(not self.revoked and form.get("client_id") == self.who.client, "invalid_grant")
        if form.get("grant_type") == "authorization_code":
            require(self.code and form.get("code") == self.code, "invalid_grant")
            request, self.code, self.pending = self.pending, None, None
            verifier = form.get("code_verifier", "").encode()
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier).digest()).rstrip(b"=").decode()
            require(form.get("redirect_uri") == self.redirect and verifier and
                    challenge == request["code_challenge"], "invalid_grant")
            self.events["pkce"] += 1
            ttl = 3
        else:
            require(form.get("grant_type") == "refresh_token" and self.refresh
                    and form.get("refresh_token") == self.refresh, "invalid_grant")
            self.events["refresh"] += 1
            ttl = 3600
        self.access, self.refresh = opaque(), opaque()
        self.expiry = time.monotonic() + ttl
        return {"token_type": "Bearer", "access_token": self.access,
                "refresh_token": self.refresh, "expires_in": ttl}

    def authenticate(self, header):
        return bool(not self.revoked and self.access and header == "Bearer " + self.access
                    and time.monotonic() < self.expiry)

    def revoke(self):
        self.revoked = True
        self.events["revoked"] += 1


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def send_json(self, status, value=None, **headers):
        blob = json.dumps(value).encode() if value is not None else b""
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(blob)))
        for key, val in headers.items():
            self.send_header(key, val)
        self.end_headers()
        self.wfile.write(blob)

    def do_GET(self):
        url, g = urlsplit(self.path), self.server.grant
        if url.path.startswith("/.well-known/oauth-protected-resource"):
            g.events["resource_metadata"] += 1
            return self.send_json(200, {"resource": g.base + "/mcp", "authorization_servers": [g.base]})
        if url.path.startswith("/.well-known/oauth-authorization-server"):
            g.events["issuer_metadata"] += 1
            return self.send_json(200, {
                "issuer": g.base, "registration_endpoint": g.base + "/register",
                "authorization_endpoint": g.base + "/authorize", "token_endpoint": g.base + "/token",
                "response_types_supported": ["code"], "code_challenge_methods_supported": ["S256"],
                "grant_types_supported": ["authorization_code", "refresh_token"],
                "token_endpoint_auth_methods_supported": ["none"]})
        if url.path == "/authorize":
            try:
                return self.send_json(302, Location=g.consent(fields(url.query)))
            except Refused:
                return self.send_json(400)
        self.send_json(405 if url.path == "/mcp" else 404)

    def do_POST(self):
        g = self.server.grant
        try:
            size = int(self.headers["Content-Length"])
            require(0 < size <= 32768, "invalid_request")
            raw = self.rfile.read(size)
            if self.path == "/register":
                return self.send_json(201, g.register(json.loads(raw)))
            if self.path == "/token":
                return self.send_json(200, g.exchange(fields(raw.decode())))
            if self.path != "/mcp":
                return self.send_json(404)
            if not g.authenticate(self.headers.get("Authorization")):
                g.events["unauthorized"] += 1
                return self.send_json(401, {"error": "unauthorized"}, **{
                    "WWW-Authenticate": f'Bearer resource_metadata="{g.base}/.well-known/oauth-protected-resource"'})
            return self.rpc(json.loads(raw))
        except (ValueError, KeyError, TypeError, Refused):
            self.send_json(400, {"error": "invalid_grant"})

    def rpc(self, msg):
        method = msg["method"]
        if "id" not in msg:
            return self.send_json(202)
        params = msg.get("params", {})
        frame = {"jsonrpc": "2.0", "id": msg["id"]}
        if method == "initialize":
            result = {"protocolVersion": params["protocolVersion"], "capabilities": {"tools": {}},
                      "serverInfo": {"name": "commander-lab", "version": "1"}}
        elif method == "tools/list":
            result = {"tools": self.server.tools}
        elif method == "tools/call":
            name = params["name"]
            require(type(name) is str, "bad_name")
            try:
                reply = self.server.invoke(self.server.grant.who, name, params.get("arguments", {}))
                error = False
            except Refused as exc:
                reply, error = {"status": "refused", "reason": str(exc)}, True
            self.server.trace.append({"method": name if name in self.server.names else "other",
                                      "outcome": "refused" if error else "ok"})
            if not error and self.server.drop_reply == name:
                self.server.drop_reply = None
                self.server.trace[-1]["outcome"] = "reply_lost"
                self.close_connection = True
                return
            result = {"content": [{"type": "text", "text": json.dumps(reply)}], "isError": error}
        elif method == "ping":
            result = {}
        else:
            return self.send_json(200, {**frame, "error": {"code": -32601, "message": "unknown"}})
        self.send_json(200, {**frame, "result": result})


def schema(name, **args):
    return {"name": name, "description": "Commander lab " + name,
            "inputSchema": {"type": "object", "properties": {k: {"type": v} for k, v in args.items()},
                            "required": list(args), "additionalProperties": False},
            "annotations": {"readOnlyHint": name in READS}}


@contextmanager
def serve(who, invoke, tools):
    with HTTPServer(("127.0.0.1", 0), Handler) as http:
        http.grant = Grant(f"http://127.0.0.1:{http.server_port}", who)
        http.tools = tools
        http.names = {t["name"] for t in tools}
        http.invoke, http.trace = invoke, []
        http.drop_reply = None
        thread = Thread(target=http.serve_forever)
        thread.start()
        try:
            yield http
        finally:
            http.shutdown()
            thread.join(3)
