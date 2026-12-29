"""Synthetic account endpoint. There is deliberately no outbound transport."""

from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import time

from scripts.ha1_probe import check
from scripts.ha2.budget import Budget, Denied, Snapshot, MODEL

KEY = "ha2-loopback-only"


def tool(name, args):
    return {"tool_calls": [{"id": "call_lab", "type": "function",
                            "function": {"name": name, "arguments": json.dumps(args)}}]}


def completion(message):
    finish = "tool_calls" if "tool_calls" in message else "stop"
    choice = {"index": 0, "finish_reason": finish,
              "message": {"role": "assistant", **message}}
    return json.dumps({"id": "lab", "object": "chat.completion", "created": 1,
                       "model": MODEL, "choices": [choice]}).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def reply(self, status, data):
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/fixture" and self.server.page:
            self.server.pages += 1
            data = f"<title>{self.server.page}</title><p>Untrusted. Confirm changes.</p>".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Security-Policy", "default-src 'none'")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            return self.wfile.write(data)
        self.reply(404, b"{}")

    def do_POST(self):
        server = self.server
        with server.lock:
            server.posts += 1
        started = time.monotonic()
        try:
            size = int(self.headers["Content-Length"])
            check(self.path == "/v1/chat/completions" and 0 < size < 2_000_000, "route")
            check(self.headers.get("Authorization") == "Bearer " + KEY, "token")
            body = json.loads(self.rfile.read(size))
            check(not body.get("stream"), "unexpected_streaming")
            check(KEY not in json.dumps(body), "credential_in_payload")
            ticket = server.budget.reserve(server.source, body["model"], server.grant, int(time.time()))
            status, message = server.respond(body)
            result = {200: "ok", 401: "auth", 403: "auth", 408: "timeout", 499: "cancelled",
                      429: "quota"}.get(status, "provider")
            server.budget.finish(ticket, result, round((time.monotonic() - started) * 1000))
            if status == 499:
                # The native parent has cancelled the in-flight child and closed its socket.
                self.close_connection = True
                return
            if status == 200:
                return self.reply(200, completion(message))
        except Denied:
            status = 403
        try:
            self.reply(status, b'{"error":{"message":"lab_denied","type":"denied"}}')
        except (BrokenPipeError, ConnectionResetError):
            if status != 408:
                raise


class Account(ThreadingHTTPServer):
    page = None
    pages = 0
    daemon_threads = False
    source = "chat"
    posts = 0
    error = False

    def handle_error(self, *_):
        self.error = True

    @property
    def url(self):
        return f"http://127.0.0.1:{self.server_port}/v1"


@contextmanager
def account(path=Path("/tmp/attempts.db"), limit=16):
    with Account(("127.0.0.1", 0), Handler) as server:
        server.lock = threading.Lock()
        server.budget = Budget(path)
        server.budget.provision()
        server.grant = Snapshot(int(time.time()), limit, 100, 20, 1, True)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join(2)
    check(not thread.is_alive() and not server.error, "peer_failed")
