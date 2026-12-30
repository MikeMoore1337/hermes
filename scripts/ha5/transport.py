"""In-memory Bot API peer. The only poller is the unmodified Telegram Gateway adapter."""

from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import ssl
import subprocess
import tempfile
import threading
import time
from urllib.parse import parse_qs

from scripts.ha1_probe import check, gateway
from scripts.ha2.probe import HOME
from .clients import wait_for
from .journal import owner_journal
from .telegram import BOT_ID, BOT_NAME, OWNER, PAIR_TRACE, POLICY, TRACE, QUESTION, REPLY

BOT = dict(id=int(BOT_ID), is_bot=True, first_name="Lab", username=BOT_NAME)
FOLLOW_UP = "А что я спрашивал в начале?"
SECOND_REPLY = "Вы спрашивали о работе стенда"
IN_FLIGHT = "Сколько всего вопросов я задал?"


def permit(grant):
    stage = POLICY.with_suffix(".new")
    binding = owner_journal().binding(BOT_ID, OWNER.recipient)
    stage.write_text(json.dumps(asdict(replace(grant, revision=secrets.token_hex(16), binding=binding))))
    stage.replace(POLICY)


def update(index, *, user=41001, chat=41001, kind="private", forwarded=False, text=QUESTION):
    sender = dict(id=user, is_bot=False, first_name="Lab")
    message = {"message_id": index, "chat": dict(id=chat, type=kind), "date": int(time.time()),
               "from": sender, "text": text}
    if text.startswith("/"):
        message["entities"] = [dict(type="bot_command", offset=0, length=len(text))]
    if forwarded:
        message["forward_origin"] = dict(type="user", date=message["date"], sender_user=sender)
    return dict(update_id=index, message=message)


class Handler(BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        version = self.connection.version()
        check(version in {"TLSv1.2", "TLSv1.3"}, "tls_required")
        self.server.tls_versions.add(version)

    def log_message(self, *_):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError):
            # A revoked grant can close TLS before the first HTTP request line.
            if hasattr(self, "raw_requestline"):
                raise
            self.close_connection = True

    def do_POST(self):
        peer = self.server
        size = int(self.headers.get("Content-Length", 0))
        check(self.path.startswith("/bot" + peer.token + "/") and size <= 100_000, "bot_route")
        fields = {k: v[0] for k, v in parse_qs(self.rfile.read(size).decode()).items()}
        method = self.path.rsplit("/", 1)[-1].lower()
        peer.calls[method] += 1
        result = True
        if method == "getme":
            result = BOT
        elif method == "getupdates":
            offset = int(fields.get("offset", 0))
            peer.offset = max(peer.offset, offset)
            time.sleep(.08)
            # A fresh poller after the WebSocket test's restart cannot undo an acknowledgement.
            result = [m for m in peer.queue if m["update_id"] >= peer.offset]
        elif method == "sendmessage":
            peer.targets.append(fields["chat_id"])
            if peer.mode == "disconnect":
                self.close_connection = True
                return
            peer.messages.append(fields["text"])
            peer.received_at = time.time()
            if peer.mode == "lost_ack":
                self.close_connection = True
                return
            result = {"message_id": len(peer.messages), "date": int(time.time()), "from": BOT,
                      "chat": dict(id=int(fields["chat_id"]), type="private"), "text": fields["text"]}
        elif method == "getwebhookinfo":
            result = {"url": "", "has_custom_certificate": False,
                      "pending_update_count": sum(m["update_id"] >= peer.offset for m in peer.queue)}
        elif method not in ("deletewebhook", "setmycommands", "sendchataction", "setmessagereaction"):
            peer.unknown += 1
            self.send_error(404)
            return
        data = json.dumps(dict(ok=True, result=result)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        try:
            # Gateway shutdown may cancel a pending poll during either socket write.
            self.end_headers()
            self.wfile.write(data)
        except (BrokenPipeError, ConnectionResetError):
            if method != "getupdates":
                raise


class Peer(ThreadingHTTPServer):
    def handle_error(self, *_):
        self.failed = True

    def push(self, **kwargs):
        index = 100 + len(self.queue)
        self.queue.append(update(index, **kwargs))
        wait_for(lambda: self.offset > index)


def serve_tls(peer):
    """A fresh loopback identity, trusted only by this simulator's clients."""
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.minimum_version = ssl.TLSVersion.TLSv1_2
    with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
        key, cert = Path(tmp) / "key.pem", Path(tmp) / "cert.pem"
        subprocess.run(["/usr/bin/openssl", "req", "-x509", "-nodes", "-newkey", "ec",
                        "-pkeyopt", "ec_paramgen_curve:prime256v1", "-days", "1",
                        "-subj", "/CN=HA5 simulator", "-addext", "subjectAltName=IP:127.0.0.1",
                        "-keyout", str(key), "-out", str(cert)], check=True,
                       env={"PATH": "/usr/bin:/bin"}, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=10)
        tls.load_cert_chain(cert, key)
        peer.certificate = cert.read_text(encoding="ascii")
    peer.socket = tls.wrap_socket(peer.socket, server_side=True)
    peer.url = f"https://127.0.0.1:{peer.server_port}"


@contextmanager
def bot_peer():
    with Peer(("127.0.0.1", 0), Handler) as peer:
        peer.calls = Counter()
        peer.tls_versions = set()
        peer.mode = "normal"
        peer.token = f"{BOT['id']}:{secrets.token_urlsafe(27)}"
        peer.offset = peer.unknown = 0
        peer.failed = False
        peer.queue, peer.targets, peer.messages = [], [], []
        serve_tls(peer)
        thread = threading.Thread(target=peer.serve_forever)
        thread.start()
        try:
            yield peer
        finally:
            peer.shutdown()
            thread.join(2)
        check(not thread.is_alive(), "transport_shutdown")
        check(not peer.failed, "transport_handler")
        check(not peer.unknown, "transport_unknown_method")


@contextmanager
def transport(env, *, install=True):
    with bot_peer() as peer:
        name = "ha5-private"
        path = HOME / "config.yaml"
        cfg = json.loads(path.read_text())
        if install:
            package = HOME / "plugins" / name
            package.mkdir()
            (package / "plugin.yaml").write_text(
                f'name: {name}\nversion: "1.0.0"\ndescription: Check private fixture messages\n')
            (package / "__init__.py").write_text("from scripts.ha5.channel import register\n")
            cfg["plugins"]["enabled"].append(name)
        else:
            peer.queue.append(update(100))
        cfg["platforms"] = {"telegram": {"enabled": True, "gateway_restart_notification": False, "extra": {
            "base_url": peer.url, "unauthorized_dm_behavior": "ignore", "reactions": False}}}
        cfg["telegram"] = {"allow_from": [OWNER.recipient], "require_mention": False,
                           "reactions": False, "unauthorized_dm_behavior": "ignore"}
        cfg["telegram"]["allow_admin_from"] = ["no-such-admin"]
        cfg["sessions"] = {"auto_prune": False}
        cfg["streaming"] = {"enabled": False}
        path.write_text(json.dumps(cfg))
        env.update(HA5_PEER_URL=peer.url, HA5_FIXTURE_CERT=peer.certificate,
                   TELEGRAM_ALLOWED_USERS=OWNER.recipient,
                   HERMES_TELEGRAM_DISABLE_FALLBACK_IPS="true", HERMES_TELEGRAM_TEXT_BATCH_DELAY_SECONDS="0.05")
        owner_journal().directory.mkdir(mode=0o700)
        yield peer


@contextmanager
def private_gateway(env, runs, peer, *, bind=False):
    """Drive the same private terminal a local operator uses. Test data never enters the child env."""
    import pty
    import select

    master, terminal = pty.openpty()
    child = dict(env, HA5_OWNER_TTY=str(terminal))
    check(all(peer.token not in value for value in child.values()), "credential_in_environment")
    if bind:
        child["HA5_BIND"] = "1"
    peer.awaiting, peer.confirm = threading.Event(), threading.Event()
    peer.prompts = []
    stop, failed = threading.Event(), threading.Event()

    def operator():
        try:
            pending = b""
            while not stop.is_set():
                if not select.select([master], [], [], .1)[0]:
                    continue
                pending += os.read(master, 2048)
                while b"\n" in pending:
                    raw, pending = pending.split(b"\n", 1)
                    line = raw.decode().strip()
                    if line.endswith(" AUTH"):
                        answer = "AUTH"
                    elif line.startswith("Токен бота"):
                        answer = peer.token
                    elif bind and line.endswith(" BIND"):
                        answer = "BIND"
                    elif bind and line.startswith("Одноразовый код"):
                        peer.challenge = line.split()[-1]
                        continue
                    elif bind and line.endswith(" CONFIRM " + OWNER.recipient):
                        peer.prompts.append(peer.queue[-1]["update_id"])
                        peer.awaiting.set()
                        check(peer.confirm.wait(10), "owner_timeout")
                        answer = "CONFIRM " + OWNER.recipient
                    else:
                        raise ValueError("unexpected_terminal_output")
                    os.write(master, (answer + "\n").encode())
        except Exception:
            failed.set()

    worker = threading.Thread(target=operator)
    worker.start()
    try:
        with gateway(child, runs, owner_tty=terminal) as instance:
            yield instance
    finally:
        stop.set()
        peer.confirm.set()
        worker.join(2)
        os.close(master)
        os.close(terminal)
        # Also audit a failed startup or an aborted run after the child has stopped.
        # If both fail, Python preserves the original error in __context__.
        audit_files(peer)
        check(not failed.is_set() and not worker.is_alive(), "terminal_failure")
        check(not peer.calls["deletewebhook"] and not peer.calls["setmycommands"], "bot_mutation")


def audit_files(peer):
    # Include the Gateway log, all rotated logs, chat history and SQLite files.
    for directory in (HOME, owner_journal().directory):
        for path in directory.rglob("*"):
            if path.is_file() and not path.is_symlink():
                content = path.read_bytes()
                check(peer.token.encode() not in content, "token_on_disk")
                if hasattr(peer, "challenge"):
                    check(peer.challenge.encode() not in content, "code_on_disk")


def pair(env, runs, peer, model):
    def results():
        return PAIR_TRACE.read_text().splitlines() if PAIR_TRACE.exists() else []

    with private_gateway(env, runs, peer, bind=True):
        wait_for(lambda: getattr(peer, "challenge", None) and peer.calls["getupdates"])
        for index, fields in enumerate((dict(text="/start"), dict(text="wrong"),
                                        dict(text=peer.challenge, kind="group", chat=-100),
                                        dict(text=peer.challenge, forwarded=True),
                                        dict(text=peer.challenge, user=41002, chat=41002),
                                        dict(text=peer.challenge, chat=41002)), 1):
            peer.queue.append(update(index, **fields))
            wait_for(lambda: peer.awaiting.is_set() or len(results()) >= index)
            check(not peer.prompts and results()[-1] == f"{index} refused", "unexpected_prompt")
        peer.queue.append(update(7, text=peer.challenge))
        wait_for(peer.awaiting.is_set)
        check(peer.prompts == [7] and not owner_journal().path.exists() and not POLICY.exists(),
              "premature_binding")
        peer.confirm.set()
        wait_for(lambda: len(results()) >= 7 and peer.offset > 7)
        check(results()[-1] == "7 confirmed", "missing_binding")
        peer.queue.append(update(8, text=peer.challenge))
        wait_for(lambda: len(results()) >= 8 and peer.offset > 8)
        check(peer.prompts == [7] and results() == [f"{i} refused" for i in range(1, 7)]
              + ["7 confirmed", "8 refused"], "binding_replay")
    owner_journal().binding(BOT_ID, OWNER.recipient)
    check(not peer.targets and not model.posts and not POLICY.exists() and not TRACE.exists(), "binding_leak")
    peer.queue.clear()  # All eight synthetic events were acknowledged by the sole native poller.
    return dict(updates=len(results()), confirmation_prompts=peer.prompts, decisions=results(),
                confirmed=sum(r.endswith(" confirmed") for r in results()), model_calls=model.posts,
                replies=len(peer.targets), webhook_changes=peer.calls["deletewebhook"],
                terminal_echo=False, credential_on_disk=False, credential_in_env=False)


def decisions():
    trace = TRACE.read_text().splitlines() if TRACE.exists() else []
    return [entry for entry in trace if entry != "0 no_turn"]


def model_scope(body, *forbidden):
    """Check original message strings, including structured text parts and individual lines."""
    def strings(value):
        if isinstance(value, str):
            yield value
        elif type(value) in (int, float):
            yield str(value)
        elif isinstance(value, list):
            for part in value:
                yield from strings(part)
        elif isinstance(value, dict):
            for key, part in value.items():
                yield str(key)
                yield from strings(part)

    check(not body.get("tools") and not any(marker in text for text in strings(body)
                                            for marker in forbidden if marker), "telegram_scope")


def inbound(peer, model):
    wait_for(lambda: peer.calls["getupdates"])
    before = model.posts
    initial = len(peer.targets)
    digest = peer.messages[0]

    def answer(body):
        messages = body["messages"]
        last = messages[-1]["content"]
        model_scope(body, peer.token, peer.challenge, *digest.splitlines())
        if IN_FLIGHT in last:
            # Revocation between admission and the native adapter's reply.
            permit(replace(OWNER, enabled=False))
            return 200, {"content": "Этот ответ должен остаться на стенде"}
        if FOLLOW_UP in last:
            history = messages[:-1]
            check(any(row["role"] == "user" and QUESTION in row["content"] for row in history)
                  and any(row["role"] == "assistant" and REPLY in row["content"] for row in history),
                  "missing_history")
            return 200, {"content": SECOND_REPLY}
        check(QUESTION in last, "question")
        return 200, {"content": REPLY}

    model.respond = answer
    peer.push(user=41002, chat=41002)
    peer.push(chat=-100, kind="group")
    peer.push(forwarded=True)
    peer.push(chat=41002)
    peer.push(text="/status")
    wait_for(lambda: len(decisions()) == 5)
    POLICY.unlink()
    peer.push()
    wait_for(lambda: "105 skip" in decisions())
    POLICY.write_text("{}")
    peer.push()
    wait_for(lambda: "106 skip" in decisions())
    check(sorted(decisions()) == [f"{i} skip" for i in range(100, 107)]
          and len(peer.targets) == initial and model.posts == before, "denied_before_read")
    permit(OWNER)
    peer.push()
    wait_for(lambda: REPLY in peer.messages, 12)
    permit(replace(OWNER, delivery=False))
    peer.push(text=FOLLOW_UP)
    wait_for(lambda: SECOND_REPLY in peer.messages, 12)
    peer.push(text=IN_FLIGHT)
    # v1.1.2 also tries a plain-text fallback. Both must stop before the wire.
    wait_for(lambda: decisions().count("0 reply_denied") == 2, 12)
    peer.push()
    wait_for(lambda: "110 skip" in decisions())
    check(decisions()[7:] == ["107 allow", "108 allow", "109 allow",
                              "0 reply_denied", "0 reply_denied", "110 skip"]
          and model.posts == before + 3 and not model.error, "telegram_gate")
    check(peer.messages[initial:] == [REPLY, SECOND_REPLY]
          and peer.targets[initial:] == [OWNER.recipient] * 2, "telegram_reply")
    return {"received": len(peer.queue), "admitted": 3, "refused": len(peer.queue) - 3,
            "denied_model_calls": 0, "dialogue_delivered": 2, "in_flight_refused": 1,
            "reply_attempts_blocked": decisions().count("0 reply_denied"),
            "context_kept": True, "delivery_off_chat": True}


def after_restart(peer, model, prior):
    wait_for(lambda: peer.calls["getupdates"] and peer.offset >= 111)
    check(decisions() == prior, "telegram_replayed_on_restart")
    before = model.posts
    peer.push(text="Сохранился ли отзыв?")
    wait_for(lambda: "111 skip" in decisions())
    check(len(peer.targets) == 3 and model.posts == before and decisions() == prior + ["111 skip"],
          "revocation_not_retained")
    return dict(received=len(peer.queue), refused=sum(row.endswith(" skip") for row in decisions()),
                revoked_after_restart=True, unbound_sends_blocked=TRACE.read_text().count("0 no_turn"))
