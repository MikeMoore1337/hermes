"""In-memory Bot API peer. The only poller is the unmodified Telegram Gateway adapter."""

from collections import Counter
from contextlib import contextmanager
from dataclasses import asdict, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import secrets
import threading
import time
from urllib.parse import parse_qs

from scripts.ha1_probe import check
from scripts.ha2.probe import HOME
from .clients import wait_for
from .telegram import Grant, POLICY, TRACE, QUESTION, REPLY

BOT = dict(id=67890, is_bot=True, first_name="Lab", username="ha5_lab_bot")
OWNER = Grant("41001")


def permit(grant):
    stage = POLICY.with_suffix(".new")
    stage.write_text(json.dumps(asdict(grant)))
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
    def log_message(self, *_):
        pass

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
            if peer.mode == "lost_ack":
                self.close_connection = True
                return
            result = {"message_id": len(peer.messages), "date": int(time.time()), "from": BOT,
                      "chat": dict(id=int(fields["chat_id"]), type="private"), "text": fields["text"]}
        elif method == "getwebhookinfo":
            result = {"url": "", "has_custom_certificate": False, "pending_update_count": 0}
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


@contextmanager
def transport(env):
    with Peer(("127.0.0.1", 0), Handler) as peer:
        peer.calls = Counter()
        peer.mode = "normal"
        peer.token = f"{BOT['id']}:{secrets.token_urlsafe(27)}"
        peer.offset = peer.unknown = 0
        peer.failed = False
        peer.queue, peer.targets, peer.messages = [], [], []
        peer.url = f"http://127.0.0.1:{peer.server_port}"
        name = "ha5-private"
        package = HOME / "plugins" / name
        package.mkdir()
        (package / "plugin.yaml").write_text(
            f'name: {name}\nversion: "1.0.0"\ndescription: Check private fixture messages\n')
        (package / "__init__.py").write_text("from scripts.ha5.telegram import register\n")
        path = HOME / "config.yaml"
        cfg = json.loads(path.read_text())
        cfg["plugins"]["enabled"].append(name)
        cfg["platforms"] = {"telegram": {"enabled": True, "extra": {
            "base_url": peer.url, "unauthorized_dm_behavior": "ignore", "reactions": False}}}
        cfg["telegram"] = {"allow_from": [OWNER.recipient], "require_mention": False,
                           "reactions": False, "unauthorized_dm_behavior": "ignore"}
        cfg["telegram"]["allow_admin_from"] = ["no-such-admin"]
        cfg["sessions"] = {"auto_prune": False}
        cfg["streaming"] = {"enabled": False}
        path.write_text(json.dumps(cfg))
        env.update(TELEGRAM_BOT_TOKEN=peer.token, TELEGRAM_ALLOWED_USERS=OWNER.recipient,
                   HERMES_TELEGRAM_DISABLE_FALLBACK_IPS="true", HERMES_TELEGRAM_TEXT_BATCH_DELAY_SECONDS="0.05")
        permit(OWNER)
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


def inbound(peer, model):
    wait_for(lambda: peer.calls["getupdates"] and (HOME / "ha5-ready").exists())
    before = model.posts

    def answer(body):
        check(not body.get("tools") and QUESTION in body["messages"][-1]["content"], "telegram_scope")
        return 200, {"content": REPLY}
    model.respond = answer
    peer.push(user=41002, chat=41002)
    peer.push(chat=-100, kind="group")
    peer.push(forwarded=True)
    peer.push(chat=41002)
    peer.push(text="/status")
    # The adapter filters the unknown sender before the hook. Check each subsequent fixture.
    def decisions():
        return TRACE.read_text().splitlines() if TRACE.exists() else []

    wait_for(lambda: len(decisions()) >= 4)
    denied = decisions()
    check(sorted(denied) == ["101 skip", "102 skip", "103 skip", "104 skip"]
          and not peer.targets and model.posts == before, "denied_before_read")
    peer.push()
    wait_for(lambda: REPLY in peer.messages, 10)
    permit(replace(OWNER, enabled=False))
    peer.push()
    wait_for(lambda: "106 skip" in decisions())
    trace = decisions()
    check(trace == denied + ["105 allow", "106 skip"] and model.posts == before + 1 and not model.error,
          "telegram_gate")
    check(peer.messages == [REPLY] and peer.targets == [OWNER.recipient], "telegram_reply")
    return {"received": len(peer.queue), "admitted": 1, "refused": len(peer.queue)-1,
            "hook_refused": len(trace)-1, "denied_model_calls": 0, "dialogue_delivered": len(peer.messages)}
