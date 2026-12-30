"""Networkless native owner flow. Replacement is confined to the test process and the TLS dial."""

from datetime import datetime, timedelta
import errno
import os
from pathlib import Path
import pty
import select
import subprocess
import sys
import time
from unittest.mock import patch
from zoneinfo import ZoneInfo

from scripts.ha1_probe import check, sandbox
from . import delivery as d, telegram as tg, transport
from .journal import Journal

BOT = "67891"
CHAT = "43123"

CHILD = """
import fcntl, http.client, logging, os, socket, sys, termios
from pathlib import Path
from unittest.mock import patch
sys.path[:0] = ['/tmp/bundle', '/opt/hermes']
from scripts.ha5 import operator, owner, secure
from scripts.ha5.journal import Journal
from scripts.ha1_probe import check

check([name for _, name in socket.if_nameindex()] == ['lo'], "external interface")
original = http.client.HTTPSConnection.connect
def dial(conn):
    check(conn.host == secure.HOST and conn.port == 443, "host")
    check(conn._context.check_hostname and conn._context.get_ca_certs(), "system trust")
    conn.host, conn.port = "127.0.0.1", int(sys.argv[2])
    conn._context = secure.context(f"https://127.0.0.1:{conn.port}", Path("/tmp/peer.pem").read_text())
    original(conn)

fcntl.ioctl(0, termios.TIOCSCTTY, 0)
logging.disable(logging.CRITICAL)
with owner.operator_terminal() as console, patch.object(http.client.HTTPSConnection, 'connect', dial):
    with open(os.devnull, "r+b") as null:
        for fd in (0,1,2):
            os.dup2(null.fileno(),fd)
    try:
        operator.run(sys.argv[1],console,Journal("/tmp/owner-journal"))
    except Exception:
        sys.exit(1)
"""


def stage(peer, name, mode, *, deny=False):
    master, terminal = pty.openpty()
    env = {"HOME": "/tmp/user", "HERMES_HOME": "/tmp/ha1", "PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
    process = subprocess.Popen([sys.executable, "-IB", "-c", CHILD, mode, str(peer.server_port)],
                               stdin=terminal, stdout=terminal, stderr=terminal,
                               start_new_session=True, env=env)
    os.close(terminal)
    pending = b""
    decisions = []
    preview = []
    end = time.monotonic() + 150
    try:
        while select.select([master], [], [], max(0, end - time.monotonic()))[0]:
            try:
                chunk = os.read(master, 4096)
            except OSError as exc:
                if exc.errno != errno.EIO:
                    raise
                break
            if not chunk:
                break
            pending += chunk
            while b"\n" in pending:
                raw, pending = pending.split(b"\n", 1)
                line = raw.decode().strip()
                check(peer.token not in line, "terminal_echo")
                if "Введите ID" in line:
                    answer = BOT
                elif "имя бота" in line:
                    answer = tg.BOT_NAME
                elif line.endswith(" AUTH"):
                    answer = "AUTH"
                elif line.startswith("Токен бота"):
                    answer = peer.token
                elif " POLL " in line:
                    decisions.append("poll")
                    answer = "NO" if deny else "POLL " + BOT
                elif line.endswith(" BIND"):
                    answer = "BIND"
                elif line.startswith("Одноразовый код"):
                    peer.challenge = line.split()[-1]
                    peer.queue.append(transport.update(100, user=int(CHAT), chat=int(CHAT), text="/start"))
                    peer.queue.append(transport.update(101, user=int(CHAT), chat=int(CHAT), text=peer.challenge))
                    continue
                elif " CONFIRM " in line:
                    decisions.append("confirm")
                    answer = "CONFIRM " + CHAT
                elif "ГГГГ-ММ-ДД" in line:
                    at = datetime.now(ZoneInfo(d.ZONE)) + timedelta(seconds=88)
                    answer = at.strftime("%Y-%m-%d %H:%M")
                elif " SEND " in line:
                    decisions.append("send")
                    check(line.endswith(" SEND " + CHAT) and len(preview) == 2, "wrong_preview")
                    peer.approved_at = at.replace(second=0, microsecond=0)
                    peer.approved_text = "\n".join(preview)
                    answer = "NO" if deny else "SEND " + CHAT
                else:
                    if line.startswith("Operator Inbox ·") or len(preview) == 1:
                        preview.append(line)
                    continue
                os.write(master, (answer + "\n").encode())
        else:
            raise TimeoutError
        status = process.wait(8)
    finally:
        os.close(master)
        if process.poll() is None:
            process.kill()
            process.wait(5)
    for path in (Path("/tmp/owner"), Path("/tmp/attempts.db")):
        if path.exists():
            path.rename(path.with_name(name + "-" + path.name))
    return status, decisions


def run(lost):
    report = {"sandbox": sandbox(pids=320), "live_telegram": "NOT_RUN"}
    book = Journal("/tmp/owner-journal")
    book.directory.mkdir(mode=0o700)
    with patch.dict(transport.BOT, id=int(BOT)), transport.bot_peer() as peer:
        Path("/tmp/peer.pem").write_text(peer.certificate)
        check(stage(peer, "no-poll", "--poll", deny=True) == (1, ["poll"]), "poll_consent")
        check(not peer.calls["getupdates"] and not peer.targets and not book.path.exists(), "denied_poll")
        check(stage(peer, "bind", "--poll") == (0, ["poll", "confirm"]), "native_binding")
        revision = book.binding(BOT, CHAT)
        polls = peer.calls["getupdates"]
        check(polls >= 2 and peer.offset == 102 and not peer.targets, "one_ack")
        check(stage(peer, "no-send", "--summary", deny=True) == (1, ["send"]), "send_consent")
        check(book.binding(BOT, CHAT) == revision and not peer.targets, "denied_send")
        if lost:
            peer.mode = "lost_ack"
        check(stage(peer, "deliver", "--summary") == (int(lost), ["send"]), "native_delivery")
        check(stage(peer, "replay", "--summary") == (1, []), "restart")
        check(peer.calls["getupdates"] == polls and peer.calls["sendmessage"] == 1
              and set(peer.calls) == {"getme", "getwebhookinfo", "getupdates", "sendmessage"}
              and peer.targets == [CHAT] and peer.messages == [peer.approved_text]
              and 0 <= peer.received_at - peer.approved_at.timestamp() < 60, "wire_counts")
        with book.transaction(read=True) as db:
            check(db.execute("SELECT active FROM binding").fetchall() == [(0,)], "revocation")
            rows = db.execute("SELECT status FROM deliveries").fetchall()
            check(rows == [(d.UNKNOWN if lost else "sent",)], "receipt")
        for path in Path("/tmp").rglob("*"):
            if path.is_file() and not path.is_symlink() and "bundle" not in path.parts:
                content = path.read_bytes()
                check(peer.token.encode() not in content and peer.challenge.encode() not in content, "secret_file")
        report.update(tls=sorted(peer.tls_versions), denied_poll_requests=0, denied_sends=0, polls=polls,
                      scheduled_msk=peer.approved_at.isoformat(), exact_preview=True,
                      received_msk=datetime.fromtimestamp(peer.received_at, ZoneInfo(d.ZONE)).isoformat(),
                      approved_sends=1, retry_attempts=0, receipt=rows[0][0], binding_revoked=True)
    return report
