"""Local owner ceremony. No network, stored secrets, stdin fallback or agent tools."""

from contextlib import contextmanager
import os
import re
import secrets
import select
import time

from scripts.ha2.budget import Denied
from . import telegram as tg

LIFETIME = 120


def token_bot(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,18}:[a-zA-Z0-9_-]{32,64}", value):
        raise Denied("invalid_credential")
    return value.partition(":")[0]


@contextmanager
def operator_terminal():
    """Reopen only a foreground controlling terminal. Never prompt on a pipe or log."""
    if os.name != "posix" or not all(os.isatty(fd) for fd in (0, 1, 2)):
        raise Denied("private_terminal_required")
    path = os.ttyname(0)
    fd = os.open(path, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NOCTTY)
    try:
        identity = os.fstat(fd)
        if (os.tcgetpgrp(fd) != os.getpgrp()
                or not all(os.path.samestat(identity, os.fstat(i)) for i in (0, 1, 2))):
            raise Denied("private_terminal_required")
        yield Console(fd)
    finally:
        os.close(fd)


class Console:
    """An explicitly handed-off POSIX terminal. Never use Gateway stdout or a log."""

    def __init__(self, fd):
        if (os.name != "posix" or fd < 3 or not os.isatty(fd)
                or os.fstat(fd).st_uid != os.geteuid() or os.fstat(fd).st_mode & 0o044):
            raise Denied("private_terminal_required")
        os.set_inheritable(fd, False)
        self.fd = fd

    def ask(self, prompt, timeout=60):
        import termios

        if timeout <= 0:
            raise Denied("expired")
        if (os.fstat(self.fd).st_uid != os.geteuid() or os.fstat(self.fd).st_mode & 0o044
                or os.get_inheritable(self.fd)):
            raise Denied("private_terminal_required")
        saved = termios.tcgetattr(self.fd)
        private = saved.copy()
        private[3] = (saved[3] | termios.ICANON) & ~(termios.ECHO | termios.ECHONL)
        try:
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, private)
            if termios.tcgetattr(self.fd)[3] & (termios.ECHO | termios.ECHONL):
                raise Denied("terminal_echo")
            os.write(self.fd, (prompt + "\n").encode())
            if not select.select([self.fd], [], [], timeout)[0]:
                raise Denied("expired")
            line = os.read(self.fd, 160)
            if not line.endswith(b"\n") or not line.isascii():
                raise Denied("invalid_input")
            return line[:-1].decode("ascii")
        finally:
            termios.tcsetattr(self.fd, termios.TCSAFLUSH, saved)

    def token(self, bot):
        if self.ask(f"Бот {bot}. Для проверки введите AUTH") != "AUTH":
            raise Denied("authorization_declined")
        value = self.ask("Токен бота (ввод скрыт)")
        if token_bot(value) != bot:
            raise Denied("invalid_credential")
        return value


def verify_bot(identity, bot, username):
    if (getattr(identity, "is_bot", None) is not True or type(getattr(identity, "id", None)) is not int
            or str(identity.id) != bot or getattr(identity, "username", None) != username):
        raise Denied("bot_state")


def verify_queue(info):
    if (getattr(info, "url", None) != "" or type(getattr(info, "pending_update_count", None)) is not int
            or info.pending_update_count != 0):
        raise Denied("bot_state")


def preflight(identity, info, bot, username):
    verify_bot(identity, bot, username)
    verify_queue(info)


class Pairing:
    """Only the native adapter receives updates. The local operator decides who to bind."""

    def __init__(self, console, bot, *, expected=None):
        self.console, self.bot, self.expected = console, bot, expected
        self.code = None

    def begin(self):
        if self.console.ask(f"Бот {self.bot}. Для привязки одного личного чата введите BIND") != "BIND":
            raise Denied("binding_declined")
        self.code = tg.CODE_PREFIX + secrets.token_urlsafe(24)
        self.started = int(time.time())
        self.expires = time.monotonic() + LIFETIME
        os.write(self.console.fd, f"Одноразовый код на {LIFETIME} с: {self.code}\n".encode())

    def accept(self, message):
        if not self.code or time.monotonic() >= self.expires:
            raise Denied("expired")
        recipient = str(message.from_user.id)
        grant = tg.Grant(recipient, delivery=False)
        tg.direct_text(message, grant)
        if self.expected is not None and recipient != self.expected:
            raise Denied("unexpected_recipient")
        if (not self.started <= message.date.timestamp() <= time.time()
                or not message.text.isascii() or not secrets.compare_digest(message.text, self.code)):
            raise Denied("invalid_challenge")
        # No second chance with this code, even on cancellation, timeout or failed persistence.
        self.code = None
        answer = self.console.ask(
            f"Бот {self.bot}, пользователь и личный чат {recipient}. Подтвердите: CONFIRM {recipient}",
            self.expires - time.monotonic())
        if answer != f"CONFIRM {recipient}" or time.monotonic() >= self.expires:
            raise Denied("binding_declined")
        return recipient
