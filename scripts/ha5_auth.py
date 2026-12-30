"""Manual POSIX authorization check only. No polling, messages, state or runtime startup."""

import os
from pathlib import Path
import re
import signal
import sys

if __name__ == "__main__":
    if not (sys.flags.isolated and sys.flags.no_site and sys.dont_write_bytecode):
        raise SystemExit("Use python3 -IBS scripts/ha5_auth.py --demo")
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from scripts.ha2.budget import Denied
from scripts.ha5 import owner, secure, telegram as tg


def check(console, *, demo):
    if demo:
        from scripts.ha5.transport import bot_peer

        os.write(console.fd, "Имитатор на этом ПК. Используйте только вымышленный токен.\n".encode())
        token = console.token(tg.BOT_ID)
        expected = tg.BOT_ID + ":" + "x" * 32
        if token != expected:
            raise Denied("demo_only")
        with bot_peer() as peer:
            peer.token = expected
            wire = secure.Transport(peer.url, token, certificate=peer.certificate)
            secure.check_bot(wire, tg.BOT_ID, tg.BOT_NAME)
            if peer.calls != {"getme": 1, "getwebhookinfo": 1} or peer.targets:
                raise Denied("invalid_ceremony")
        return

    bot, username, wire = identify(console)
    secure.check_bot(wire, bot, username)


def identify(console):
    if any(key.upper().startswith(("TELEGRAM_", "HA5_")) or key.upper().endswith("_PROXY")
           or key.upper() in {"SSLKEYLOGFILE", "SSL_CERT_FILE", "SSL_CERT_DIR"} for key in os.environ):
        raise Denied("ambient_config")
    bot = console.ask("Telegram. Введите ID отдельного тестового бота")
    username = console.ask("Введите имя бота без @")
    if (not re.fullmatch("[1-9][0-9]{0,18}", bot) or bot == tg.BOT_ID
            or not re.fullmatch("[a-zA-Z][a-zA-Z0-9_]{1,28}[bB][oO][tT]", username)):
        raise Denied("invalid_identity")
    os.write(console.fd, f"Только проверка @{username} на api.telegram.org. Без чтения сообщений.\n".encode())
    token = console.token(bot)
    return bot, username, secure.Transport(secure.OFFICIAL, token)


def interrupt(*_):
    raise KeyboardInterrupt


def main(args):
    if args not in (["--demo"], ["--authorize"]) or os.name != "posix":
        return 2
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        for sig in (signal.SIGTERM, signal.SIGHUP, signal.SIGTSTP):
            signal.signal(sig, interrupt)
        with owner.operator_terminal() as console:
            try:
                check(console, demo=args == ["--demo"])
            except (Exception, KeyboardInterrupt):
                os.write(console.fd, "Проверка остановлена. Доступ не предоставлен.\n".encode())
                return 1
            os.write(console.fd, "Бот совпал. Вебхук и очередь пусты. Опрос не запущен.\n".encode())
        return 0
    except (Exception, KeyboardInterrupt):
        return 2


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
