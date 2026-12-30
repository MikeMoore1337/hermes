"""Short-lived owner permissions for one private binding or one exact summary."""

import asyncio
from datetime import timezone
import json
import os
from threading import Event, Lock
import time
from zoneinfo import ZoneInfo

from scripts.ha2.budget import Denied
from . import delivery as d, owner, secure, telegram as tg


def require(condition):
    if not condition:
        raise Denied("not_authorized")


class Permission:
    def __init__(self, console, wire, username, journal):
        self.console, self.wire, self.username, self.journal = console, wire, username, journal
        self.bot = wire.bot
        self.stopped = Event()
        # The SDK sees only a stable non-secret label. The credential never enters PTB.
        self.label = self.bot + ":ha5-owner-check"

    def close(self):
        self.stopped.set()

    def check(self):
        require(not self.stopped.is_set())

    async def exchange(self, method, fields):
        self.check()
        if method in secure.CHECKS:
            require(not fields)
            return await asyncio.to_thread(self.wire.post, method)
        require(method == self.method)
        return await self.execute(fields)


class Poll(Permission):
    """The native updater may read one candidate, then acknowledge only its confirmed ID."""

    method = "getUpdates"

    def __init__(self, *args):
        super().__init__(*args)
        self.pairing = None
        self.start = self.candidate = self.recipient = None
        self.confirmed = asyncio.Event()
        self.finished = asyncio.Event()
        self.bound = False
        self.offset = 0

    def close(self):
        super().close()
        self.confirmed.set()
        self.finished.set()

    def begin(self):
        self.check()
        require(self.pairing is None and not self.journal.path.exists())
        secure.check_bot(self.wire, self.bot, self.username)
        require(self.console.ask(f"Один опрос для привязки на 120 с. Введите POLL {self.bot}")
                == "POLL " + self.bot)
        pairing = owner.Pairing(self.console, self.bot)
        pairing.begin()
        self.pairing = pairing

    def guard(self):
        self.check()
        require(self.pairing is not None and time.monotonic() < self.pairing.expires
                and not self.journal.path.exists())

    def request(self):
        self.guard()
        offset = self.offset

        def recheck():
            self.guard()
            if offset:
                require(self.recipient and self.candidate and offset == self.candidate + 1)
            else:
                require(self.candidate is None)

        # Ignore all SDK-supplied options. No negative offset, queue reset or filter change.
        recheck()
        return {"limit": 2, "timeout": 0 if offset else 2, "offset": offset}, recheck

    def private(self, row):
        require(set(row) == {"update_id", "message"} and type(row["update_id"]) is int
                and 0 < row["update_id"] < 2**31 - 1)
        message = row["message"]
        allowed = {"message_id", "date", "from", "chat", "text"}
        if message["text"] == "/start":
            allowed.add("entities")
        require(set(message) <= allowed and type(message["date"]) is int
                and self.pairing.started <= message["date"] <= time.time()
                and message["chat"]["type"] == "private" and message["from"]["is_bot"] is False
                and type(message["from"]["id"]) is int and type(message["chat"]["id"]) is int
                and message["from"]["id"] == message["chat"]["id"] > 0)
        return row["update_id"], message["chat"]["id"]

    async def accept(self, update):
        try:
            self.guard()
            require(update.update_id == self.candidate and not self.recipient)
            self.recipient = await asyncio.to_thread(self.pairing.accept, update.message)
            self.confirmed.set()
        except Exception:
            self.close()

    async def execute(self, fields):
        self.guard()
        if self.candidate is not None:
            await asyncio.wait_for(self.confirmed.wait(), self.pairing.expires - time.monotonic())
            self.guard()
            require(self.recipient and str(fields.get("offset")) == str(self.candidate + 1))
            self.offset = self.candidate + 1
        else:
            require(str(fields.get("offset", 0)) == "0")
        raw = await asyncio.to_thread(self.wire.post, self.method, permit=self)
        self.guard()
        rows = json.loads(raw)["result"]
        require(type(rows) is list and len(rows) <= 2)
        if self.offset:
            require(not rows)
            self.journal.bind(self.bot, self.recipient)
            self.bound = True
            self.close()
        elif rows:
            first = self.private(rows[0])
            if rows[0]["message"]["text"] == "/start":
                # Leave Start unacknowledged until the same user proves the code.
                require(self.start in (None, first))
                self.start = first
                if len(rows) == 1:
                    await asyncio.sleep(1)
                    return b'{"ok":true,"result":[]}'
                second = self.private(rows[1])
                require(first[0] < second[0] and first[1] == second[1])
            else:
                require(len(rows) == 1 and not self.start)
            require(rows[-1]["message"]["text"] == self.pairing.code)
            self.candidate = rows[-1]["update_id"]
            return json.dumps({"ok": True, "result": rows[-1:]}).encode()
        return raw


class Summary(Permission):
    """One local preview, one binding revision, one Moscow minute, at most one POST."""

    method = "sendMessage"

    def __init__(self, *args):
        super().__init__(*args)
        self.approval = self.preview = self.recheck = None
        self.lock = Lock()
        self.spent = False

    def begin(self, at):
        from .cron import summary

        self.check()
        require(self.approval is None and at.tzinfo == ZoneInfo(d.ZONE))
        slot = d.instant(at.isoformat())
        require(time.time() < slot <= time.time() + 180)
        recipient, revision = self.journal.active(self.bot)
        with self.journal.transaction(read=True) as db:
            require(not db.execute("SELECT 1 FROM sqlite_schema WHERE name IN ('destination','deliveries')").fetchone())
        secure.check_bot(self.wire, self.bot, self.username)
        # HA-4 observations and the native scheduled_instant are UTC.
        text = summary(at.astimezone(timezone.utc))
        require(len(text.splitlines()) == 2 and len(text.encode("utf-16-le")) <= 8192
                and all(c == "\n" or c.isprintable() for c in text))
        os.write(self.console.fd, (f"Бот @{self.username}. Личный чат {recipient}. "
                                   f"Один раз {at:%d.%m.%Y %H:%M} МСК.\n{text}\n").encode())
        require(self.console.ask(f"Для отправки этих строк введите SEND {recipient}") == "SEND " + recipient)
        require(time.time() < slot and self.journal.binding(self.bot, recipient) == revision)
        self.preview = text
        self.approval = d.Approval("", recipient, at.isoformat(), revision)

    def access(self):
        self.check()
        permit = self.approval
        require(permit and self.journal.binding(self.bot, permit.recipient) == permit.binding)
        return tg.Grant(permit.recipient, revision=permit.binding, binding=permit.binding)

    def guard(self):
        self.access()
        require(self.approval.job and 0 <= time.time() - d.instant(self.approval.occurrence) < 60)

    def request(self):
        self.guard()
        permit = self.approval

        def claim():
            with self.lock:
                require(not self.spent and self.recheck and self.approval == permit)
                self.recheck()
                self.guard()
                with self.journal.transaction(read=True) as db:
                    require(db.execute("SELECT * FROM destination").fetchall() == [
                        (permit.job, permit.recipient, permit.occurrence, permit.binding)])
                    require(db.execute("SELECT slot,status,message_id FROM deliveries").fetchall() == [
                        (d.instant(permit.occurrence), d.UNKNOWN, None)])
                self.guard()
                self.spent = True

        # No model or SDK-controlled routing, formatting, files, replies or link previews.
        return {"chat_id": permit.recipient, "text": self.preview,
                "link_preview_options": '{"is_disabled":true}'}, claim

    async def execute(self, fields):
        self.guard()
        require(str(fields["chat_id"]) == self.approval.recipient and fields["text"] == self.preview)
        raw = await asyncio.to_thread(self.wire.post, self.method, permit=self)
        receipt = json.loads(raw)["result"]
        require(type(receipt["message_id"]) is int and receipt["message_id"] > 0
                and receipt["chat"]["type"] == "private" and type(receipt["chat"]["id"]) is int
                and str(receipt["chat"]["id"]) == self.approval.recipient
                and receipt["text"] == self.preview)
        return raw

    async def send(self, target, text, recheck):
        from plugins.platforms.telegram.standalone import _send_telegram_message_with_retry
        from telegram import Bot

        self.guard()
        require(target == self.approval.recipient and text == self.preview and not self.recheck)
        self.recheck = recheck
        async with Bot(self.label, request=requests(self), get_updates_request=requests(self, polling=True)) as bot:
            owner.preflight(bot.bot, await bot.get_webhook_info(), self.bot, self.username)
            return await _send_telegram_message_with_retry(
                bot, attempts=1, chat_id=int(target), text=text, disable_web_page_preview=True)


def requests(permit, *, polling=False):
    """PTB transport for the native adapter. No fallback to a global/default client."""
    from telegram.error import NetworkError
    from telegram.request import BaseRequest

    class Request(BaseRequest):
        @property
        def read_timeout(self):
            return 10

        async def initialize(self):
            pass

        async def shutdown(self):
            pass

        async def do_request(self, url, method, request_data=None, **kwargs):
            try:
                operation = url.rsplit("/", 1)[-1]
                require(method == "POST" and url == f"{secure.OFFICIAL}/bot{permit.label}/{operation}"
                        and polling == (operation == "getUpdates")
                        and not (request_data and request_data.contains_files))
                fields = dict(request_data.json_parameters) if request_data else {}
                if operation == "deleteWebhook" and isinstance(permit, Poll):
                    # PTB's bootstrap step is local. Never clear a webhook or queued updates.
                    permit.guard()
                    require(fields.get("drop_pending_updates", "false") == "false")
                    return 200, b'{"ok":true,"result":true}'
                if polling and isinstance(permit, Poll) and permit.stopped.is_set():
                    return 200, b'{"ok":true,"result":[]}'
                return 200, await permit.exchange(operation, fields)
            except asyncio.CancelledError:
                permit.close()
                raise
            except Exception:
                permit.close()
            raise NetworkError("owner_check_failed")

    return Request()
