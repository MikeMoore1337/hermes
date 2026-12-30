"""A lab plugin for the pinned Telegram adapter. No independent client or update consumer."""

import asyncio
from contextvars import ContextVar
from dataclasses import replace
import os
from threading import Event

from scripts.ha2.budget import Denied
from . import owner, secure, telegram as tg


# Scoped to the native task tree of a single inbound message. A recovered
# outbox entry, unsolicited notice or unrelated session has no reply grant.
reply_grant = ContextVar("ha5_reply_grant", default=None)


def outbound(method, fields):
    if method in {"getme", "getwebhookinfo"}:
        return
    if method not in {"sendmessage", "sendchataction"}:
        raise Denied("unexpected_method")
    grant = tg.current()
    grant.check(str(fields["chat_id"]))
    if grant != reply_grant.get():
        raise Denied("no_current_turn")
    if method == "sendmessage" and not 0 < len(fields["text"].encode("utf-16-le")) <= 2 * 4096:
        raise Denied("outbound_size")


def register(ctx):
    from gateway.platforms.base import SendResult
    from plugins.platforms.telegram import gateway_env
    from plugins.platforms.telegram.adapter import TelegramAdapter, telegram_deps_present
    from telegram import Update
    from telegram.ext import ApplicationHandlerStop, TypeHandler
    from telegram.request import BaseRequest
    from . import pilot

    connected = Event()
    peer = {}
    pairing = None
    checked = Event()

    class Requests(BaseRequest):
        """Check each operation AT the PTB transport boundary, including retries."""
        def __init__(self, request):
            self.inner = request

        @property
        def read_timeout(self):
            return self.inner.read_timeout

        async def initialize(self):
            await self.inner.initialize()

        async def shutdown(self):
            await self.inner.shutdown()

        async def do_request(self, url, method, request_data=None, **kwargs):
            operation = url.rsplit("/", 1)[-1].lower()
            fields = request_data.parameters if request_data else {}
            if operation == "deletewebhook":
                # PTB requires this idempotent step at polling startup. Satisfy it locally
                # only after observing an empty webhook. Never drop or mutate the queue.
                if not checked.is_set() or fields.get("drop_pending_updates"):
                    raise Denied("unexpected_webhook")
                return 200, b'{"ok":true,"result":true}'
            if operation == "getupdates":
                if not checked.is_set() or fields.get("offset", 0) < 0:
                    raise Denied("unchecked_poll")
            else:
                outbound(operation, fields)
            return await self.inner.do_request(url=url, method=method, request_data=request_data, **kwargs)

    async def screen(update, context):
        if pairing is not None:
            # Pairing-only Gateway. Even a successful code never reaches a command,
            # history, reply, model or the ordinary dispatch hooks.
            try:
                recipient = await asyncio.to_thread(pairing.accept, update.message)
                tg.owner_journal().bind(tg.BOT_ID, recipient)
                decision = "confirmed"
            except Denied:
                decision = "refused"
            except Exception:
                decision = "failed"
            try:
                # Synthetic update number only. Never log the user, chat, input or exception.
                with tg.PAIR_TRACE.open("a") as out:
                    print(int(update.update_id), decision, file=out)
            finally:
                raise ApplicationHandlerStop from None
        try:
            tg.private_text(update.message, tg.current())
        except Exception:
            try:
                tg.record(update.update_id, "skip")
            finally:
                raise ApplicationHandlerStop from None

    class PrivateTelegram(TelegramAdapter):
        async def connect(self, *, is_reconnect=False):
            connected.clear()
            checked.clear()
            ok = await super().connect(is_reconnect=is_reconnect)
            if ok:
                connected.set()
            return ok

        async def disconnect(self):
            connected.clear()
            await super().disconnect()

        async def _start_polling_mode(self, *, is_reconnect):
            owner.preflight(self._bot.bot, await self._bot.get_webhook_info(), tg.BOT_ID, tg.BOT_NAME)
            if pairing is not None:
                await asyncio.to_thread(pairing.begin)
            else:
                tg.owner_journal().binding(tg.BOT_ID, tg.OWNER.recipient)
            checked.set()
            await super()._start_polling_mode(is_reconnect=is_reconnect)

        def _start_post_connect_housekeeping(self):
            # Neither menu registration nor unsolicited startup notices are authorized.
            pass

        def _register_handlers(self, app):
            app.add_handler(TypeHandler(Update, screen, block=True), group=-100)
            super()._register_handlers(app)

        async def _build_ptb_requests(self):
            args = (peer["url"], peer["token"], peer["certificate"])
            request = secure.fixture_requests(*args, secure.FIXTURE - {"getUpdates"}, guard=outbound)
            polling = secure.fixture_requests(*args, {"getUpdates"})
            # v1.1.2 marks the Gateway ready only on observed, successful getUpdates.
            return Requests(request), Requests(self._instrument_polling_request(polling))

        async def handle_message(self, event):
            # The runner can ignore a broken pre_gateway_dispatch hook. Require an
            # explicit decision here, before the event reaches the runner at all.
            try:
                grant = tg.current()
                tg.authorize(event, grant)
                if event.is_command():
                    raise Denied("command")
            except Exception:
                tg.record(event.raw_message.message_id, "skip")
                return
            token = reply_grant.set(grant)
            try:
                await super().handle_message(event)
            finally:
                reply_grant.reset(token)

        async def send(self, chat_id, content, reply_to=None, metadata=None):
            try:
                outbound("sendmessage", {"chat_id": chat_id, "text": content})
            except Exception:
                tg.record(0, "reply_denied" if reply_grant.get() else "no_turn")
                return SendResult(success=False, retryable=False, error="telegram_denied")
            return await super().send(chat_id, content, reply_to, metadata)

    def factory(config):
        # The default adapter never receives the peer credential, even if this plugin fails to load.
        if tg.local_url(config.extra.get("base_url")) != os.environ["HA5_PEER_URL"]:
            raise Denied("peer_changed")
        nonlocal pairing
        if config.token or os.environ.get("TELEGRAM_BOT_TOKEN") or os.environ.get("TELEGRAM_WEBHOOK_URL"):
            raise Denied("ambient_credentials")
        console = owner.Console(int(os.environ["HA5_OWNER_TTY"]))
        if os.environ.get("HA5_BIND") == "1":
            if "HA5_PILOT" in os.environ or tg.owner_journal().path.exists():
                raise Denied("existing_binding")
            pairing = owner.Pairing(console, tg.BOT_ID, expected=tg.OWNER.recipient)
        else:
            tg.owner_journal().binding(tg.BOT_ID, tg.OWNER.recipient)
        peer.update(url=config.extra["base_url"], token=console.token(tg.BOT_ID),
                    certificate=os.environ["HA5_FIXTURE_CERT"])
        return PrivateTelegram(replace(config, token=peer["token"]))

    tg.register(ctx)
    pilot.register(ctx, connected.is_set, peer)
    ctx.register_platform(name="telegram", label="Telegram", adapter_factory=factory,
                          check_fn=telegram_deps_present,
                          is_connected=lambda config: bool(os.environ.get("HA5_OWNER_TTY")),
                          env_overrides=gateway_env.ENV_OVERRIDES, **gateway_env.AUTHZ)
