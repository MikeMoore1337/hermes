"""A lab plugin for the pinned Telegram adapter. No independent client or update consumer."""

from contextvars import ContextVar
from dataclasses import replace
import os
from threading import Event

from scripts.ha2.budget import Denied
from . import telegram as tg


# Scoped to the native task tree of a single inbound message. A recovered
# outbox entry, unsolicited notice or unrelated session has no reply grant.
reply_grant = ContextVar("ha5_reply_grant", default=None)


def outbound(method, fields):
    if method in {"getme", "getwebhookinfo", "deletewebhook", "setmycommands"}:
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

    class Requests(BaseRequest):
        """Keep PTB's own transport. Recheck even a delayed write or internal retry."""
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
            outbound(operation, request_data.parameters if request_data else {})
            return await self.inner.do_request(url=url, method=method, request_data=request_data, **kwargs)

    async def screen(update, context):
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
            ok = await super().connect(is_reconnect=is_reconnect)
            if ok:
                connected.set()
            return ok

        async def disconnect(self):
            connected.clear()
            await super().disconnect()

        def _register_handlers(self, app):
            app.add_handler(TypeHandler(Update, screen, block=True), group=-100)
            super()._register_handlers(app)

        async def _build_ptb_requests(self):
            request, polling = await super()._build_ptb_requests()
            return Requests(request), polling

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
        return PrivateTelegram(replace(config, token=os.environ["HA5_PEER_SECRET"]))

    tg.register(ctx)
    pilot.register(ctx, connected.is_set)
    ctx.register_platform(name="telegram", label="Telegram", adapter_factory=factory,
                          check_fn=telegram_deps_present,
                          is_connected=lambda config: bool(os.environ.get("HA5_PEER_SECRET")),
                          env_overrides=gateway_env.ENV_OVERRIDES, **gateway_env.AUTHZ)
