"""Foreground pilot using the pinned Gateway adapter and built-in cron provider only."""

import asyncio
from contextlib import contextmanager
from dataclasses import replace
from datetime import datetime
import os
import time
from zoneinfo import ZoneInfo

from scripts import ha5_auth
from scripts.ha1_probe import profile
from scripts.ha2 import probe
from scripts.ha2.budget import MODEL
from scripts.ha2.peer import account
from . import approved, cron, delivery as d, pilot, transport
from .approved import Poll, Summary, require


@contextmanager
def exclusive(journal):
    """One foreground operation per dedicated persistent store. No persistent lock file."""
    import fcntl

    journal._check()
    fd = os.open(journal.directory, os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        os.close(fd)


async def bind(permit):
    from gateway.config import PlatformConfig
    from plugins.platforms.telegram.adapter import TelegramAdapter
    from telegram import Update
    from telegram.ext import TypeHandler

    class BindingAdapter(TelegramAdapter):
        async def _build_ptb_requests(self):
            poll = approved.requests(permit, polling=True)
            return approved.requests(permit), self._instrument_polling_request(poll)

        def _wire_plugin_handlers(self, native=None):
            pass

        def _register_handlers(self, app):
            async def accept(update, context):
                await permit.accept(update)

            app.add_handler(TypeHandler(Update, accept))

        def _start_post_connect_housekeeping(self):
            pass

        async def _start_webhook_mode(self, **kwargs):
            require(False)

        async def _start_polling_mode(self, *, is_reconnect):
            require(not is_reconnect)
            from .owner import preflight
            preflight(self._bot.bot, await self._bot.get_webhook_info(), permit.bot, permit.username)
            # Reveal the code only after the final empty-queue check.
            permit.begin()
            await super()._start_polling_mode(is_reconnect=False)

    adapter = BindingAdapter(PlatformConfig(enabled=True, token=permit.label, typing_indicator=False))
    try:
        require(await adapter.connect())
        await asyncio.wait_for(permit.finished.wait(), permit.pairing.expires - time.monotonic())
        require(permit.bound)
    finally:
        permit.close()
        await adapter.disconnect()


async def schedule(permit, model):
    """No daemon, saved consent or automatic recovery in a later process."""
    slot = d.instant(permit.approval.occurrence)
    require(slot > time.time() and model.grant.limit(slot + 59) >= 1)

    from cron import jobs
    from gateway.run import start_gateway
    from gateway.session_cron import owner_for_home
    from hermes_cli.plugins import PluginContext, PluginManifest, get_plugin_manager

    require(not jobs.list_jobs(include_disabled=True))
    job = jobs.create_job(d.PROMPT, permit.approval.expression, name=d.NAME, timezone=d.ZONE, repeat=1,
                          deliver="local", model=MODEL, provider="workers-ai", enabled_toolsets=[],
                          catch_up=False, jitter_seconds=0)
    ident = job["id"]
    permit.approval = replace(permit.approval, job=ident)
    gateway = asyncio.create_task(start_gateway(verbosity=None))
    runner = None

    def ready():
        permit.guard()
        return not gateway.done() and not runner._draining

    try:
        require(d.instant(job["next_run_at"]) == slot and time.time() < slot)
        d.validate(job, permit.approval, permit.access())
        d.provision(permit.journal, permit.approval)
        # A standalone ticker submits agent work to a different process. Install both
        # hooks on the Gateway that actually owns the profile, without exporting a secret.
        async with asyncio.timeout(35):
            while not (bound := owner_for_home(probe.HOME)):
                require(not gateway.done())
                await asyncio.sleep(.1)
        runner = bound[0].runner
        require(bound[1] is asyncio.get_running_loop())
        ctx = PluginContext(PluginManifest(name="ha5-owner-pilot"), get_plugin_manager())
        pilot.install(ctx, ready, permit.approval, model.grant, permit.journal, permit.approval.binding,
                      permit.access, permit.send, preview=permit.preview)
        os.write(permit.console.fd, "Ожидаем один запуск. Для отмены нажмите Ctrl+C.\n".encode())
        while time.time() < slot + 60:
            require(not gateway.done())
            state = await asyncio.to_thread(jobs.get_job, ident)
            if not state or not state["enabled"] or state.get("state") in {"completed", "paused", "failed"}:
                break
            await asyncio.sleep(.25)
        with permit.journal.transaction(read=True) as db:
            require(db.execute("SELECT slot,status FROM deliveries").fetchall() == [(slot, "sent")])
    finally:
        permit.close()
        try:
            if runner is None:
                gateway.cancel()
                await asyncio.wait_for(asyncio.gather(gateway, return_exceptions=True), 25)
            else:
                if not gateway.done():
                    await asyncio.wait_for(runner.stop(), 20)
                await asyncio.wait_for(gateway, 25)
        finally:
            jobs.remove_job(ident)


def run(mode, console, journal):
    with exclusive(journal):
        if mode == "--revoke":
            bot = console.ask("ID тестового бота для отзыва")
            recipient, binding = journal.active(bot)
            require(console.ask(f"Личный чат {recipient}. Введите REVOKE {bot}") == "REVOKE " + bot)
            journal.revoke(binding)
            return
        require(mode in ("--poll", "--summary"))
        if mode == "--poll":
            require(not journal.path.exists())
        else:
            require(journal.path.is_file())
        _, username, wire = ha5_auth.identify(console)
        permit = (Poll if mode == "--poll" else Summary)(console, wire, username, journal)
        try:
            if mode == "--poll":
                env = profile(probe.HOME.name, "http://127.0.0.1:1")
                os.environ.clear()
                os.environ.update(env, HERMES_TELEGRAM_DISABLE_FALLBACK_IPS="true")
                os.chdir(probe.HOME)
                asyncio.run(bind(permit))
                return
            with account(limit=1) as model:
                probe.configure(model.url)
                os.environ["HERMES_TELEGRAM_DISABLE_FALLBACK_IPS"] = "true"
                cron.diag.LAB.mkdir(mode=0o700)
                at = datetime.strptime(console.ask("Минута в следующие 3 минуты МСК, ГГГГ-ММ-ДД ЧЧ:ММ"),
                                       "%Y-%m-%d %H:%M").replace(tzinfo=ZoneInfo(d.ZONE))
                permit.begin(at)
                model.source = "schedule"

                def respond(body):
                    transport.model_scope(body, wire._token, permit.approval.recipient)
                    require(f"<inbox>{permit.preview}</inbox>" in body["messages"][-1]["content"])
                    return 200, {"content": permit.preview}

                model.respond = respond
                asyncio.run(schedule(permit, model))
        finally:
            permit.close()
            # Consume a confirmed SEND even if startup fails before cron creates a job.
            if isinstance(permit, Summary) and permit.approval is not None:
                journal.revoke(permit.approval.binding)
