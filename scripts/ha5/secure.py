"""HTTPS boundary for the simulator, owner preflight and scoped native requests."""

import asyncio
import http.client
import json
from pathlib import Path
import ssl
import stat
from threading import Event
from types import SimpleNamespace
from urllib.parse import urlencode

from scripts.ha2.budget import Denied
from . import owner, telegram as tg

HOST = "api.telegram.org"
OFFICIAL = f"https://{HOST}"
CHECKS = frozenset({"getMe", "getWebhookInfo"})
SEND = frozenset({"sendMessage", "sendChatAction"})
FIXTURE = CHECKS | SEND | {"getUpdates"}
LIMIT = 512 * 1024


def unique_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise Denied("ambiguous_response")
    return fields


def context(origin, certificate):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if origin == OFFICIAL:
        # Never load the simulator certificate, proxy, environment CA or TLS key log.
        if certificate is not None:
            raise Denied("invalid_trust")
        # Both the pinned Linux image and WSL Ubuntu ship the Debian system bundle.
        # Python's compiled OpenSSL path need not exist in the image.
        bundle = Path("/etc/ssl/certs/ca-certificates.crt")
        info = bundle.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise Denied("invalid_trust")
        ctx.load_verify_locations(cafile=bundle)
    else:
        tg.local_url(origin)
        if not certificate:
            raise Denied("missing_fixture_certificate")
        ctx.load_verify_locations(cadata=certificate)
    return ctx


class Transport:
    """One direct POST. No redirects, retries, proxy discovery or fallback addresses."""

    def __init__(self, origin, token, *, certificate=None):
        bot = owner.token_bot(token)
        self._official = origin == OFFICIAL
        self._context = context(origin, certificate)
        if (self._official and bot == tg.BOT_ID) or (not self._official and bot != tg.BOT_ID):
            raise Denied("credential_scope")
        self._host, self._port = ((HOST, 443) if self._official
                                  else ("127.0.0.1", int(origin.rsplit(":", 1)[1])))
        self._token = token
        self.bot = bot

    def post(self, operation, body=b"", *, before_send=None, permit=None):
        if permit is not None:
            from .approved import Poll, Summary

            expected = {Poll: "getUpdates", Summary: "sendMessage"}.get(type(permit))
            if (not self._official or not expected or operation != expected or permit.wire is not self
                    or body or before_send is not None):
                raise Denied("invalid_permit")
            fields, before_send = permit.request()
            body = urlencode(fields).encode()
        elif (operation not in (CHECKS if self._official else FIXTURE)
                or self._official and body or not isinstance(body, bytes) or len(body) > LIMIT):
            raise Denied("unexpected_method")
        if operation in SEND and not callable(before_send):
            raise Denied("missing_guard")
        # No URL, exception chain, server error text or response data on failures.
        try:
            return self._post(operation, body, before_send)
        except Exception:
            pass
        raise Denied("https_failed")

    def _post(self, operation, body, before_send):
        connection = http.client.HTTPSConnection(
            self._host, self._port, timeout=40 if not self._official and operation == "getUpdates" else 10,
            context=self._context)
        connection.set_debuglevel(0)
        try:
            if before_send is not None:
                # The worker may have waited in the executor and during the handshake.
                connection.connect()
                before_send()
            connection.request("POST", f"/bot{self._token}/{operation}", body, {
                "Content-Type": "application/x-www-form-urlencoded", "Connection": "close"})
            with connection.getresponse() as response:
                if response.status != 200 or response.headers.get_content_type() != "application/json":
                    raise Denied("invalid_response")
                # A bounded read alone can return valid JSON from a truncated response.
                lengths = response.headers.get_all("Content-Length", [])
                transfers = response.headers.get_all("Transfer-Encoding", [])
                if response.chunked:
                    if lengths or len(transfers) != 1 or transfers[0].lower() != "chunked":
                        raise Denied("invalid_response")
                elif transfers or len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
                    raise Denied("invalid_response")
                raw = response.read(LIMIT + 1)
                if (len(raw) > LIMIT or (lengths and len(raw) != int(lengths[0]))
                        or self._token.encode() in raw):
                    raise Denied("invalid_response")
                data = json.loads(raw, object_pairs_hook=unique_fields)
                if data.get("ok") is not True or "result" not in data:
                    raise Denied("invalid_response")
                return raw
        finally:
            connection.close()


def check_bot(transport, bot, username):
    """The owner check cannot start a poller or authorize a message."""
    def result(method):
        data = json.loads(transport.post(method))["result"]
        if not isinstance(data, dict):
            raise Denied("bot_state")
        return SimpleNamespace(**data)

    owner.verify_bot(result("getMe"), bot, username)
    owner.verify_queue(result("getWebhookInfo"))


def fixture_requests(origin, token, certificate, methods, *, guard=None):
    """PTB handles Bot API serialization and responses. Restrict its final HTTP hop."""
    from telegram.error import NetworkError
    from telegram.request import BaseRequest

    tg.local_url(origin)
    if SEND.intersection(methods) and not callable(guard):
        raise Denied("missing_guard")
    wire = Transport(origin, token, certificate=certificate)
    prefix = f"{origin}/bot{token}/"

    class Request(BaseRequest):
        @property
        def read_timeout(self):
            return 40

        async def initialize(self):
            pass

        async def shutdown(self):
            pass

        async def do_request(self, url, method, request_data=None, **kwargs):
            operation = url.rsplit("/", 1)[-1]
            if (method != "POST" or operation not in methods or url != prefix + operation
                    or request_data and request_data.contains_files):
                raise Denied("unexpected_request")
            fields = dict(request_data.json_parameters) if request_data else {}
            body = urlencode(fields).encode()
            try:
                if operation not in SEND:
                    return 200, await asyncio.to_thread(wire.post, operation, body)
                cancelled = Event()

                def recheck():
                    guard(operation.lower(), fields)
                    if cancelled.is_set():
                        raise Denied("cancelled")

                try:
                    return 200, await asyncio.to_thread(wire.post, operation, body, before_send=recheck)
                finally:
                    cancelled.set()
            except Denied:
                raise NetworkError("https_failed") from None

    return Request()
