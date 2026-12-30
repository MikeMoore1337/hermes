"""Synthetic-only Telegram grants. The model never chooses a chat, a bot, or an operation."""

from dataclasses import dataclass
import json
import re
import unicodedata

from scripts.ha2.budget import Denied
from scripts.ha2.probe import HOME
from .journal import owner_journal

CODE_PREFIX = "ha5-"
BOT_ID = "67890"
BOT_NAME = "ha5_lab_bot"
POLICY = HOME / "ha5-access.json"
TRACE = HOME / "ha5-inbound"
PAIR_TRACE = HOME / "ha5-pairing"
QUESTION = "Как работает стенд?"
REPLY = "Стенд отвечает"


@dataclass(frozen=True)
class Grant:
    recipient: str
    enabled: bool = True
    delivery: bool = True
    revision: str = ""
    binding: str = ""

    def check(self, target, *, scheduled=False):
        if (self.enabled is not True or not isinstance(self.recipient, str)
                or not self.recipient.isascii() or not self.recipient.isdecimal()
                or self.recipient.startswith("0") or self.recipient != target
                or (scheduled and self.delivery is not True)):
            raise Denied("telegram_denied")


OWNER = Grant("41001")


def local_url(url):
    if (not isinstance(url, str) or not re.fullmatch(r"https://127\.0\.0\.1:[1-9][0-9]{0,4}", url)
            or int(url.rsplit(":", 1)[1]) > 65535):
        raise Denied("not_local")
    return url


def private_text(raw, grant):
    """Check Telegram's original message before command, attachment or chat processing."""
    grant.check(OWNER.recipient)
    direct_text(raw, grant)
    if re.search(CODE_PREFIX + r"[a-zA-Z0-9_-]{32}|[0-9]{1,19}:[a-zA-Z0-9_-]{32,}", raw.text):
        raise Denied("sensitive_message")


def direct_text(raw, grant):
    grant.check(str(raw.from_user.id))
    text = raw.text
    if (not isinstance(text, str) or not text.strip() or len(text.encode("utf-16-le")) > 2 * 4096
            or unicodedata.normalize("NFKC", text).lstrip().startswith(("/", "!"))
            or any(unicodedata.category(c) in ("Cc", "Cf") and c != "\n" for c in text)
            or any(e.type == "bot_command" for e in (getattr(raw, "entities", None) or ()))
            or raw.chat.type != "private" or str(raw.chat.id) != grant.recipient
            or raw.from_user.is_bot is not False or type(raw.from_user.id) is not int or type(raw.chat.id) is not int
            or any(getattr(raw, k, None) is not None for k in (
                "forward_origin", "forward_date", "forward_from", "sender_chat", "via_bot",
                "reply_to_message", "external_reply", "business_connection_id", "message_thread_id",
                "edit_date", "quote", "reply_to_story"))
            or getattr(raw, "is_automatic_forward", False)):
        raise Denied("not_direct")


def authorize(event, grant):
    source, raw = event.source, event.raw_message
    private_text(raw, grant)
    grant.check(source.user_id)
    grant.check(source.chat_id)
    if (source.platform.value != "telegram" or source.chat_type != "dm" or source.is_bot
            or source.thread_id is not None or event.text != raw.text):
        raise Denied("not_direct")


def current():
    data = json.loads(POLICY.read_text())
    if (not isinstance(data, dict) or set(data) != {"recipient", "enabled", "delivery", "revision", "binding"}
            or not isinstance(data["revision"], str) or not re.fullmatch("[a-f0-9]{32}", data["revision"])
            or type(data["enabled"]) is not bool
            or type(data["delivery"]) is not bool):
        raise Denied("invalid_policy")
    if data["recipient"] != OWNER.recipient:
        raise Denied("telegram_denied")
    if data["binding"] != owner_journal().binding(BOT_ID, OWNER.recipient):
        raise Denied("unbound")
    return Grant(**data)


def record(message_id, decision):
    with TRACE.open("a") as out:
        print(int(message_id), decision, file=out)


def register(ctx):
    """The native hook is advisory on exception. Translate every local error to an explicit skip."""
    def before(event, **kwargs):
        try:
            if event.source.platform.value != "telegram":
                return None
            try:
                authorize(event, current())
                decision = "allow"
            except Exception:
                decision = "skip"
            record(event.raw_message.message_id, decision)
            return {"action": decision}
        except Exception:
            return {"action": "skip"}

    ctx.register_hook("pre_gateway_dispatch", before)
