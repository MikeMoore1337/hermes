"""Synthetic-only Telegram grants. The model never chooses a chat, a bot, or an operation."""

from dataclasses import dataclass
import json

from scripts.ha2.budget import Denied
from scripts.ha2.probe import HOME

POLICY = HOME / "ha5-access.json"
TRACE = HOME / "ha5-inbound"
QUESTION = "Как работает стенд?"
REPLY = "Стенд отвечает"


@dataclass(frozen=True)
class Grant:
    recipient: str
    enabled: bool = True
    delivery: bool = True

    def check(self, target, *, scheduled=False):
        if (self.enabled is not True or not isinstance(self.recipient, str)
                or not self.recipient.isascii() or not self.recipient.isdecimal()
                or self.recipient.startswith("0") or self.recipient != target
                or (scheduled and self.delivery is not True)):
            raise Denied("telegram_denied")


def authorize(event, grant):
    source, raw = event.source, event.raw_message
    grant.check(source.user_id)
    grant.check(source.chat_id)
    if (source.chat_type != "dm" or source.is_bot or source.thread_id is not None
            or raw.chat.type != "private" or str(raw.chat.id) != grant.recipient
            or raw.from_user.is_bot or str(raw.from_user.id) != grant.recipient
            or any(getattr(raw, k, None) is not None for k in (
                "forward_origin", "forward_date", "forward_from", "sender_chat", "via_bot",
                "reply_to_message", "external_reply", "business_connection_id"))
            or getattr(raw, "is_automatic_forward", False)
            or event.text != QUESTION or raw.text != QUESTION):
        raise Denied("not_direct")


def current():
    data = json.loads(POLICY.read_text())
    if not isinstance(data, dict) or set(data) != {"recipient", "enabled", "delivery"}:
        raise Denied("invalid_policy")
    return Grant(**data)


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
            with TRACE.open("a") as out:
                print(event.raw_message.message_id, decision, file=out)
            return {"action": decision}
        except Exception:
            return {"action": "skip"}

    ctx.register_hook("pre_gateway_dispatch", before)
    (HOME / "ha5-ready").touch()
