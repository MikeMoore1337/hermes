"""One read-only dispatch boundary for the isolated Gateway and comparison client."""

from collections import Counter

from scripts.ha3.access import Caller, Refused, require
from . import inbox, quality, scout

OPS, SCOUT, QA = "ha4_inbox", "ha4_scout", "ha4_qa"
TOOLS = {
    OPS: ("Read owner Inbox coverage and observations.", {}),
    SCOUT: ("Search saved publication metadata by topic and inclusive ISO dates (1-5 results).", scout.FIELDS),
    QA: ("Explain saved Hermes reports for a PR (0 for release) and full SHA.", quality.FIELDS),
}


def schema(name):
    description, fields = TOOLS[name]
    return {"name": name, "description": description,
            "parameters": {"type": "object", "additionalProperties": False,
                           "properties": {k: {"type": v} for k, v in fields.items()},
                           "required": list(fields)}}


class Reader:
    """The host binds a single verified principal. No identity or source selector in arguments."""

    def __init__(self, bound, admission, fetch, now):
        require(type(bound) is Caller and bound.origin == "chat"
                and all(type(v) is str and v for v in (bound.owner, bound.client, bound.session)),
                "no_owner")
        self.bound = bound
        self.admission = admission
        self.fetch = fetch
        self.now = now
        self.counts = Counter()

    def authorize(self, who, name):
        require(type(who) is Caller and who == self.bound, "access_denied")
        current, enabled = self.admission()
        require(type(current) is Caller and who == current and type(enabled) is frozenset
                and name in enabled and name in TOOLS, "access_denied")

    def get(self, who, name):
        self.authorize(who, name)
        self.counts[name] += 1
        result = self.fetch(name)
        self.authorize(who, name)
        return result

    def ops(self, who):
        try:
            data = self.get(who, OPS)
            return inbox.read(data, self.now)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            return inbox.UNAVAILABLE

    def read(self, who, name, args):
        self.authorize(who, name)
        require(type(args) is dict and args.keys() == TOOLS[name][1].keys(), "invalid_arguments")
        try:
            if name == SCOUT:
                scout.query(args)
            if name == QA:
                quality.target(args)
        except (TypeError, ValueError):
            raise Refused("invalid_arguments") from None
        try:
            if name == OPS:
                return self.ops(who)
            if name == SCOUT:
                return scout.search(self.get(who, SCOUT), args)
            result = quality.explain(self.get(who, QA), args, self.now)
            try:
                return result + "\n" + self.ops(who)
            except Refused:
                self.authorize(who, QA)
                return result + "\nOperator Inbox недоступен."
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            return "Нет проверенных данных. Проверьте доступность источника."
