"""HA-3. Commander admission for a single isolated chat. No live credentials."""

from collections import Counter
from dataclasses import dataclass
import time


class Refused(Exception):
    """Only fixed reason codes cross the chat and audit boundaries."""


def require(condition, reason):
    if not condition:
        raise Refused(reason)


@dataclass(frozen=True)
class Caller:
    owner: str
    client: str
    session: str
    origin: str = "chat"


READS = ("list_devices", "list_workspaces", "resolve_workspace")


class Reader:
    """Trusted adapter before the Commander boundary, independent of MCP tool hints."""

    def __init__(self, caller, relay, catalog, clock=time.monotonic):
        self.caller = caller
        self.relay = relay
        self.clock = clock
        self.ttl = catalog["fresh_seconds"]
        self.enabled = True
        self.counts = Counter()
        self.snapshot = None

    def authorize(self, who):
        require(self.enabled and self.caller.origin == "chat" and who == self.caller, "access_denied")

    def invalidate(self):
        self.snapshot = None

    def disable(self):
        self.enabled = False
        self.invalidate()

    def send(self, name, args):
        self.counts[name] += 1
        try:
            return self.relay(name, args)
        except (OSError, TimeoutError):
            self.invalidate()
            raise Refused("disconnected") from None

    def fresh(self):
        require(self.snapshot is not None, "refresh_required")
        at, rows = self.snapshot
        require(0 <= self.clock() - at < self.ttl, "stale_catalog")
        return rows

    def read(self, who, name, args):
        self.authorize(who)
        require(name in READS and type(args) is dict, "read_only")
        if name == "resolve_workspace":
            require(set(args) == {"project"} and type(args["project"]) is str
                    and 0 < len(args["project"]) <= 100, "invalid_arguments")
            data = self.binding(who, args["project"])
            return {k: data[k] for k in ("workspace", "deviceId", "scope", "branch", "device_status")}
        require(not args, "invalid_arguments")
        if name == "list_devices":
            return self.send(name, {})
        self.invalidate()
        at = self.clock()
        data = self.send(name, {})
        require(data.get("status") == "catalog" and data.get("schema") == 1
                and type(data.get("workspaces")) is list, "unverified_catalog")
        rows = data["workspaces"]
        for row in rows:
            require(type(row) is dict and row.get("scope") in ("sandbox", "native-personal")
                    and row.get("device_status") in ("online", "offline", "paused")
                    and type(row.get("name")) is str and type(row.get("aliases")) is list
                    and all(type(a) is str for a in row["aliases"]), "unverified_catalog")
        self.snapshot = (at, rows)
        return {"workspaces": [{k: row[k] for k in ("name", "scope", "device_status")} for row in rows]}

    def binding(self, who, project):
        self.authorize(who)
        rows = self.fresh()
        key = project.strip().casefold()
        matches = [r for r in rows if key in [a.casefold() for a in [r["name"], *r["aliases"]]]]
        require(matches, "unknown_workspace")
        require(len(matches) == 1, "clarify_project")
        row, = matches
        require(row["device_status"] == "online", "device_unavailable")
        require(row["scope"] == "sandbox", "personal_requires_separate_access")
        # A plain repository alias cannot select among copies of the same origin.
        explicit = row["name"] + "-sandbox"
        if explicit in row["aliases"] and key != explicit:
            require(sum(r.get("origin") == row.get("origin") for r in rows) == 1, "clarify_project")
        require(all(type(row.get(k)) is str and row[k] for k in ("deviceId", "root", "branch", "origin")),
                "unverified_binding")
        data = self.send("resolve_workspace", {"project": key})
        try:
            self.fresh()
            require(data.get("schema") == 1 and data.get("status") == "resolved"
                    and data.get("workspace") == row["name"]
                    and all(data.get(k) == row[k] for k in
                            ("deviceId", "scope", "root", "origin", "branch", "device_status"))
                    and data.get("verification_required_before_write") is True,
                    "unverified_binding")
        except Refused:
            self.invalidate()
            raise
        return {k: data[k] for k in ("workspace", "deviceId", "scope", "branch", "device_status",
                                     "root", "origin")}
