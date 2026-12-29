"""One-shot confirmation adapter. Commander remains the operation/result authority."""

from dataclasses import dataclass
import json
from threading import RLock
import time
from uuid import uuid4

from scripts.ha3.access import READS, Caller, Refused, require

PREPARE = "prepare_remote_tool_call"
START = "start_remote_tool_call"
GET = "get_tool_result"
CANCEL = "cancel_remote_tool_call"
OPERATIONS = (PREPARE, START, GET, CANCEL)


def canonical(args):
    return json.dumps(args, sort_keys=True, separators=(",", ":"), allow_nan=False)


def fixture_action(root, choice):
    path = root + "/sample.txt"
    if choice == "read":
        return "read_file", path, "read one fixture", {"path": path}
    if choice == "search":
        return "start_search", root, "find sample.txt", {
            "path": root, "searchType": "files", "pattern": "sample.txt"}
    if choice in ("edit", "restore"):
        old, new = "fixture-original", "fixture-updated"
        if choice == "restore":
            old, new = new, old
        return "edit_block", path, "replace one exact match", {
            "file_path": path, "old_string": old, "new_string": new, "expected_replacements": 1}
    require(choice == "process", "unknown_action")
    return "start_process", root, "print a test marker and exit", {
        "command": "printf ha3-done", "timeout_ms": 1000}


@dataclass(frozen=True)
class Preview:
    who: Caller
    project: str
    device: str
    scope: str
    binding: str
    operation: str
    target: str
    effect: str
    arguments: str
    version: str
    operation_id: str
    expires: float

    def display(self):
        # The owner sees the exact diff/command. This view must never be logged.
        return {"project": self.project, "device": self.device, "scope": self.scope,
                "branch": json.loads(self.binding)["branch"],
                "operation": self.operation, "target": self.target, "effect": self.effect,
                "arguments": json.loads(self.arguments), "version": self.version,
                "operationId": self.operation_id}


class Actions:
    """One trusted chat per instance. Owner decisions are not MCP tools.

    The public reservation ID is only useful for result lookup. A one-use
    transport alias is delivered exclusively to the owner's callback, never
    the LLM. The adapter substitutes the real ID before forwarding to #454.
    """

    def __init__(self, reader, clock=time.monotonic):
        self.reader = reader
        self.clock = clock
        self.lock = RLock()
        self.pending = None
        self.offer = None
        self.ticket = None
        self.enabled = False
        self.known = {}
        self.audit = []

    def set_enabled(self, value):
        with self.lock:
            self.enabled = value is True
            if not self.enabled:
                if self.pending:
                    self.record(self.pending, "revoked")
                self.offer = self.pending = self.ticket = None

    def record(self, preview, outcome):
        self.audit.append({"initiator": preview.who.origin, "session": preview.who.session,
                           "operation": preview.operation, "link": preview.operation_id,
                           "outcome": outcome})

    def propose(self, who, project, choice):
        """Trusted chat input selects a fixed fixture recipe, with no arbitrary paths."""
        with self.lock:
            self.reader.authorize(who)
            require(self.enabled and self.pending is None and self.offer is None, "not_available")
            require(project in ("hermes-sandbox", "hermes-vps-dev"), "not_fixture")
            binding = self.reader.binding(who, project)
            workspace = "hermes" if project == "hermes-sandbox" else project
            require(binding["workspace"] == workspace and binding["root"] == "/workspace/projects/" + workspace,
                    "not_fixture")
            action = fixture_action(binding["root"], choice)
            self.offer = (project, binding, action)
            return binding["deviceId"]

    def _prepare(self, who, args):
        require(self.enabled and self.offer is not None, "not_offered")
        project, binding, action = self.offer
        device = binding["deviceId"]
        require(args == {"deviceId": device}, "wrong_device")
        self.offer = None
        require(binding == self.reader.binding(who, project), "binding_changed")
        reserved = self.reader.send(PREPARE, {"deviceId": device})
        require(reserved.get("status") == "ok" and reserved.get("state") == "waiting"
                and reserved.get("deviceId") == device, "not_reserved")
        tool, target, effect, arguments = action
        preview = Preview(who, project, device, binding["scope"], canonical(binding), tool, target, effect,
                          canonical(arguments), reserved["version"], reserved["operationId"],
                          self.clock() + 30)
        require(preview.operation_id not in self.known, "duplicate_reservation")
        self.pending = preview
        self.known[preview.operation_id] = preview
        self.record(preview, "preview")
        return preview.display()

    def decide(self, who, preview, decision):
        """Trusted callback only, after displaying the immutable preview to the owner."""
        with self.lock:
            self.reader.authorize(who)
            require(self.enabled and preview is not None and preview == self.pending and
                    self.ticket is None and who == preview.who, "not_pending")
            require(decision in ("approve", "deny", "cancel"), "invalid_decision")
            if not 0 < preview.expires - self.clock() <= 30:
                self.pending = None
                self.record(preview, "expired")
                raise Refused("expired")
            self.record(preview, decision)
            if decision == "deny":
                self.pending = None
                return None
            name = START if decision == "approve" else CANCEL
            params = {"operationId": str(uuid4())}
            if name == START:
                params.update(tool=preview.operation, arguments=json.loads(preview.arguments))
            self.ticket = (name, canonical(params))
            return name, params

    def _consume(self, who, name, args):
        p = self.pending
        require(self.enabled and p is not None and who == p.who
                and self.ticket == (name, canonical(args)), "confirmation_required")
        # No retry, even after transport failure or loss of the reply.
        self.pending = self.ticket = None
        try:
            require(0 < p.expires - self.clock() <= 30, "expired")
            forwarded = {"operationId": p.operation_id}
            if name == START:
                binding = self.reader.binding(who, p.project)
                require(canonical(binding) == p.binding, "binding_changed")
                current = self.reader.send("_revision", {"deviceId": p.device})
                require(current.get("version") == p.version, "version_changed")
                self.reader.fresh()
                forwarded.update(tool=p.operation, arguments=json.loads(p.arguments))
            self.reader.authorize(who)
            require(0 < p.expires - self.clock() <= 30, "expired")
            result = self.reader.send(name, forwarded)
            require(result.get("operationId") == p.operation_id and result.get("status") == "ok"
                    and result.get("state") == ("running" if name == START else "cancelled"),
                    "unconfirmed_result")
        except Refused:
            self.record(p, "not_confirmed_do_not_retry")
            raise
        self.record(p, result["state"])
        return result

    def invoke(self, who, name, args):
        with self.lock:
            self.reader.authorize(who)
            if name in READS:
                return self.reader.read(who, name, args)
            require(name in OPERATIONS and type(args) is dict, "unsupported")
            if name == PREPARE:
                return self._prepare(who, args)
            if name in (START, CANCEL):
                return self._consume(who, name, args)
            require(set(args) == {"operationId"} and type(args["operationId"]) is str,
                    "invalid_arguments")
            p = self.known.get(args["operationId"])
            require(p is not None and who == p.who, "unknown_operation")
            result = self.reader.send(GET, args)
            require(result.get("status") == "ok" and result.get("operationId") == p.operation_id
                    and result.get("deviceId") == p.device and result.get("tool") in (None, p.operation)
                    and result.get("state") in ("waiting", "running", "success", "error", "cancelled",
                                                "unknown", "not_started"), "unconfirmed_result")
            self.record(p, result["state"])
            return result
