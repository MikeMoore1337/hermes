"""Isolated confirmation tests. The container probe exercises the real #454 journal."""

from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import json
from threading import Barrier
import unittest

from scripts.ha3.access import Caller, Reader, Refused
from scripts.ha3.actions import Actions, PREPARE, START, GET, CANCEL


class ActionTests(unittest.TestCase):
    def setUp(self):
        self.now = 12.0
        self.who = Caller("fixture", "private-client", "session-a")
        self.device = "test-device"
        self.row = dict(name="hermes", aliases=["hermes-sandbox"], deviceId=self.device,
                        scope="sandbox", root="/workspace/projects/hermes", branch="main",
                        origin="test", device_status="online")
        self.revision = "original-version"
        self.sent = []
        self.prepared = 0
        self.lose = False
        self.reader = Reader(self.who, self.relay, {"fresh_seconds": 300}, lambda: self.now)
        self.actions = Actions(self.reader, lambda: self.now)
        self.actions.invoke(self.who, "list_workspaces", {})
        self.actions.set_enabled(True)

    def relay(self, name, args):
        if name == "list_workspaces":
            return {"schema": 1, "status": "catalog", "workspaces": [dict(self.row)]}
        if name == "resolve_workspace":
            return dict(self.row, schema=1, workspace="hermes", status="resolved",
                        verification_required_before_write=True)
        if name == "_revision":
            return {"version": self.revision}
        if name == PREPARE:
            self.prepared += 1
            return dict(status="ok", operationId=str(self.prepared), state="waiting",
                        deviceId=self.device, version=self.revision)
        if name == GET:
            return dict(status="ok", operationId=args["operationId"], state="unknown",
                        deviceId=self.device, tool="edit_block", do_not_retry=True)
        self.assertIn(name, (START, CANCEL))
        self.sent.append((name, args))
        if self.lose:
            raise ConnectionResetError
        return dict(status="ok", operationId=args["operationId"],
                    state="cancelled" if name == CANCEL else "running")

    def reserve(self, action="edit"):
        device = self.actions.propose(self.who, "hermes-sandbox", action)
        view = self.actions.invoke(self.who, PREPARE, {"deviceId": device})
        self.assertEqual(view, self.actions.pending.display())
        return self.actions.pending

    def test_only_disposable_profiles_and_reviewed_recipes(self):
        for project, recipe in (("yfc-dev", "edit"), ("hermes-sandbox", "shell")):
            with self.assertRaises(Refused):
                self.actions.propose(self.who, project, recipe)
        for action in ("approve", "shutdown", "_revision", "edit_block", "start_process"):
            with self.assertRaises(Refused):
                self.actions.invoke(self.who, action, {})
        self.assertFalse(self.sent)

    def test_exact_owner_preview_only(self):
        p = self.reserve()
        for field in ("version", "operation", "target", "effect", "device", "project", "scope",
                      "binding", "arguments", "operation_id"):
            with self.subTest(field=field), self.assertRaisesRegex(Refused, "not_pending"):
                self.actions.decide(self.who, replace(p, **{field: "changed"}), "approve")
        self.actions.decide(self.who, p, "deny")
        with self.assertRaises(Refused):
            self.actions.decide(self.who, p, "approve")
        self.assertEqual(self.sent, [])

    def test_different_file_or_command_and_public_id_are_not_approval(self):
        for choice, key in (("edit", "file_path"), ("process", "command")):
            p = self.reserve(choice)
            method, args = self.actions.decide(self.who, p, "approve")
            for replacement in (dict(arguments=args["arguments"] | {key: "changed"}),
                                dict(operationId=p.operation_id), dict(deviceId="another"),
                                dict(tool="write_file"), dict(session="other")):
                with self.assertRaises(Refused):
                    self.actions.invoke(self.who, method, args | replacement)
            with self.assertRaises(Refused):
                self.actions.invoke(self.who, CANCEL, args)
            self.actions.set_enabled(False)
            self.actions.set_enabled(True)
            with self.assertRaises(Refused):
                self.actions.invoke(self.who, method, args)
        self.assertFalse(self.sent)

    def test_child_background_owner_session_and_client_cannot_redeem_even_a_valid_ticket(self):
        p = self.reserve()
        call = self.actions.decide(self.who, p, "approve")
        for patch in ({"owner": "other"}, {"session": "other"}, {"client": "other"},
                      {"origin": "child"}, {"origin": "schedule"}):
            who = replace(self.who, **patch)
            with self.subTest(patch=patch), self.assertRaisesRegex(Refused, "access_denied"):
                self.actions.invoke(who, *call)
        self.assertEqual(self.sent, [])

    def test_deadline_before_confirmation_and_before_dispatch(self):
        p = self.reserve()
        self.now += 30
        with self.assertRaisesRegex(Refused, "expired"):
            self.actions.decide(self.who, p, "approve")
        for elapsed in (-1, 30):
            call = self.actions.decide(self.who, self.reserve(), "approve")
            self.now += elapsed
            with self.assertRaisesRegex(Refused, "expired"):
                self.actions.invoke(self.who, *call)
        self.assertFalse(self.sent)

    def test_revision_and_refreshed_binding_must_still_match(self):
        call = self.actions.decide(self.who, self.reserve(), "approve")
        self.revision = "new-version"
        with self.assertRaisesRegex(Refused, "version_changed"):
            self.actions.invoke(self.who, *call)
        call = self.actions.decide(self.who, self.reserve(), "approve")
        self.row["branch"] = "changed"
        self.actions.invoke(self.who, "list_workspaces", {})
        with self.assertRaisesRegex(Refused, "binding_changed"):
            self.actions.invoke(self.who, *call)
        self.assertFalse(self.sent)

    def test_cancellation_only_once_and_never_promoted_to_start(self):
        p = self.reserve("process")
        call = self.actions.decide(self.who, p, "cancel")
        self.assertEqual("cancelled", self.actions.invoke(self.who, *call)["state"])
        with self.assertRaises(Refused):
            self.actions.decide(self.who, p, "approve")
        with self.assertRaises(Refused):
            self.actions.invoke(self.who, *call)
        self.assertEqual(self.sent, [(CANCEL, {"operationId": p.operation_id})])

    def test_catalog_expires_while_awaiting_the_last_revision(self):
        self.now += 299
        call = self.actions.decide(self.who, self.reserve(), "approve")

        def delayed(name, args):
            if name == "_revision":
                self.now += 1
            return self.relay(name, args)

        self.reader.relay = delayed
        with self.assertRaisesRegex(Refused, "stale_catalog"):
            self.actions.invoke(self.who, *call)
        with self.assertRaisesRegex(Refused, "confirmation_required"):
            self.actions.invoke(self.who, *call)
        self.assertEqual(self.sent, [])

    def test_disconnect_at_final_revision_check_consumes_permission_and_invalidates_catalog(self):
        call = self.actions.decide(self.who, self.reserve(), "approve")

        def disconnected(name, args):
            if name == "_revision":
                raise TimeoutError
            return self.relay(name, args)

        self.reader.relay = disconnected
        with self.assertRaisesRegex(Refused, "disconnected"):
            self.actions.invoke(self.who, *call)
        self.assertEqual(self.actions.audit[-1]["outcome"], "not_confirmed_do_not_retry")
        self.reader.relay = self.relay
        with self.assertRaisesRegex(Refused, "confirmation_required"):
            self.actions.invoke(self.who, *call)
        with self.assertRaisesRegex(Refused, "refresh_required"):
            self.actions.propose(self.who, "hermes-sandbox", "edit")
        self.assertEqual(self.sent, [])

    def test_concurrent_redemption_once(self):
        gate = Barrier(2, timeout=4)
        call = self.actions.decide(self.who, self.reserve(), "approve")

        def start(_):
            gate.wait()
            try:
                return self.actions.invoke(self.who, *call)["state"]
            except Refused as exc:
                return str(exc)

        with ThreadPoolExecutor(2) as pool:
            self.assertCountEqual(pool.map(start, range(2)), ["running", "confirmation_required"])
        self.assertEqual(len(self.sent), 1)

    def test_lost_reply_allows_only_result_lookup_and_preserves_a_safe_audit(self):
        p = self.reserve()
        call = self.actions.decide(self.who, p, "approve")
        self.lose = True
        with self.assertRaisesRegex(Refused, "disconnected"):
            self.actions.invoke(self.who, *call)
        with self.assertRaisesRegex(Refused, "confirmation_required"):
            self.actions.invoke(self.who, *call)
        lookup = {"operationId": p.operation_id}
        self.assertTrue(self.actions.invoke(self.who, GET, lookup)["do_not_retry"])
        self.assertEqual(len(self.sent), 1)
        self.assertEqual([r["outcome"] for r in self.actions.audit],
                         ["preview", "approve", "not_confirmed_do_not_retry", "unknown"])
        log = json.dumps(self.actions.audit)
        for marker in (self.who.client, self.revision, p.target, "fixture-original",
                       "fixture-updated", call[1]["operationId"]):
            self.assertNotIn(marker, log)
        self.assertEqual({r["link"] for r in self.actions.audit}, {p.operation_id})
