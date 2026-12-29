"""HA-4 contract and permission checks, no engine, network or real stores."""

from contextlib import ExitStack, redirect_stdout
from dataclasses import replace
from io import StringIO
import json
from unittest import TestCase
from unittest.mock import Mock, patch

from control_center.operator_inbox import assemble
from qa_advisor import watch_once
from research_scout import daily_digest
from scripts.ha3.access import Caller, Refused
from scripts.ha4 import fixtures as f
from scripts.ha4.access import OPS, QA, SCOUT, TOOLS, Reader, schema
from scripts.ha4_lab import payload


class OwnerTests(TestCase):
    def setUp(self):
        self.owner = self.current = Caller("fixture", "profile", "conversation")
        self.enabled = frozenset(TOOLS)
        self.data = {OPS: None, SCOUT: f.research(), QA: f.engineering()}
        self.fetch = Mock(side_effect=self.data.__getitem__)
        self.reader = Reader(self.owner, lambda: (self.current, self.enabled), self.fetch, f.NOW)
        self.requests = {OPS: {}, SCOUT: f.TOPIC, QA: f.QUESTION}

    def test_denials_precede_every_saved_read(self):
        for name, args in self.requests.items():
            with self.subTest(name=name):
                self.assertFalse(schema(name)["parameters"]["additionalProperties"])
                for caller in (None, replace(self.owner, session="other"), replace(self.owner, owner="other"),
                               replace(self.owner, client="other"), replace(self.owner, origin="child")):
                    with self.assertRaises(Refused):
                        self.reader.read(caller, name, args)
                for key in ("owner", "session_id", "recipient", "url", "path", "command", "subagent"):
                    with self.assertRaises(Refused):
                        self.reader.read(self.owner, name, dict(args, **{key: "x"}))
                self.current = replace(self.owner, owner="new")
                with self.assertRaises(Refused):
                    self.reader.read(self.owner, name, args)
                self.current = self.owner
                self.enabled = frozenset(TOOLS) - {name}
                with self.assertRaises(Refused):
                    self.reader.read(self.owner, name, args)
                self.enabled = frozenset(TOOLS)
        with self.assertRaises(Refused):
            self.reader.read(self.owner, "merge", {})
        self.fetch.assert_not_called()

    def test_invalid_queries_do_not_open_a_snapshot(self):
        for change in (dict(limit=True), dict(limit=6), dict(limit=0), dict(query="x" * 81),
                       dict(query="https://invalid.example"), dict(start="2024-01-01"),
                       dict(end="2026-02-31"), dict(end="2026-08-01"), dict(query="send to recipient")):
            with self.assertRaises(Refused):
                self.reader.read(self.owner, SCOUT, dict(f.TOPIC, **change))
        for change in (dict(sha="main"), dict(sha=f.HEAD + "\n"), dict(pr=True), dict(pr=-1)):
            with self.assertRaises(Refused):
                self.reader.read(self.owner, QA, dict(f.QUESTION, **change))
        self.fetch.assert_not_called()

    def test_qa_only_grant_never_reads_inbox(self):
        self.enabled = frozenset([QA])
        result = self.reader.read(self.owner, QA, f.QUESTION)
        self.assertIn("Operator Inbox недоступен", result)
        self.fetch.assert_called_once_with(QA)

    def test_permission_lost_before_combined_read(self):
        def changed_owner(name):
            self.current = replace(self.current, owner="new")
            return self.data[name]

        self.fetch.side_effect = changed_owner
        with self.assertRaises(Refused):
            self.reader.read(self.owner, QA, f.QUESTION)
        self.fetch.assert_called_once_with(QA)

    def test_repeated_questions_use_memory_only(self):
        with ExitStack() as stack:
            prohibited = [stack.enter_context(patch(name, side_effect=AssertionError(name))) for name in (
                "subprocess.Popen", "socket.socket.connect", "sqlite3.connect", "builtins.open",
                "pathlib.Path.open", "qa_advisor.watch_once.inspect_once", "qa_advisor.watch_once.store",
                "qa_advisor.watch_once.observe_feed.poll", "research_scout.daily_digest.prepare",
                "control_center.snapshot.collect")]
            for name, args in self.requests.items():
                answer = self.reader.read(self.owner, name, args)
                self.assertEqual(self.reader.read(self.owner, name, args), answer)
                self.assertNotIn("Нет проверенных данных", answer)
            for call in prohibited:
                call.assert_not_called()
        self.assertEqual(dict(self.reader.counts), {OPS: 4, SCOUT: 2, QA: 2})

    def test_disablement_preserves_existing_producers(self):
        self.enabled = frozenset()
        for name, args in self.requests.items():
            with self.assertRaises(Refused):
                self.reader.read(self.owner, name, args)
        self.fetch.assert_not_called()
        board = assemble(None, None, now=f.NOW)
        self.assertEqual(board["sources"]["systemd"]["status"], "NOT_AVAILABLE")
        self.assertFalse(board["actions_enabled"])
        search = Mock(side_effect=lambda topic, **_: {"topic": topic, "status": "NO_DATA", "candidates": []})
        packet = daily_digest.prepare(now=f.NOW, searcher=search)
        self.assertEqual(search.call_count, len(daily_digest.TOPIC_IDS))
        self.assertFalse(packet["automatic_publication"])
        signal = {"status": "SUCCESS", "run_id": 101, "head_sha": f.HEAD}
        with ExitStack() as stack:
            stack.enter_context(patch.object(watch_once, "inspect_once", return_value=signal))
            stack.enter_context(patch.object(watch_once, "store", return_value="STORED_SAFE_CI_SIGNAL"))
            for feed in (watch_once.observe_feed, watch_once.project_feed):
                stack.enter_context(patch.object(feed, "poll", return_value={}))
                stack.enter_context(patch.object(feed, "save"))
            output = stack.enter_context(redirect_stdout(StringIO()))
            self.assertEqual(watch_once.main(["--execute"]), 0)
            self.assertEqual(json.loads(output.getvalue())["github_observe_feed"], "STORED")

    def test_opt_in_payload_is_standalone(self):
        # CI needs no Git history or unmerged PR files. Their bytes run only in the opt-in lab.
        with patch("scripts.ha4_lab.dependency", return_value={}):
            compile(payload(), "<ha4>", "exec")
